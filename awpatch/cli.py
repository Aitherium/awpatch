"""CLI entry point for the ``awpatch`` brick."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from . import __version__
from .awpack_bridge import export_patch_awpack
from .core import (
    DEFAULT_THREAT_FEED_URL,
    AwpatchError,
    apply_patch,
    check_prod_approval_guard,
    get_patch_status,
    rollback_patch,
    verify_patch_bundle,
    verify_red_patch_green_proofs,
)
from .microsec_bin import (
    build_and_install_microsec_binary,
    inspect_static_elf64,
    run_microsec_scan,
)


def _run_self_test() -> int:
    """Offline proof that awpatch fails closed on tamper, unapproved prod, and fake ELF64."""
    import tempfile

    from awseal import keys as awseal_keys
    from awseal import seal as awseal_mod

    failures: List[str] = []

    def check(cond: bool, what: str) -> None:
        if not cond:
            failures.append(what)

    with tempfile.TemporaryDirectory(prefix="awpatch-selftest-") as td:
        root = Path(td)
        key = awseal_keys.generate(root / "signing.key")
        stage = root / "stage"
        stage.mkdir()
        rec = {
            "advisory_id": "SELFTEST-001",
            "rule_id": "RULE-001",
            "verified": True,
            "status": "verified_red_patch_green",
            "checks": {
                "pre_patch_exploited": True,
                "post_patch_attacker_blocked": True,
                "post_patch_rotated_ip_blocked": True,
                "post_patch_benign_preserved": True,
            },
        }
        files_raw = {"active_rules.json": json.dumps([rec]) + "\n"}
        (stage / "active_rules.json").write_text(files_raw["active_rules.json"], encoding="utf-8")
        seal = awseal_mod.sign(stage, key_path=key, subject="selftest:v1")
        bundle = {
            "bundle_id": "selftest-v1",
            "signer_public_key_hex": seal.public_key,
            "awseal": seal.to_dict(),
            "files_raw": files_raw,
            "patches": [rec],
        }
        check(
            verify_patch_bundle(bundle, expect_key=seal.public_key)["ok"] is True,
            "valid bundle passes",
        )
        tampered = json.loads(json.dumps(bundle))
        tampered["files_raw"]["active_rules.json"] += " "
        check(
            verify_patch_bundle(tampered, expect_key=seal.public_key)["ok"] is False,
            "1-byte tamper fails closed",
        )
        check(
            verify_patch_bundle(bundle, expect_key="00" * 32)["ok"] is False,
            "untrusted signer key fails closed",
        )
        check(
            check_prod_approval_guard(["production-node-01"])["allowed"] is False,
            "unapproved prod target is blocked",
        )
        check(verify_red_patch_green_proofs([])["ok"] is False, "empty proofs refused")
        fake_elf = root / "fake.elf"
        fake_elf.write_bytes(b"\x7fELF\x02\x01" + b"\x00" * 58)
        check(
            inspect_static_elf64(fake_elf)["elf64_static_zero_libc"] is False,
            "empty/truncated ELF64 rejected",
        )

    if failures:
        print(json.dumps({"ok": False, "failures": failures}, indent=2), file=sys.stderr)
        return 1
    print(json.dumps({"ok": True, "checks": 6, "version": __version__}, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="awpatch",
        description=(
            "Cryptographically verified security-patch verification, approval-gated "
            "endpoint rollout, atomic rollback, and .awpack supply-chain packaging."
        ),
    )
    p.add_argument("--version", action="version", version=f"awpatch {__version__}")
    p.add_argument("--self-test", action="store_true", help="Run offline fail-closed self-test")
    p.add_argument("--base-url", default=None, help=f"AitherThreatFeed URL (default: {DEFAULT_THREAT_FEED_URL})")
    sub = p.add_subparsers(dest="command")

    # verify
    pv = sub.add_parser("verify", help="Verify Ed25519 awseal + RED->PATCH->GREEN receipts (fail-closed)")
    pv.add_argument("source", nargs="?", default=None, help="URL, directory, .json, or .awpack/.tar.gz (default: live :8240)")
    pv.add_argument("--expect-key", default=None, help="Expected 64-hex Ed25519 signer public key")
    pv.add_argument("--expect-bundle-key", default=None, help="Expected 64-hex Ed25519 .awpack .sig public key")
    pv.add_argument("--require-bundle-sig", action="store_true", help="Fail closed if .awpack lacks .sig sidecar")
    pv.add_argument("--allow-no-proofs", action="store_true", help="Skip RED->PATCH->GREEN receipt check")

    # status
    ps = sub.add_parser("status", help="Show active deployed patches, mode, signer pubkey, and hosts")
    ps.add_argument("--policy-dir", default=None, help="Local policy directory (default: /etc/aither/microsec-rules)")
    ps.add_argument("--limit", type=int, default=10, help="Max deployment history rows")

    # apply
    pa = sub.add_parser("apply", help="Verify and apply signed security patches (prod gated)")
    pa.add_argument("--mode", choices=["audit", "enforce"], default="audit")
    pa.add_argument("--targets", default="", help="Comma-separated target list (e.g. local,edge-node-1)")
    pa.add_argument("--bundle", default=None, help="Optional bundle URL, JSON file, or sealed directory")
    pa.add_argument("--expect-key", default=None, help="Expected 64-hex Ed25519 signer public key")
    pa.add_argument("--include-prod", action="store_true", help="Include prod targets (requires approval)")
    pa.add_argument("--prod-approved", action="store_true", help="Explicit human sign-off for prod")
    pa.add_argument("--approval-card-id", default="", help="awdesk Decision Card ID approving prod rollout")
    pa.add_argument("--policy-dir", default=None, help="Apply atomically to a local policy directory")
    pa.add_argument("--local-only", action="store_true", help="Apply locally without calling :8240 /deploy")

    # rollback
    pr = sub.add_parser("rollback", help="Re-verify snapshot Ed25519 and atomically roll back")
    pr.add_argument("--snapshot-id", default=None, help="Snapshot ID to restore (default: latest)")
    pr.add_argument("--mode", choices=["audit", "enforce"], default=None)
    pr.add_argument("--expect-key", default=None, help="Expected 64-hex Ed25519 signer public key")
    pr.add_argument("--policy-dir", default=None, help="Roll back a local policy directory")
    pr.add_argument("--local-only", action="store_true", help="Roll back locally without calling :8240")

    # export-awpack
    pe = sub.add_parser("export-awpack", help="Package verified patches as a signed .awpack bundle")
    pe.add_argument("source", nargs="?", default=None, help="URL, directory, or JSON bundle (default: live :8240)")
    pe.add_argument("--out", "-o", required=True, help="Output directory for .awpack and sidecars")
    pe.add_argument("--pack-id", default="awpatch.rules", help="ToolPack id (default: awpatch.rules)")
    pe.add_argument("--version", default="0.1.0", help="Semver version (default: 0.1.0)")
    pe.add_argument("--expect-key", default=None, help="Expected 64-hex Ed25519 inner signer public key")
    pe.add_argument("--signing-key", default=None, help="Ed25519 private key file for .sig / repo-index signing")
    pe.add_argument("--repo-index", default=None, help="Optional awpack repo-index.json to publish into")
    pe.add_argument("--repo-id", default="aitherium-official", help="awpack repository ID")
    pe.add_argument("--channel", default="stable", choices=["stable", "beta", "canary", "pinned"])

    # microsec-install
    pmi = sub.add_parser(
        "microsec-install",
        help="Compile and atomically install freestanding zero-libc awzeal-microsec static ELF",
    )
    pmi.add_argument("--source", default=None, help="Path to canonical awzeal_microsec.c")
    pmi.add_argument("--out", default=None, help="Install path (default: /usr/local/bin/awzeal-microsec)")

    # microsec-scan
    pms = sub.add_parser(
        "microsec-scan",
        help="Invoke installed zero-libc awzeal-microsec static ELF on a threat JSON payload",
    )
    pms.add_argument("--payload", default=None, help="JSON payload string (reads stdin when omitted)")
    pms.add_argument("--binary", default=None, help="Path to awzeal-microsec binary")

    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.self_test:
        return _run_self_test()
    if not args.command:
        parser.print_help()
        return 2

    try:
        if args.command == "verify":
            res = verify_patch_bundle(
                args.source,
                expect_key=args.expect_key,
                expect_bundle_key=args.expect_bundle_key,
                require_bundle_sig=args.require_bundle_sig,
                require_red_patch_green=not args.allow_no_proofs,
                base_url=args.base_url,
            )
            print(json.dumps(res, indent=2, sort_keys=True))
            return 0 if res.get("ok") else 1

        if args.command == "status":
            res = get_patch_status(
                base_url=args.base_url,
                policy_dir=args.policy_dir,
                limit=args.limit,
            )
            print(json.dumps(res, indent=2, sort_keys=True))
            return 0 if res.get("ok") else 1

        if args.command == "apply":
            targets = [t.strip() for t in str(args.targets or "").split(",") if t.strip()] or None
            res = apply_patch(
                mode=args.mode,
                targets=targets,
                bundle=args.bundle,
                expect_key=args.expect_key,
                include_prod=args.include_prod,
                prod_approved=args.prod_approved,
                approval_card_id=args.approval_card_id,
                base_url=args.base_url,
                policy_dir=args.policy_dir,
                local_only=args.local_only,
            )
            print(json.dumps(res, indent=2, sort_keys=True))
            return 0 if res.get("ok") else 1

        if args.command == "rollback":
            res = rollback_patch(
                snapshot_id=args.snapshot_id,
                mode=args.mode,
                expect_key=args.expect_key,
                base_url=args.base_url,
                policy_dir=args.policy_dir,
                local_only=args.local_only,
            )
            print(json.dumps(res, indent=2, sort_keys=True))
            return 0 if res.get("ok") else 1

        if args.command == "export-awpack":
            res = export_patch_awpack(
                args.source,
                output_dir=Path(args.out),
                pack_id=args.pack_id,
                version=args.version,
                expect_key=args.expect_key,
                signing_key_path=args.signing_key,
                repo_index_path=args.repo_index,
                repo_id=args.repo_id,
                channel=args.channel,
                base_url=args.base_url,
            )
            print(json.dumps(res, indent=2, sort_keys=True))
            return 0 if res.get("ok") else 1

        if args.command == "microsec-install":
            res = build_and_install_microsec_binary(
                source_path=args.source,
                install_path=args.out,
            )
            print(json.dumps(res, indent=2, sort_keys=True))
            return 0 if res.get("ok") else 1

        if args.command == "microsec-scan":
            raw_payload = args.payload if args.payload is not None else sys.stdin.read()
            res = run_microsec_scan(raw_payload, binary_path=args.binary)
            print(json.dumps(res, indent=2, sort_keys=True))
            return 0 if res.get("ok") else 1

    except AwpatchError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, indent=2), file=sys.stderr)
        return 1

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
