"""CLI entry point for the ``awpatch`` brick."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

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
from .drivers import (
    apply_change,
    get_driver,
    list_drivers,
    plan_change,
    rollback_change,
)
from .microsec_bin import (
    build_and_install_microsec_binary,
    inspect_static_elf64,
    run_microsec_scan,
)
from .preflight import (
    DiskHeadroomPolicy,
    check_disk_headroom,
    run_preflight,
)
from .receipts import (
    build_cyclonedx_vex_receipt,
    emit_receipt,
    verify_vex_receipt,
)
from .rollout import (
    execute_rollout,
    make_http_health_oracle,
)


def _load_spec_arg(raw: Optional[str]) -> Dict[str, Any]:
    if not raw or not str(raw).strip():
        return {}
    text = str(raw).strip()
    if text.startswith("{"):
        parsed = json.loads(text)
    else:
        p = Path(text).expanduser()
        if not p.is_file():
            raise AwpatchError(f"spec file not found: {p}")
        parsed = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(parsed, dict):
        raise AwpatchError("spec must decode to a JSON object")
    return parsed


def _run_self_test() -> int:
    """Offline proof that awpatch fails closed on tamper, unapproved prod, low disk, and regressions."""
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
        ver_ok = verify_patch_bundle(bundle, expect_key=seal.public_key)
        check(ver_ok["ok"] is True, "valid bundle passes")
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

        # v0.2.0 self-test checks
        check(len(list_drivers()) >= 5, "all 5 built-in patch drivers registered")
        low_disk = check_disk_headroom(
            root,
            min_free_bytes=1024 * 1024 * 1024,
            disk_usage_fn=lambda _p: {"total": 1000, "used": 990, "free": 10},
            statvfs_fn=lambda _p: {"f_files": 10000, "f_favail": 5000},
            use_awstorage=False,
        )
        check(low_disk["ok"] is False, "low disk headroom refuses mutation")

        rolled_back: List[str] = []
        roll = execute_rollout(
            apply_fn=lambda stage_name, targets, _ctx: {"ok": True, "stage": stage_name},
            rollback_fn=lambda stage_name, _t, _r, _c: (
                rolled_back.append(stage_name) or {"ok": True}
            ),
            health_oracle=lambda stage_name, _t, _c: {"healthy": stage_name != "bake"},
            canary_targets=["canary-1"],
            ring_targets=["ring-1"],
            bake_seconds=0.0,
            bake_checks=1,
            sleep_fn=lambda _s: None,
        )
        check(
            roll["ok"] is False and roll["status"] == "rolled_back" and rolled_back == ["canary"],
            "rollout auto-rollbacks canary on bake regression",
        )

        vex = build_cyclonedx_vex_receipt(
            driver="microsec-rules",
            apply_result={"ok": True, "bundle_id": "selftest-v1", "snapshot_id": "snap-1"},
            verification=ver_ok,
            signing_key_path=key,
        )
        check(
            verify_vex_receipt(vex, expect_key=seal.public_key)["ok"] is True,
            "signed CycloneDX VEX receipt verifies",
        )

    if failures:
        print(json.dumps({"ok": False, "failures": failures}, indent=2), file=sys.stderr)
        return 1
    print(json.dumps({"ok": True, "checks": 10, "version": __version__}, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="awpatch",
        description=(
            "Universal, fail-closed patch & progressive-rollout engine with Ed25519 "
            "verification, pluggable drivers, headroom/snapshot preflight, VEX receipts, "
            "and .awpack supply-chain packaging."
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

    # drivers
    sub.add_parser("drivers", help="List registered pluggable patch drivers")

    # plan
    ppl = sub.add_parser("plan", help="Compute a read-only dry-run plan for a patch driver")
    ppl.add_argument("--driver", required=True, help="Patch driver name (e.g. config-dropin, os-pkg, container-oci)")
    ppl.add_argument("--spec", required=True, help="JSON spec string or path to JSON spec file")

    # preflight
    ppf = sub.add_parser(
        "preflight",
        help="Run fail-closed prod guard, disk headroom check, and optional pre-apply snapshot",
    )
    ppf.add_argument("target_path", help="Target file or directory path to guard")
    ppf.add_argument("--min-free-mb", type=int, default=512, help="Minimum free space floor in MiB (default: 512)")
    ppf.add_argument("--min-free-pct", type=float, default=5.0, help="Minimum free space floor percent (default: 5.0)")
    ppf.add_argument("--min-free-inodes", type=int, default=1000, help="Minimum free inodes floor (default: 1000)")
    ppf.add_argument("--required-bytes", type=int, default=0, help="Expected patch payload size in bytes")
    ppf.add_argument("--snapshot", action="store_true", help="Create a preflight snapshot after checks pass")
    ppf.add_argument("--snapshot-store", default=None, help="Directory to store preflight snapshots")
    ppf.add_argument("--label", default=None, help="Optional snapshot label")
    ppf.add_argument("--signing-key", default=None, help="Optional Ed25519 key to seal built-in/awrecover snapshot")
    ppf.add_argument("--targets", default="", help="Comma-separated deployment targets for prod guard")
    ppf.add_argument("--include-prod", action="store_true", help="Include prod targets (requires approval)")
    ppf.add_argument("--prod-approved", action="store_true", help="Explicit human sign-off for prod")
    ppf.add_argument("--approval-card-id", default="", help="Decision Card ID approving prod rollout")

    # apply
    pa = sub.add_parser("apply", help="Verify and apply signed security patches or driver changes (prod gated)")
    pa.add_argument("--driver", default=None, help="Optional patch driver (default: microsec-rules)")
    pa.add_argument("--spec", default=None, help="JSON spec string or file for driver mode")
    pa.add_argument("--mode", choices=["audit", "enforce"], default="audit")
    pa.add_argument("--targets", default="", help="Comma-separated target list (e.g. local,edge-node-1)")
    pa.add_argument("--bundle", default=None, help="Optional bundle URL, JSON file, or sealed directory")
    pa.add_argument("--expect-key", default=None, help="Expected 64-hex Ed25519 signer public key")
    pa.add_argument("--include-prod", action="store_true", help="Include prod targets (requires approval)")
    pa.add_argument("--prod-approved", action="store_true", help="Explicit human sign-off for prod")
    pa.add_argument("--approval-card-id", default="", help="awdesk Decision Card ID approving prod rollout")
    pa.add_argument("--policy-dir", default=None, help="Apply atomically to a local policy directory")
    pa.add_argument("--local-only", action="store_true", help="Apply locally without calling :8240 /deploy")
    pa.add_argument("--receipt-out", default=None, help="Optional path to write CycloneDX VEX receipt JSON")
    pa.add_argument("--awdit-log", default=None, help="Optional awdit hash-chained ledger path")

    # rollback
    pr = sub.add_parser("rollback", help="Re-verify snapshot Ed25519 and atomically roll back")
    pr.add_argument("--driver", default=None, help="Optional patch driver for driver rollback")
    pr.add_argument("--spec", default=None, help="JSON receipt/spec string or file for driver rollback")
    pr.add_argument("--snapshot-id", default=None, help="Snapshot ID to restore (default: latest)")
    pr.add_argument("--mode", choices=["audit", "enforce"], default=None)
    pr.add_argument("--expect-key", default=None, help="Expected 64-hex Ed25519 signer public key")
    pr.add_argument("--policy-dir", default=None, help="Roll back a local policy directory")
    pr.add_argument("--local-only", action="store_true", help="Roll back locally without calling :8240")

    # rollout
    pro = sub.add_parser(
        "rollout",
        help="Execute progressive canary -> bake -> ring -> prod rollout with auto-rollback",
    )
    pro.add_argument("--driver", required=True, help="Patch driver to execute across stages")
    pro.add_argument("--spec", required=True, help="JSON spec string or path to JSON spec file")
    pro.add_argument("--canary", default="", help="Comma-separated canary targets")
    pro.add_argument("--ring", default="", help="Comma-separated ring targets")
    pro.add_argument("--prod", default="", help="Comma-separated prod targets (approval-gated)")
    pro.add_argument("--bake-seconds", type=float, default=0.0, help="Bake window duration in seconds")
    pro.add_argument("--bake-checks", type=int, default=1, help="Number of health checks during bake")
    pro.add_argument("--health-url", default=None, help="Optional HTTP GET healthcheck oracle URL")
    pro.add_argument("--include-prod", action="store_true", help="Include prod stage (requires approval)")
    pro.add_argument("--prod-approved", action="store_true", help="Explicit human sign-off for prod")
    pro.add_argument("--approval-card-id", default="", help="Decision Card ID approving prod rollout")
    pro.add_argument("--receipt-out", default=None, help="Optional path to write CycloneDX VEX receipt JSON")
    pro.add_argument("--awdit-log", default=None, help="Optional awdit hash-chained ledger path")

    # export-awpack
    pe = sub.add_parser("export-awpack", help="Package verified patches as a signed .awpack bundle")
    pe.add_argument("source", nargs="?", default=None, help="URL, directory, or JSON bundle (default: live :8240)")
    pe.add_argument("--out", "-o", required=True, help="Output directory for .awpack and sidecars")
    pe.add_argument("--pack-id", default="awpatch.rules", help="ToolPack id (default: awpatch.rules)")
    pe.add_argument("--version", default="0.2.0", help="Semver version (default: 0.2.0)")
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


def _split_csv(val: Optional[str]) -> List[str]:
    return [t.strip() for t in str(val or "").split(",") if t.strip()]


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

        if args.command == "drivers":
            print(json.dumps({"ok": True, "drivers": list_drivers()}, indent=2, sort_keys=True))
            return 0

        if args.command == "plan":
            spec = _load_spec_arg(args.spec)
            res = plan_change(args.driver, spec)
            print(json.dumps(res, indent=2, sort_keys=True))
            return 0 if res.get("ok") else 1

        if args.command == "preflight":
            policy = DiskHeadroomPolicy(
                min_free_bytes=max(0, int(args.min_free_mb)) * 1024 * 1024,
                min_free_percent=float(args.min_free_pct),
                min_free_inodes=int(args.min_free_inodes),
                required_bytes=int(args.required_bytes),
            )
            res = run_preflight(
                args.target_path,
                required_bytes=int(args.required_bytes),
                headroom_policy=policy,
                create_snapshot=bool(args.snapshot),
                snapshot_store=args.snapshot_store,
                snapshot_label=args.label,
                signing_key_path=args.signing_key,
                targets=_split_csv(args.targets) or None,
                include_prod=args.include_prod,
                prod_approved=args.prod_approved,
                approval_card_id=args.approval_card_id,
            )
            print(json.dumps(res, indent=2, sort_keys=True))
            return 0 if res.get("ok") else 1

        if args.command == "apply":
            targets = _split_csv(args.targets) or None
            if args.driver:
                spec = _load_spec_arg(args.spec)
                if targets is not None:
                    spec.setdefault("targets", targets)
                if args.include_prod:
                    spec["include_prod"] = True
                if args.prod_approved:
                    spec["prod_approved"] = True
                if args.approval_card_id:
                    spec["approval_card_id"] = args.approval_card_id
                res = apply_change(args.driver, spec)
                driver_name = args.driver
            else:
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
                driver_name = "microsec-rules"

            if args.receipt_out or args.awdit_log:
                vex = build_cyclonedx_vex_receipt(driver=driver_name, apply_result=res)
                emitted = emit_receipt(
                    vex, output_path=args.receipt_out, awdit_log_path=args.awdit_log
                )
                res = {**res, "vex_receipt": emitted}

            print(json.dumps(res, indent=2, sort_keys=True))
            return 0 if res.get("ok") else 1

        if args.command == "rollback":
            if args.driver:
                spec = _load_spec_arg(args.spec)
                if args.snapshot_id:
                    spec["snapshot_id"] = args.snapshot_id
                if args.expect_key:
                    spec["expect_key"] = args.expect_key
                res = rollback_change(args.driver, spec)
            else:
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

        if args.command == "rollout":
            spec = _load_spec_arg(args.spec)
            drv = get_driver(args.driver)

            def _apply_stage(stage: str, stage_targets: Any, _ctx: Dict[str, Any]) -> Dict[str, Any]:
                stage_spec = {
                    **spec,
                    "targets": list(stage_targets),
                    "include_prod": (args.include_prod if stage == "prod" else False),
                    "prod_approved": args.prod_approved,
                    "approval_card_id": args.approval_card_id,
                }
                return drv.apply(stage_spec)

            def _rollback_stage(
                _stage: str, _t: Any, receipt: Dict[str, Any], _ctx: Dict[str, Any]
            ) -> Dict[str, Any]:
                return drv.rollback(receipt)

            oracle = (
                make_http_health_oracle(args.health_url)
                if args.health_url
                else (lambda _s, _t, _c: {"healthy": True, "ok": True})
            )
            res = execute_rollout(
                apply_fn=_apply_stage,
                rollback_fn=_rollback_stage,
                health_oracle=oracle,
                canary_targets=_split_csv(args.canary),
                ring_targets=_split_csv(args.ring),
                prod_targets=_split_csv(args.prod),
                bake_seconds=args.bake_seconds,
                bake_checks=args.bake_checks,
                include_prod=args.include_prod,
                prod_approved=args.prod_approved,
                approval_card_id=args.approval_card_id,
            )
            if args.receipt_out or args.awdit_log:
                vex = build_cyclonedx_vex_receipt(
                    driver=args.driver,
                    apply_result={"ok": res["ok"], "status": res["status"]},
                    rollout=res,
                )
                emitted = emit_receipt(
                    vex, output_path=args.receipt_out, awdit_log_path=args.awdit_log
                )
                res = {**res, "vex_receipt": emitted}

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
