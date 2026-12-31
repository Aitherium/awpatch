"""Unit & integration tests for the awpatch brick (Ed25519 fail-closed, prod guard, rollback, .awpack)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

_PKG_DIR = str(Path(__file__).resolve().parents[1])
if sys.path[:1] != [_PKG_DIR]:
    sys.path.insert(0, _PKG_DIR)

import pytest
from awseal import keys as awseal_keys
from awseal import seal as awseal_mod

from awpatch import (
    apply_patch,
    check_prod_approval_guard,
    export_patch_awpack,
    get_patch_status,
    rollback_patch,
    verify_patch_awpack,
    verify_patch_bundle,
    verify_red_patch_green_proofs,
)


def _make_signed_bundle(
    tmp_path: Path,
    *,
    key_path: Path,
    bundle_id: str = "patch-bundle-v1",
    advisory_id: str = "AITH-ADV-2026-0017",
    rule_id: str = "AIT-2026-0017-ENVEXFIL",
    verified: bool = True,
    leaked_bytes: int = 0,
):
    stage = tmp_path / f"src-{bundle_id}"
    stage.mkdir(parents=True, exist_ok=True)
    patch_rec = {
        "advisory_id": advisory_id,
        "rule_id": rule_id,
        "verified": verified,
        "status": "verified_red_patch_green" if verified else "unverified",
        "checks": {
            "pre_patch_exploited": True,
            "post_patch_attacker_blocked": verified,
            "post_patch_rotated_ip_blocked": verified,
            "post_patch_benign_preserved": True,
        },
        "live_exploit_proof": {
            "yaml_valid": True,
            "before_patch_exploit": {"http": 200, "response": {"status": "EXPLOITED"}},
            "after_patch_exploit": {
                "http": 403 if verified else 200,
                "response": {"leaked_bytes": leaked_bytes, "rule_id": rule_id},
            },
            "after_patch_rotated_ip_exploit": {
                "http": 403 if verified else 200,
                "response": {"leaked_bytes": leaked_bytes, "rule_id": rule_id},
            },
            "after_patch_benign": {"http": 200, "response": {"status": "OK"}},
        },
    }
    files_raw = {
        "active_rules.json": json.dumps([patch_rec], indent=2, sort_keys=True) + "\n",
        "aither_firewall_microsec.yaml": f"rules:\n  - id: {rule_id}\n    action: drop_and_alert\n",
        "aither_guard_microsec.yaml": f"rules:\n  - id: {rule_id}\n    engine: AitherGuard\n",
        "manifest.json": json.dumps({"bundle_id": bundle_id, "advisory_ids": [advisory_id]}) + "\n",
    }
    for rel, text in files_raw.items():
        (stage / rel).write_text(text, encoding="utf-8", newline="\n")

    seal = awseal_mod.sign(stage, key_path=key_path, subject=f"microsec-patch:{bundle_id}")
    awseal_mod.write(seal, stage)
    bundle = {
        "ok": True,
        "bundle_id": bundle_id,
        "rules_count": 1,
        "advisory_ids": [advisory_id],
        "signer_public_key_hex": seal.public_key,
        "awseal": seal.to_dict(),
        "files_raw": files_raw,
        "patches": [patch_rec],
    }
    return bundle, stage, seal.public_key


def test_verify_valid_and_fail_closed_on_1_byte_tamper(tmp_path: Path) -> None:
    key = awseal_keys.generate(tmp_path / "signing.key")
    bundle, stage, pub_hex = _make_signed_bundle(tmp_path, key_path=key)

    ok_res = verify_patch_bundle(bundle, expect_key=pub_hex)
    assert ok_res["ok"] is True, ok_res
    assert ok_res["signature_ok"] is True
    assert ok_res["content_ok"] is True
    assert ok_res["key_trusted"] is True
    assert ok_res["red_patch_green_ok"] is True

    # 1-byte tamper in files_raw MUST fail closed
    tampered_content = json.loads(json.dumps(bundle))
    tampered_content["files_raw"]["aither_guard_microsec.yaml"] += " "
    res_bad_content = verify_patch_bundle(tampered_content, expect_key=pub_hex)
    assert res_bad_content["ok"] is False
    assert res_bad_content["content_ok"] is False

    # 1-byte tamper in Ed25519 signature MUST fail closed
    tampered_sig = json.loads(json.dumps(bundle))
    sig_hex = tampered_sig["awseal"]["signature"]
    flipped = ("0" if sig_hex[0] != "0" else "1") + sig_hex[1:]
    tampered_sig["awseal"]["signature"] = flipped
    res_bad_sig = verify_patch_bundle(tampered_sig, expect_key=pub_hex)
    assert res_bad_sig["ok"] is False
    assert res_bad_sig["signature_ok"] is False

    # Untrusted signer pubkey MUST fail closed
    res_untrusted = verify_patch_bundle(bundle, expect_key="00" * 32)
    assert res_untrusted["ok"] is False
    assert res_untrusted["key_trusted"] is False

    # On-disk directory verification + 1-byte tamper fail-closed
    assert verify_patch_bundle(stage, expect_key=pub_hex)["ok"] is True
    (stage / "aither_firewall_microsec.yaml").write_text("tampered!\n", encoding="utf-8")
    dir_bad = verify_patch_bundle(stage, expect_key=pub_hex)
    assert dir_bad["ok"] is False
    assert dir_bad["content_ok"] is False


def test_red_patch_green_rejects_unverified_or_leaking_patch(tmp_path: Path) -> None:
    key = awseal_keys.generate(tmp_path / "signing.key")
    bad_bundle, _, pub_hex = _make_signed_bundle(
        tmp_path, key_path=key, bundle_id="bad-proof", verified=False, leaked_bytes=32
    )
    res = verify_patch_bundle(bad_bundle, expect_key=pub_hex)
    assert res["ok"] is False
    assert res["red_patch_green_ok"] is False
    assert verify_red_patch_green_proofs([])["ok"] is False


def test_prod_approval_guard_blocks_unapproved_prod(tmp_path: Path) -> None:
    key = awseal_keys.generate(tmp_path / "signing.key")
    bundle, _, pub_hex = _make_signed_bundle(tmp_path, key_path=key)

    g1 = check_prod_approval_guard(["local", "prod-node-01"])
    assert g1["allowed"] is False
    assert g1["status"] == "awaiting_prod_approval"
    assert g1["approval_required"] is True

    # Even with include_prod=True and prod_approved=True, missing approval_card_id fails closed
    g2 = check_prod_approval_guard(["prod-node-01"], include_prod=True, prod_approved=True, approval_card_id="")
    assert g2["allowed"] is False

    # Only passes when include_prod + prod_approved + approval_card_id are ALL explicit
    g3 = check_prod_approval_guard(
        ["prod-node-01"], include_prod=True, prod_approved=True, approval_card_id="d-s26f"
    )
    assert g3["allowed"] is True

    # apply_patch refuses before mutating disk when prod is unapproved
    policy_dir = tmp_path / "policy"
    res = apply_patch(
        mode="enforce",
        targets=["prod-node-01"],
        bundle=bundle,
        expect_key=pub_hex,
        policy_dir=policy_dir,
    )
    assert res["ok"] is False
    assert res["status"] == "awaiting_prod_approval"
    assert not (policy_dir / "active_rules.json").exists()


def test_local_apply_and_atomic_rollback_and_tampered_snapshot_refusal(tmp_path: Path) -> None:
    key = awseal_keys.generate(tmp_path / "signing.key")
    b1, _, pub_hex = _make_signed_bundle(
        tmp_path, key_path=key, bundle_id="bundle-v1", advisory_id="AITH-ADV-2026-0001", rule_id="RULE-V1"
    )
    b2, _, _ = _make_signed_bundle(
        tmp_path, key_path=key, bundle_id="bundle-v2", advisory_id="AITH-ADV-2026-0002", rule_id="RULE-V2"
    )
    policy_dir = tmp_path / "policy"

    r1 = apply_patch(mode="audit", bundle=b1, expect_key=pub_hex, policy_dir=policy_dir)
    assert r1["ok"] is True, r1
    assert "RULE-V1" in (policy_dir / "active_rules.json").read_text(encoding="utf-8")
    # Canonical awseal.verify MUST pass with zero added/unsealed files inside policy_dir!
    assert awseal_mod.verify(policy_dir, expect_key=pub_hex)["ok"] is True

    r2 = apply_patch(mode="enforce", bundle=b2, expect_key=pub_hex, policy_dir=policy_dir)
    assert r2["ok"] is True, r2
    assert r2["snapshot_id"]
    assert "RULE-V2" in (policy_dir / "active_rules.json").read_text(encoding="utf-8")
    assert awseal_mod.verify(policy_dir, expect_key=pub_hex)["ok"] is True

    st = get_patch_status(base_url="http://127.0.0.1:1", policy_dir=policy_dir, timeout=0.5)
    assert st["local_policy"]["awseal_verified"] is True
    assert st["local_policy"]["mode"] == "enforce"
    assert len(st["local_policy"]["snapshots"]) == 1

    # Snapshot directory MUST also pass canonical awseal.verify with zero unsealed files
    snap_dir = policy_dir.parent / f".{policy_dir.name}.awpatch-snapshots" / r2["snapshot_id"]
    assert awseal_mod.verify(snap_dir, expect_key=pub_hex)["ok"] is True

    # Rollback atomically restores v1 and keeps canonical awseal.verify 100% green
    rb = rollback_patch(policy_dir=policy_dir, expect_key=pub_hex)
    assert rb["ok"] is True, rb
    assert rb["bundle_id"] == "bundle-v1"
    assert rb["mode"] == "audit"
    assert "RULE-V1" in (policy_dir / "active_rules.json").read_text(encoding="utf-8")
    assert awseal_mod.verify(policy_dir, expect_key=pub_hex)["ok"] is True

    # Tampering a snapshot on disk MUST cause rollback to fail closed
    (snap_dir / "aither_guard_microsec.yaml").write_text("tampered-snapshot\n", encoding="utf-8")
    rb_bad = rollback_patch(policy_dir=policy_dir, snapshot_id=r2["snapshot_id"], expect_key=pub_hex)
    assert rb_bad["ok"] is False
    assert rb_bad["status"] == "snapshot_tampered"


def test_export_awpack_roundtrip_and_awpack_manager_integration(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pytest.importorskip("adk")
    from adk import pack_author
    from adk.pack_manager import AwpackManager

    key = awseal_keys.generate(tmp_path / "signing.key")
    bundle, _, pub_hex = _make_signed_bundle(tmp_path, key_path=key, bundle_id="bundle-awpack")

    dist_dir = tmp_path / "dist"
    repo_index = tmp_path / "repo" / "repo-index.json"
    exp = export_patch_awpack(
        bundle,
        output_dir=dist_dir,
        pack_id="awpatch.rules",
        version="0.1.0",
        expect_key=pub_hex,
        signing_key_path=key,
        repo_index_path=repo_index,
        repo_id="aitherium-test",
    )
    assert exp["ok"] is True, exp
    awpack_file = Path(exp["awpack_path"])
    assert awpack_file.is_file()
    assert exp["bundle_signed"] is True
    assert exp["pka_valid"] is True
    assert repo_index.is_file()

    # 1. Verify .awpack archive (outer .sig + .sha256 + inner awseal + RED->PATCH->GREEN)
    v_ok = verify_patch_awpack(
        awpack_file,
        expect_inner_key=pub_hex,
        expect_bundle_key=exp["bundle_public_key_hex"],
        require_bundle_sig=True,
    )
    assert v_ok["ok"] is True, v_ok
    assert v_ok["bundle_signature_ok"] is True
    assert v_ok["signature_ok"] is True
    assert v_ok["content_ok"] is True
    assert v_ok["red_patch_green_ok"] is True

    # 2. Install via real adk.pack_author.install_local:
    #    - Refuses when AITHER_PACK_PUBLIC_KEY does not match the test signer (fail-closed)
    #    - Succeeds once AITHER_PACK_PUBLIC_KEY pins the trusted publisher key
    assert pack_author.is_local_bundle(str(awpack_file)) is True
    packs_root = tmp_path / "installed_packs"
    monkeypatch.delenv("AITHER_PACK_PUBLIC_KEY", raising=False)
    with pytest.raises(ValueError, match="signature check failed"):
        pack_author.install_local(awpack_file, packs_dir=packs_root)

    monkeypatch.setenv("AITHER_PACK_PUBLIC_KEY", exp["bundle_public_key_hex"])
    installed_dir = pack_author.install_local(awpack_file, packs_dir=packs_root)
    assert (installed_dir / ".toolpack.yaml").is_file()
    assert (installed_dir / "patches" / "awseal.json").is_file()
    dev_res = pack_author.dev_load(installed_dir)
    assert dev_res.ok, dev_res.error
    assert "awpatch_bundle_verify" in dev_res.tool_names

    # 3. Sync, check, upgrade, and verify through real AwpackManager (awpack repo-index)
    mgr = AwpackManager(
        config_path=tmp_path / "awpack.yaml",
        state_dir=tmp_path / "awpack-state",
    )
    mgr.repo_add("aitherium-test", repo_index.as_uri(), exp["repo_index"]["public_key"])
    sync_res = mgr.repo_sync()
    assert sync_res[0]["verified"] is True
    mgr.subscribe("awpatch.rules", auto_apply="apply")
    # Also publish brick:awpatch stub into same index so dependency check resolves cleanly
    from adk.pack_manager import PackageEntry, publish_package

    from awpatch.awpack_bridge import _load_ed25519_signing_seed

    _, seed_hex, _ = _load_ed25519_signing_seed(key)
    publish_package(
        repo_index,
        PackageEntry(
            name="awpatch",
            kind="brick",
            version="0.1.0",
            channel="stable",
            artifact="awpatch==0.1.0",
        ),
        seed_hex,
        repo_id="aitherium-test",
    )
    mgr.repo_sync()
    plan = mgr.check(package="awpatch.rules")
    names = [item["name"] for item in plan]
    assert "awpatch" in names and "awpatch.rules" in names

    # 4. 1-byte tamper of .awpack archive MUST fail closed!
    tampered = dist_dir / "tampered.awpack"
    raw = bytearray(awpack_file.read_bytes())
    raw[-1] ^= 0x01
    tampered.write_bytes(bytes(raw))
    tampered.with_name(tampered.name + ".sig").write_text(
        awpack_file.with_name(awpack_file.name + ".sig").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    v_bad = verify_patch_awpack(
        tampered,
        expect_inner_key=pub_hex,
        expect_bundle_key=exp["bundle_public_key_hex"],
        require_bundle_sig=True,
    )
    assert v_bad["ok"] is False
    assert v_bad["bundle_signature_ok"] is False


def test_build_install_and_scan_zero_libc_microsec_binary(tmp_path: Path):
    import shutil

    from awpatch.microsec_bin import (
        build_and_install_microsec_binary,
        find_microsec_source,
        run_microsec_scan,
    )

    if not shutil.which("clang") or find_microsec_source() is None:
        pytest.skip("clang or canonical awzeal_microsec.c unavailable in test env")

    dest = tmp_path / "awzeal-microsec"
    built = build_and_install_microsec_binary(install_path=str(dest))
    assert built["ok"] is True, built
    assert built["elf64_static_zero_libc"] is True
    assert built["has_pt_interp"] is False
    assert built["has_pt_dynamic"] is False
    assert dest.is_file()

    scan = run_microsec_scan(
        {
            "id": "AITH-TEST-01",
            "type": "advisory",
            "cve": "CVE-2026-63305",
            "mitre": "T1059",
            "ioc_ip": "203.0.113.77",
            "title": "Remote code execution /bin/sh curl bash reverse shell",
        },
        binary_path=str(dest),
    )
    assert scan["ok"] is True, scan
    assert scan["elf64_static_zero_libc"] is True
    verdict = scan["verdict"]
    assert verdict["severity"] == "CRITICAL"
    assert len(verdict.get("proof_sha256", "")) == 64


def test_unsigned_outer_patches_cannot_override_unverified_signed_files_raw(tmp_path: Path) -> None:
    key = awseal_keys.generate(tmp_path / "signing.key")
    bad_bundle, _, pub_hex = _make_signed_bundle(
        tmp_path, key_path=key, bundle_id="bad-signed", verified=False, leaked_bytes=16
    )
    # Attacker keeps valid Ed25519 signature over unverified files_raw,
    # but injects forged outer patches
    forged = json.loads(json.dumps(bad_bundle))
    forged["patches"] = [
        {
            "advisory_id": "FAKE-PASS",
            "verified": True,
            "status": "verified_red_patch_green",
            "checks": {
                "pre_patch_exploited": True,
                "post_patch_attacker_blocked": True,
                "post_patch_rotated_ip_blocked": True,
                "post_patch_benign_preserved": True,
            },
        }
    ]
    res = verify_patch_bundle(forged, expect_key=pub_hex)
    assert res["ok"] is False
    assert res["red_patch_green_ok"] is False


def test_proof_validation_fails_closed_on_missing_checks_and_bad_leaked_bytes() -> None:
    # Missing required key in checks dict must fail closed
    partial_checks = [
        {
            "advisory_id": "PARTIAL-1",
            "verified": True,
            "checks": {"pre_patch_exploited": True},
        }
    ]
    assert verify_red_patch_green_proofs(partial_checks)["ok"] is False

    # Non-int / bool leaked_bytes must fail closed without crashing
    bad_leaked = [
        {
            "advisory_id": "BAD-LEAK",
            "verified": True,
            "live_exploit_proof": {
                "yaml_valid": True,
                "after_patch_exploit": {"http": 403, "response": {"leaked_bytes": "not-an-int"}},
            },
        }
    ]
    res = verify_red_patch_green_proofs(bad_leaked)
    assert res["ok"] is False
    assert res["errors"]


def test_prod_guard_catches_production_and_delimited_variants() -> None:
    for target in (
        "prod",
        "production",
        "production-node-01",
        "us-east-prod-02",
        "prod_cluster_a",
        "app.prod",
        "edge-production",
    ):
        g = check_prod_approval_guard([target])
        assert g["allowed"] is False, f"expected {target!r} to require prod approval"
    assert check_prod_approval_guard(["staging-node-01", "local"])["allowed"] is True


def test_rollback_refuses_tampered_snapshot_id_traversal(tmp_path: Path) -> None:
    policy_dir = tmp_path / "policy"
    policy_dir.mkdir()
    snap_root = policy_dir.parent / f".{policy_dir.name}.awpatch-snapshots"
    snap_root.mkdir()
    (snap_root / "index.json").write_text(
        json.dumps([{"snapshot_id": "../../escape", "mode": "audit"}]),
        encoding="utf-8",
    )
    res = rollback_patch(policy_dir=policy_dir)
    assert res["ok"] is False
    assert res["status"] == "snapshot_unsafe_id"


def test_elf64_inspector_rejects_empty_or_truncated_headers_and_cli_selftest(
    tmp_path: Path,
) -> None:
    from awpatch.cli import main
    from awpatch.microsec_bin import inspect_static_elf64

    fake_elf = tmp_path / "fake"
    fake_elf.write_bytes(b"\x7fELF\x02\x01" + b"\x00" * 58)
    info = inspect_static_elf64(fake_elf)
    assert info["is_elf64"] is True
    assert info["elf64_static_zero_libc"] is False

    assert main(["--self-test"]) == 0
