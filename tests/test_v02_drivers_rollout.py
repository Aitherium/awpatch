"""Comprehensive hermetic unit & integration tests for awpatch v0.2.0.

Covers:
  - Pluggable patch driver registry & all 5 drivers (microsec-rules, config-dropin,
    os-pkg, container-oci, binary-wheel)
  - Pre-flight disk headroom checks (bytes, percent, inodes, awstorage/stdlib fallback)
  - Pre-flight snapshots & verified atomic restore (tamper fail-closed)
  - Progressive rollout state machine (canary -> bake -> ring -> prod, auto-rollback)
  - Signed CycloneDX 1.5 delta + VEX receipts & awdit/stdlib ledger emission
  - v0.2.0 CLI subcommands (drivers, plan, preflight, rollout, apply/rollback --driver)
"""

from __future__ import annotations

import hashlib
import json
import struct
import sys
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Sequence, Tuple

import pytest
from awseal import keys as awseal_keys
from awseal import seal as awseal_mod

_PKG_DIR = str(Path(__file__).resolve().parents[1])
if sys.path[:1] != [_PKG_DIR]:
    sys.path.insert(0, _PKG_DIR)

from awpatch import (
    AwpatchError,
    BinaryWheelDriver,
    ConfigDropinDriver,
    ContainerOciDriver,
    DiskHeadroomPolicy,
    MicrosecRulesDriver,
    OsPkgDriver,
    PatchDriver,
    __version__,
    apply_change,
    build_cyclonedx_vex_receipt,
    check_disk_headroom,
    create_preflight_snapshot,
    emit_receipt,
    execute_rollout,
    get_driver,
    list_drivers,
    make_error_rate_oracle,
    make_http_health_oracle,
    plan_change,
    register_driver,
    restore_preflight_snapshot,
    rollback_change,
    run_preflight,
    verify_vex_receipt,
)
from awpatch.cli import main as cli_main


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _make_minimal_elf64(*, include_interp: bool = False, include_dynamic: bool = False) -> bytes:
    """Build a minimal structurally valid little-endian ELF64 with PT_LOAD (+ optional PT_INTERP/PT_DYNAMIC)."""
    phdrs: List[int] = [1]  # PT_LOAD
    if include_interp:
        phdrs.append(3)  # PT_INTERP
    if include_dynamic:
        phdrs.append(2)  # PT_DYNAMIC

    e_ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    ehdr = (
        e_ident
        + struct.pack("<HHIQQQIHHHHHH", 2, 62, 1, 0x400000, 64, 0, 0, 64, 56, len(phdrs), 0, 0, 0)
    )
    assert len(ehdr) == 64
    ph_bytes = b"".join(struct.pack("<IIQQQQQQ", pt, 5, 0, 0x400000, 0x400000, 128, 128, 4096) for pt in phdrs)
    return ehdr + ph_bytes


def _make_wheel(path: Path, *, unsafe_entry: bool = False) -> bytes:
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("demo_pkg/__init__.py", "__version__ = '1.0.0'\n")
        zf.writestr("demo_pkg-1.0.0.dist-info/METADATA", "Metadata-Version: 2.1\nName: demo-pkg\nVersion: 1.0.0\n")
        zf.writestr("demo_pkg-1.0.0.dist-info/RECORD", "demo_pkg/__init__.py,,\n")
        if unsafe_entry:
            zf.writestr("../escape.py", "bad = True\n")
    return path.read_bytes()


def _make_signed_rule_bundle(tmp_path: Path, *, key_path: Path, bundle_id: str = "drv-v1") -> Tuple[Dict[str, Any], str]:
    stage = tmp_path / f"stage-{bundle_id}"
    stage.mkdir(parents=True, exist_ok=True)
    rec = {
        "advisory_id": "AITH-ADV-2026-9901",
        "rule_id": "RULE-9901",
        "verified": True,
        "status": "verified_red_patch_green",
        "checks": {
            "pre_patch_exploited": True,
            "post_patch_attacker_blocked": True,
            "post_patch_rotated_ip_blocked": True,
            "post_patch_benign_preserved": True,
        },
    }
    files_raw = {"active_rules.json": json.dumps([rec], indent=2) + "\n"}
    (stage / "active_rules.json").write_text(files_raw["active_rules.json"], encoding="utf-8")
    seal = awseal_mod.sign(stage, key_path=key_path, subject=f"microsec:{bundle_id}")
    bundle = {
        "bundle_id": bundle_id,
        "signer_public_key_hex": seal.public_key,
        "awseal": seal.to_dict(),
        "files_raw": files_raw,
        "patches": [rec],
    }
    return bundle, seal.public_key


# ---------------------------------------------------------------------------
# 1. Preflight Headroom & Snapshot Coupling
# ---------------------------------------------------------------------------


def test_preflight_disk_headroom_enforces_bytes_percent_and_inodes(tmp_path: Path) -> None:
    ok_res = check_disk_headroom(
        tmp_path,
        min_free_bytes=100 * 1024 * 1024,
        min_free_percent=5.0,
        min_free_inodes=500,
        required_bytes=10 * 1024 * 1024,
        disk_usage_fn=lambda _p: {"total": 10 * 1024**3, "used": 2 * 1024**3, "free": 8 * 1024**3},
        statvfs_fn=lambda _p: {"f_files": 100000, "f_favail": 90000},
        use_awstorage=False,
    )
    assert ok_res["ok"] is True
    assert ok_res["backend"] == "stdlib"

    # Low free bytes (after subtracting required_bytes) refuses
    low_bytes = check_disk_headroom(
        tmp_path,
        min_free_bytes=500 * 1024 * 1024,
        min_free_percent=1.0,
        min_free_inodes=10,
        required_bytes=200 * 1024 * 1024,
        disk_usage_fn=lambda _p: {"total": 10 * 1024**3, "used": 9400 * 1024**2, "free": 600 * 1024**2},
        statvfs_fn=lambda _p: {"f_files": 10000, "f_favail": 5000},
        use_awstorage=False,
    )
    assert low_bytes["ok"] is False
    assert low_bytes["status"] == "insufficient_headroom"
    assert any("free disk space" in e for e in low_bytes["errors"])

    # Low free percent refuses
    low_pct = check_disk_headroom(
        tmp_path,
        min_free_bytes=1024,
        min_free_percent=10.0,
        min_free_inodes=10,
        disk_usage_fn=lambda _p: {"total": 100 * 1024**3, "used": 95 * 1024**3, "free": 5 * 1024**3},
        statvfs_fn=lambda _p: {"f_files": 10000, "f_favail": 5000},
        use_awstorage=False,
    )
    assert low_pct["ok"] is False
    assert any("free disk percent" in e for e in low_pct["errors"])

    # Low free inodes refuses
    low_inodes = check_disk_headroom(
        tmp_path,
        min_free_bytes=1024,
        min_free_percent=1.0,
        min_free_inodes=5000,
        disk_usage_fn=lambda _p: {"total": 100 * 1024**3, "used": 10 * 1024**3, "free": 90 * 1024**3},
        statvfs_fn=lambda _p: {"f_files": 100000, "f_favail": 120},
        use_awstorage=False,
    )
    assert low_inodes["ok"] is False
    assert any("free inodes" in e for e in low_inodes["errors"])

    # Probe OSError fails closed
    def _boom(_p: Any) -> Any:
        raise OSError("disk offline")

    err_res = check_disk_headroom(tmp_path, disk_usage_fn=_boom, use_awstorage=False)
    assert err_res["ok"] is False
    assert err_res["status"] == "headroom_probe_failed"


def test_preflight_snapshot_restore_and_tamper_refusal(tmp_path: Path) -> None:
    key = awseal_keys.generate(tmp_path / "snap.key")
    cfg = tmp_path / "sshd_config.d" / "99-hardening.conf"
    cfg.parent.mkdir(parents=True)
    original = b"PermitRootLogin no\nPasswordAuthentication no\n"
    cfg.write_bytes(original)
    store = tmp_path / "snaps"

    snap = create_preflight_snapshot(
        cfg,
        snapshot_store=store,
        label="pre-sshd-01",
        signing_key_path=key,
        prefer_awrecover=False,
    )
    assert snap["ok"] is True
    assert snap["sealed"] is True
    pub_hex = snap["signer_public_key_hex"]

    # Mutate file, then restore atomically
    cfg.write_bytes(b"PermitRootLogin yes\n")
    rb = restore_preflight_snapshot("pre-sshd-01", snapshot_store=store, expect_key=pub_hex)
    assert rb["ok"] is True, rb
    assert cfg.read_bytes() == original

    # 1-byte tamper in snapshot payload MUST fail closed
    snap_payload = store / "pre-sshd-01" / "payload" / cfg.name
    snap_payload.write_bytes(original + b" ")
    rb_bad = restore_preflight_snapshot("pre-sshd-01", snapshot_store=store, expect_key=pub_hex)
    assert rb_bad["ok"] is False
    assert rb_bad["status"] == "snapshot_tampered"

    # Path traversal label refused
    rb_trav = restore_preflight_snapshot("../../etc/passwd", snapshot_store=store)
    assert rb_trav["ok"] is False
    assert rb_trav["status"] == "snapshot_unsafe_id"

    # Non-existent target snapshot cleanly deletes newly created file on restore
    new_file = tmp_path / "new-dropin.conf"
    snap_new = create_preflight_snapshot(new_file, snapshot_store=store, label="pre-new")
    assert snap_new["existed"] is False
    new_file.write_text("created\n", encoding="utf-8")
    rb_new = restore_preflight_snapshot("pre-new", snapshot_store=store)
    assert rb_new["ok"] is True
    assert not new_file.exists()


def test_run_preflight_blocks_prod_and_low_disk_before_snapshot(tmp_path: Path) -> None:
    target = tmp_path / "app.conf"
    target.write_text("v1\n", encoding="utf-8")
    store = tmp_path / "snaps"

    # Unapproved prod refused before snapshot
    r_prod = run_preflight(target, targets=["prod-node-01"], snapshot_store=store)
    assert r_prod["ok"] is False
    assert r_prod["status"] == "awaiting_prod_approval"
    assert not store.exists()

    # Low disk refused before snapshot
    r_disk = run_preflight(
        target,
        snapshot_store=store,
        headroom_policy=DiskHeadroomPolicy(min_free_bytes=10 * 1024**3),
        disk_usage_fn=lambda _p: {"total": 20 * 1024**3, "used": 19 * 1024**3, "free": 1 * 1024**3},
        statvfs_fn=lambda _p: {"f_files": 10000, "f_favail": 9000},
        use_awstorage=False,
    )
    assert r_disk["ok"] is False
    assert r_disk["status"] == "insufficient_headroom"
    assert not store.exists()


# ---------------------------------------------------------------------------
# 2. Driver Registry & All 5 Patch Drivers
# ---------------------------------------------------------------------------


def test_driver_registry_contains_all_five_builtin_drivers() -> None:
    names = [d["name"] for d in list_drivers()]
    for expected in ("binary-wheel", "config-dropin", "container-oci", "microsec-rules", "os-pkg"):
        assert expected in names
        drv = get_driver(expected)
        assert isinstance(drv, PatchDriver)

    with pytest.raises(AwpatchError):
        get_driver("nonexistent-driver")

    class _DummyDriver:
        name = "custom-test-drv"
        description = "Custom test driver"

        def plan(self, spec: Dict[str, Any]) -> Dict[str, Any]:
            return {"ok": True}

        def preflight(self, spec: Dict[str, Any]) -> Dict[str, Any]:
            return {"ok": True}

        def apply(self, spec: Dict[str, Any]) -> Dict[str, Any]:
            return {"ok": True}

        def verify(self, spec: Dict[str, Any]) -> Dict[str, Any]:
            return {"ok": True}

        def rollback(self, receipt_or_spec: Dict[str, Any]) -> Dict[str, Any]:
            return {"ok": True}

    register_driver(_DummyDriver(), overwrite=True)
    assert get_driver("custom-test-drv").name == "custom-test-drv"
    with pytest.raises(AwpatchError):
        register_driver(_DummyDriver(), overwrite=False)


def test_microsec_rules_driver_roundtrip_and_low_disk_refusal(tmp_path: Path) -> None:
    key = awseal_keys.generate(tmp_path / "ms.key")
    b1, pub = _make_signed_rule_bundle(tmp_path, key_path=key, bundle_id="ms-v1")
    b2, _ = _make_signed_rule_bundle(tmp_path, key_path=key, bundle_id="ms-v2")
    policy_dir = tmp_path / "policy"

    drv = MicrosecRulesDriver()
    # Low disk refuses apply before mutating disk
    denied = drv.apply(
        {
            "bundle": b1,
            "expect_key": pub,
            "policy_dir": policy_dir,
            "local_only": True,
            "headroom_policy": {"min_free_bytes": 50 * 1024**3},
            "disk_usage_fn": lambda _p: {"total": 100 * 1024**3, "used": 99 * 1024**3, "free": 1 * 1024**3},
            "statvfs_fn": lambda _p: {"f_files": 10000, "f_favail": 9000},
            "use_awstorage": False,
        }
    )
    assert denied["ok"] is False
    assert denied["status"] == "insufficient_headroom"
    assert not policy_dir.exists()

    good_disk = {
        "headroom_policy": {"min_free_bytes": 1024, "min_free_percent": 0.1, "min_free_inodes": 1},
        "disk_usage_fn": lambda _p: {"total": 100 * 1024**3, "used": 10 * 1024**3, "free": 90 * 1024**3},
        "statvfs_fn": lambda _p: {"f_files": 100000, "f_favail": 90000},
        "use_awstorage": False,
    }
    p = drv.plan({"bundle": b1, "expect_key": pub, "policy_dir": policy_dir})
    assert p["ok"] is True
    r1 = drv.apply({"bundle": b1, "expect_key": pub, "policy_dir": policy_dir, **good_disk})
    assert r1["ok"] is True and r1["driver"] == "microsec-rules"
    r2 = drv.apply({"bundle": b2, "expect_key": pub, "policy_dir": policy_dir, **good_disk})
    assert r2["ok"] is True and r2["snapshot_id"]
    assert drv.verify({"policy_dir": policy_dir, "expect_key": pub})["ok"] is True
    rb = drv.rollback({"policy_dir": policy_dir, "expect_key": pub})
    assert rb["ok"] is True and rb["bundle_id"] == "ms-v1"


def test_config_dropin_driver_syntax_check_reload_rollback_and_restore(tmp_path: Path) -> None:
    target = tmp_path / "nginx" / "conf.d" / "tls.conf"
    target.parent.mkdir(parents=True)
    old_content = "ssl_protocols TLSv1.2;\n"
    new_content = "ssl_protocols TLSv1.3;\n"
    target.write_text(old_content, encoding="utf-8")
    store = tmp_path / "snaps"

    drv = ConfigDropinDriver()
    disk_opts = {
        "headroom_policy": {"min_free_bytes": 1024, "min_free_percent": 0.1, "min_free_inodes": 1},
        "disk_usage_fn": lambda _p: {"total": 10 * 1024**3, "used": 1 * 1024**3, "free": 9 * 1024**3},
        "statvfs_fn": lambda _p: {"f_files": 10000, "f_favail": 9000},
        "use_awstorage": False,
    }

    # 1. Failing verify_cmd refuses BEFORE os.replace, preserving original file
    seen_verify_paths: List[str] = []

    def _fail_syntax(argv: Sequence[str], _timeout: float) -> Tuple[int, str, str]:
        seen_verify_paths.append(argv[-1])
        return 1, "", "syntax error on line 1"

    bad = drv.apply(
        {
            "target_path": str(target),
            "content": "broken {{{\n",
            "verify_cmd": ["nginx", "-t", "-c", "{path}"],
            "cmd_runner": _fail_syntax,
            "snapshot_store": str(store),
            **disk_opts,
        }
    )
    assert bad["ok"] is False
    assert bad["status"] == "syntax_check_failed"
    assert target.read_text(encoding="utf-8") == old_content
    # Verified on temp staged file, NOT the live target path
    assert seen_verify_paths and seen_verify_paths[0] != str(target)

    # 2. Failing reload_cmd automatically rolls back to original content!
    def _ok_verify_fail_reload(argv: Sequence[str], _timeout: float) -> Tuple[int, str, str]:
        if argv[0] == "nginx":
            return 0, "syntax ok", ""
        return 1, "", "systemctl reload failed"

    reload_fail = drv.apply(
        {
            "target_path": str(target),
            "content": new_content,
            "verify_cmd": ["nginx", "-t", "-c", "{path}"],
            "reload_cmd": ["systemctl", "reload", "nginx"],
            "cmd_runner": _ok_verify_fail_reload,
            "snapshot_store": str(store),
            **disk_opts,
        }
    )
    assert reload_fail["ok"] is False
    assert reload_fail["status"] == "rolled_back_on_reload_failure"
    assert target.read_text(encoding="utf-8") == old_content

    # 3. Clean apply -> verify -> rollback round-trip
    def _all_ok(_argv: Sequence[str], _timeout: float) -> Tuple[int, str, str]:
        return 0, "ok", ""

    applied = apply_change(
        "config-dropin",
        {
            "target_path": str(target),
            "content": new_content,
            "expected_sha256": _sha256(new_content.encode("utf-8")),
            "verify_cmd": ["nginx", "-t", "-c", "{path}"],
            "reload_cmd": ["systemctl", "reload", "nginx"],
            "cmd_runner": _all_ok,
            "snapshot_store": str(store),
            **disk_opts,
        },
    )
    assert applied["ok"] is True, applied
    assert target.read_text(encoding="utf-8") == new_content
    assert drv.verify(
        {"target_path": str(target), "expected_sha256": applied["new_sha256"], "verify_cmd": ["nginx", "-t", "{path}"], "cmd_runner": _all_ok}
    )["ok"] is True

    rb = rollback_change("config-dropin", {**applied, "reload_cmd": ["systemctl", "reload", "nginx"], "cmd_runner": _all_ok})
    assert rb["ok"] is True, rb
    assert target.read_text(encoding="utf-8") == old_content


@pytest.mark.parametrize("manager", ["apt", "dnf", "rpm-ostree", "bootc", "winget", "brew"])
def test_os_pkg_driver_supports_all_six_managers_cve_filter_and_rollback(manager: str) -> None:
    calls: List[List[str]] = []

    def _runner(argv: Sequence[str], _timeout: float) -> Tuple[int, str, str]:
        calls.append(list(argv))
        return 0, f"simulated {argv[0]} ok", ""

    drv = OsPkgDriver()
    spec: Dict[str, Any] = {
        "manager": manager,
        "packages": ["openssl", "curl"],
        "cves": ["CVE-2026-12345"],
        "cve_package_map": {"CVE-2026-12345": ["openssl"]},
        "previous_versions": {"openssl": "3.0.13-1"},
        "cmd_runner": _runner,
        "which_fn": lambda _b: f"/usr/bin/{_b}",
        "headroom_policy": {"min_free_bytes": 1024, "min_free_percent": 0.1, "min_free_inodes": 1},
        "disk_usage_fn": lambda _p: {"total": 50 * 1024**3, "used": 5 * 1024**3, "free": 45 * 1024**3},
        "statvfs_fn": lambda _p: {"f_files": 100000, "f_favail": 90000},
        "use_awstorage": False,
    }

    plan_res = drv.plan(spec)
    assert plan_res["ok"] is True, plan_res
    assert plan_res["manager"] == manager
    # CVE filter narrowed packages to ['openssl']
    assert plan_res["packages"] == ["openssl"]
    if manager == "dnf":
        assert "--cve=CVE-2026-12345" in plan_res["apply_cmd"]

    # Dry-run apply does NOT invoke apply_cmd
    calls.clear()
    dry = drv.apply({**spec, "dry_run": True})
    assert dry["ok"] is True and dry["status"] == "dry_run_planned"
    assert len(calls) == 1  # only plan command ran

    # Real apply + rollback
    calls.clear()
    applied = drv.apply(spec)
    assert applied["ok"] is True, applied
    assert applied["rollback_metadata"]["manager"] == manager
    assert len(calls) == 2  # plan + apply

    rb = drv.rollback({**applied, "cmd_runner": _runner})
    assert rb["ok"] is True, rb
    assert rb["status"] == "rolled_back"


def test_os_pkg_driver_rejects_unsafe_package_and_cve() -> None:
    res = plan_change(
        "os-pkg",
        {
            "manager": "apt",
            "packages": ["openssl; rm -rf /"],
            "cves": ["NOT-A-CVE"],
            "execute_plan": False,
            "which_fn": lambda _b: "/usr/bin/apt-get",
        },
    )
    assert res["ok"] is False
    assert len(res["errors"]) == 2


def test_container_oci_driver_quadlet_compose_and_healthcheck_autorollback(tmp_path: Path) -> None:
    old_digest = "sha256:" + "a" * 64
    new_digest = "sha256:" + "b" * 64
    quadlet = tmp_path / "app.container"
    quadlet.write_text(
        f"[Unit]\nDescription=Demo App\n[Container]\nImage=ghcr.io/example/app@{old_digest}\n",
        encoding="utf-8",
    )
    store = tmp_path / "snaps"
    disk_opts = {
        "headroom_policy": {"min_free_bytes": 1024, "min_free_percent": 0.1, "min_free_inodes": 1},
        "disk_usage_fn": lambda _p: {"total": 20 * 1024**3, "used": 2 * 1024**3, "free": 18 * 1024**3},
        "statvfs_fn": lambda _p: {"f_files": 10000, "f_favail": 9000},
        "use_awstorage": False,
    }
    drv = ContainerOciDriver()

    # Refuses unpinned tag
    bad_tag = drv.plan({"manifest_path": str(quadlet), "new_digest": "latest"})
    assert bad_tag["ok"] is False

    # Healthcheck failure auto-rolls back to old_digest and restarts!
    restarts: List[List[str]] = []

    def _runner(argv: Sequence[str], _t: float) -> Tuple[int, str, str]:
        restarts.append(list(argv))
        return 0, "restarted", ""

    hc_fail = drv.apply(
        {
            "manifest_path": str(quadlet),
            "new_digest": new_digest,
            "restart_cmd": ["systemctl", "restart", "app.service"],
            "cmd_runner": _runner,
            "healthcheck": lambda: {"ok": False, "http": 503},
            "snapshot_store": str(store),
            **disk_opts,
        }
    )
    assert hc_fail["ok"] is False
    assert hc_fail["status"] == "rolled_back_on_healthcheck_failure"
    assert old_digest in quadlet.read_text(encoding="utf-8")
    assert len(restarts) == 2  # restart on apply + restart on rollback

    # Healthy apply + explicit rollback
    applied = drv.apply(
        {
            "manifest_path": str(quadlet),
            "new_digest": new_digest,
            "healthcheck": lambda: True,
            "snapshot_store": str(store),
            **disk_opts,
        }
    )
    assert applied["ok"] is True, applied
    assert new_digest in quadlet.read_text(encoding="utf-8")
    assert drv.verify({"manifest_path": str(quadlet), "expected_digest": new_digest, "healthcheck": lambda: True})["ok"] is True

    rb = drv.rollback(applied)
    assert rb["ok"] is True
    assert old_digest in quadlet.read_text(encoding="utf-8")

    # Compose YAML targeted service rewrite leaves sibling service untouched
    compose = tmp_path / "compose.yml"
    compose.write_text(
        f"services:\n  api:\n    image: ghcr.io/example/api@{old_digest}\n  db:\n    image: postgres:16\n",
        encoding="utf-8",
    )
    comp_applied = drv.apply(
        {
            "manifest_path": str(compose),
            "service": "api",
            "new_digest": new_digest,
            "snapshot_store": str(store),
            **disk_opts,
        }
    )
    assert comp_applied["ok"] is True, comp_applied
    updated_compose = compose.read_text(encoding="utf-8")
    assert f"ghcr.io/example/api@{new_digest}" in updated_compose
    assert "postgres:16" in updated_compose


def test_binary_wheel_driver_elf_wasm_and_wheel_with_rollback(tmp_path: Path) -> None:
    drv = BinaryWheelDriver()
    store = tmp_path / "snaps"
    disk_opts = {
        "headroom_policy": {"min_free_bytes": 1024, "min_free_percent": 0.1, "min_free_inodes": 1},
        "disk_usage_fn": lambda _p: {"total": 20 * 1024**3, "used": 2 * 1024**3, "free": 18 * 1024**3},
        "statvfs_fn": lambda _p: {"f_files": 10000, "f_favail": 9000},
        "use_awstorage": False,
    }

    # 1. Static zero-libc ELF64 succeeds; dynamic ELF64 fails closed
    elf_v1 = tmp_path / "bin_v1"
    elf_v1_bytes = _make_minimal_elf64() + b"\x90" * 16
    elf_v1.write_bytes(elf_v1_bytes)
    elf_v2 = tmp_path / "bin_v2"
    elf_v2_bytes = _make_minimal_elf64() + b"\xcc" * 16
    elf_v2.write_bytes(elf_v2_bytes)
    dyn_elf = tmp_path / "bin_dyn"
    dyn_elf_bytes = _make_minimal_elf64(include_interp=True)
    dyn_elf.write_bytes(dyn_elf_bytes)

    install_bin = tmp_path / "installed" / "tool"
    install_bin.parent.mkdir(parents=True)
    install_bin.write_bytes(elf_v1_bytes)

    bad_dyn = drv.apply(
        {
            "source_path": str(dyn_elf),
            "target_path": str(install_bin),
            "expected_sha256": _sha256(dyn_elf_bytes),
            "snapshot_store": str(store),
            **disk_opts,
        }
    )
    assert bad_dyn["ok"] is False
    assert install_bin.read_bytes() == elf_v1_bytes

    ok_elf = drv.apply(
        {
            "source_path": str(elf_v2),
            "target_path": str(install_bin),
            "expected_sha256": _sha256(elf_v2_bytes),
            "snapshot_store": str(store),
            **disk_opts,
        }
    )
    assert ok_elf["ok"] is True, ok_elf
    assert install_bin.read_bytes() == elf_v2_bytes
    assert drv.verify({"target_path": str(install_bin), "expected_sha256": _sha256(elf_v2_bytes)})["ok"] is True
    rb_elf = drv.rollback(ok_elf)
    assert rb_elf["ok"] is True
    assert install_bin.read_bytes() == elf_v1_bytes

    # 2. WASM v1 valid & invalid
    wasm_src = tmp_path / "mod.wasm"
    wasm_bytes = b"\x00asm\x01\x00\x00\x00\x01\x04\x01\x60\x00\x00"
    wasm_src.write_bytes(wasm_bytes)
    wasm_dst = tmp_path / "installed" / "mod.wasm"
    ok_wasm = drv.apply(
        {
            "source_path": str(wasm_src),
            "target_path": str(wasm_dst),
            "expected_sha256": _sha256(wasm_bytes),
            "snapshot_store": str(store),
            **disk_opts,
        }
    )
    assert ok_wasm["ok"] is True and ok_wasm["artifact_type"] == "wasm"

    # 3. Python wheel valid & zip-traversal refusal
    whl_ok = tmp_path / "demo_pkg-1.0.0-py3-none-any.whl"
    whl_ok_bytes = _make_wheel(whl_ok)
    whl_dst = tmp_path / "wheels" / whl_ok.name
    ok_w = drv.apply(
        {
            "source_path": str(whl_ok),
            "target_path": str(whl_dst),
            "expected_sha256": _sha256(whl_ok_bytes),
            "snapshot_store": str(store),
            **disk_opts,
        }
    )
    assert ok_w["ok"] is True and ok_w["artifact_type"] == "wheel"

    whl_bad = tmp_path / "evil-1.0.0-py3-none-any.whl"
    whl_bad_bytes = _make_wheel(whl_bad, unsafe_entry=True)
    bad_w = drv.plan(
        {
            "source_path": str(whl_bad),
            "target_path": str(whl_dst),
            "expected_sha256": _sha256(whl_bad_bytes),
        }
    )
    assert bad_w["ok"] is False

    # Missing expected_sha256 fails closed
    no_sha = drv.plan({"source_path": str(wasm_src), "target_path": str(wasm_dst)})
    assert no_sha["ok"] is False


# ---------------------------------------------------------------------------
# 3. Progressive Rollout State Machine (canary -> bake -> ring -> prod)
# ---------------------------------------------------------------------------


def test_rollout_full_promotion_prod_guard_and_auto_rollback() -> None:
    applied: List[Tuple[str, List[str]]] = []
    rolled_back: List[str] = []
    sleeps: List[float] = []

    def _apply(stage: str, targets: Sequence[str], _ctx: Dict[str, Any]) -> Dict[str, Any]:
        applied.append((stage, list(targets)))
        return {"ok": True, "stage": stage, "targets": list(targets)}

    def _rollback(stage: str, _t: Sequence[str], _r: Dict[str, Any], _c: Dict[str, Any]) -> Dict[str, Any]:
        rolled_back.append(stage)
        return {"ok": True, "rolled_back": stage}

    # 1. Full promotion succeeds with explicit prod approval
    res_ok = execute_rollout(
        apply_fn=_apply,
        rollback_fn=_rollback,
        health_oracle=make_error_rate_oracle(
            lambda _s, _t: {"baseline_error_rate": 0.005, "current_error_rate": 0.007},
            max_error_rate_delta=0.02,
        ),
        canary_targets=["canary-01"],
        ring_targets=["ring-01", "ring-02"],
        prod_targets=["prod-node-01"],
        bake_seconds=6.0,
        bake_checks=3,
        include_prod=True,
        prod_approved=True,
        approval_card_id="card-9876",
        sleep_fn=sleeps.append,
    )
    assert res_ok["ok"] is True, res_ok
    assert res_ok["completed_stages"] == ["canary", "bake", "ring", "prod"]
    assert sleeps == [2.0, 2.0, 2.0]
    assert rolled_back == []

    # 2. Unapproved prod halts cleanly BEFORE touching prod
    applied.clear()
    res_blocked = execute_rollout(
        apply_fn=_apply,
        rollback_fn=_rollback,
        canary_targets=["canary-01"],
        ring_targets=["ring-01"],
        prod_targets=["prod-node-01"],
        include_prod=True,
        prod_approved=True,
        approval_card_id="",  # missing card ID -> fail closed!
        sleep_fn=lambda _s: None,
    )
    assert res_blocked["ok"] is False
    assert res_blocked["status"] == "awaiting_prod_approval"
    assert res_blocked["failed_stage"] == "prod"
    assert [s for s, _ in applied] == ["canary", "ring"]

    # 3. Bake error-rate spike (awlog oracle) triggers automatic canary rollback
    applied.clear()
    rolled_back.clear()
    err_oracle = make_error_rate_oracle(
        lambda stage, _t: {
            "baseline_error_rate": 0.01,
            "current_error_rate": 0.12 if stage == "bake" else 0.01,
        },
        max_error_rate_delta=0.02,
    )
    res_bake_fail = execute_rollout(
        apply_fn=_apply,
        rollback_fn=_rollback,
        health_oracle=err_oracle,
        canary_targets=["canary-01"],
        ring_targets=["ring-01"],
        bake_seconds=1.0,
        bake_checks=2,
        sleep_fn=lambda _s: None,
    )
    assert res_bake_fail["ok"] is False
    assert res_bake_fail["status"] == "rolled_back"
    assert res_bake_fail["failed_stage"] == "bake"
    assert rolled_back == ["canary"]

    # 4. Ring health failure rolls back ring AND canary in LIFO order
    applied.clear()
    rolled_back.clear()
    res_ring_fail = execute_rollout(
        apply_fn=_apply,
        rollback_fn=_rollback,
        health_oracle=lambda stage, _t, _c: {"healthy": stage != "ring"},
        canary_targets=["canary-01"],
        ring_targets=["ring-01"],
        sleep_fn=lambda _s: None,
    )
    assert res_ring_fail["ok"] is False
    assert res_ring_fail["status"] == "rolled_back"
    assert rolled_back == ["ring", "canary"]


def test_http_health_oracle() -> None:
    class _FakeResp:
        def __init__(self, status: int) -> None:
            self.status = status

        def __enter__(self) -> "_FakeResp":
            return self

        def __exit__(self, *_a: Any) -> None:
            return None

    oracle_ok = make_http_health_oracle(
        "http://127.0.0.1:9999/health", opener=lambda _req, timeout=5.0: _FakeResp(200)
    )
    assert oracle_ok("canary", ["c1"], {})["healthy"] is True

    oracle_bad = make_http_health_oracle(
        "http://127.0.0.1:9999/health", opener=lambda _req, timeout=5.0: _FakeResp(503)
    )
    assert oracle_bad("canary", ["c1"], {})["healthy"] is False


# ---------------------------------------------------------------------------
# 4. CycloneDX VEX Receipts & awdit Emission
# ---------------------------------------------------------------------------


def test_cyclonedx_vex_receipt_deterministic_signed_and_emitted(tmp_path: Path) -> None:
    key = awseal_keys.generate(tmp_path / "vex.key")
    bundle, pub = _make_signed_rule_bundle(tmp_path, key_path=key, bundle_id="vex-b1")
    ver = MicrosecRulesDriver().verify({"bundle": bundle, "expect_key": pub})
    apply_res = {
        "ok": True,
        "status": "applied",
        "bundle_id": "vex-b1",
        "mode": "enforce",
        "snapshot_id": "snap-20270101-abcd",
        "verification": ver,
    }

    r1 = build_cyclonedx_vex_receipt(
        driver="microsec-rules",
        apply_result=apply_res,
        timestamp_utc="2027-01-01T12:00:00Z",
        signing_key_path=key,
    )
    r2 = build_cyclonedx_vex_receipt(
        driver="microsec-rules",
        apply_result=apply_res,
        timestamp_utc="2027-01-01T12:00:00Z",
        signing_key_path=key,
    )
    assert r1["bomFormat"] == "CycloneDX"
    assert r1["specVersion"] == "1.5"
    assert r1["serialNumber"] == r2["serialNumber"]
    assert r1["awpatch_attestation"]["receipt_sha256"] == r2["awpatch_attestation"]["receipt_sha256"]
    assert r1["awpatch_attestation"]["snapshot_id"] == "snap-20270101-abcd"
    assert r1["awpatch_attestation"]["red_patch_green_verified"] is True
    assert r1["vulnerabilities"][0]["id"] == "AITH-ADV-2026-9901"
    assert r1["vulnerabilities"][0]["analysis"]["state"] == "resolved"

    # Signature verifies cleanly & fails closed on 1-byte tamper
    assert verify_vex_receipt(r1, expect_key=pub)["ok"] is True
    assert verify_vex_receipt(r1, expect_key="00" * 32)["ok"] is False
    tampered = json.loads(json.dumps(r1))
    tampered["awpatch_attestation"]["snapshot_id"] = "snap-forged"
    assert verify_vex_receipt(tampered, expect_key=pub)["ok"] is False

    # Emit to disk + fallback hash-chained JSONL ledger
    out_file = tmp_path / "receipt.cdx.json"
    log_file = tmp_path / "audit.jsonl"
    emitted = emit_receipt(r1, output_path=out_file, awdit_log_path=log_file, use_awdit=False)
    assert emitted["ok"] is True
    assert out_file.is_file()
    assert emitted["awdit_backend"] == "stdlib_jsonl"
    assert len(emitted["awdit_hash"]) == 64

    # Emit second entry to verify chain advances
    emitted2 = emit_receipt(r2, awdit_log_path=log_file, use_awdit=False)
    lines = [json.loads(ln) for ln in log_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(lines) == 2
    assert lines[1]["prev"] == lines[0]["hash"] == emitted["awdit_hash"]
    assert lines[1]["hash"] == emitted2["awdit_hash"]


# ---------------------------------------------------------------------------
# 5. CLI Subcommands (v0.2.0)
# ---------------------------------------------------------------------------


def test_cli_v02_subcommands_end_to_end(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert __version__ == "0.2.0"

    # drivers
    assert cli_main(["drivers"]) == 0
    drv_out = json.loads(capsys.readouterr().out)
    assert drv_out["ok"] is True
    assert len(drv_out["drivers"]) >= 5

    # preflight with low floor + snapshot
    target = tmp_path / "sysctl.conf"
    target.write_text("net.ipv4.ip_forward = 0\n", encoding="utf-8")
    snap_store = tmp_path / "cli-snaps"
    assert (
        cli_main(
            [
                "preflight",
                str(target),
                "--min-free-mb",
                "1",
                "--min-free-pct",
                "0.1",
                "--min-free-inodes",
                "1",
                "--snapshot",
                "--snapshot-store",
                str(snap_store),
                "--label",
                "cli-snap-1",
            ]
        )
        == 0
    )
    pf_out = json.loads(capsys.readouterr().out)
    assert pf_out["ok"] is True
    assert pf_out["snapshot_id"] == "cli-snap-1"

    # plan + apply --driver config-dropin + receipt + awdit log + rollback --driver
    spec_file = tmp_path / "dropin-spec.json"
    spec_file.write_text(
        json.dumps(
            {
                "target_path": str(target),
                "content": "net.ipv4.ip_forward = 1\n",
                "snapshot_store": str(snap_store),
                "headroom_policy": {"min_free_bytes": 1, "min_free_percent": 0.01, "min_free_inodes": 1},
            }
        ),
        encoding="utf-8",
    )
    assert cli_main(["plan", "--driver", "config-dropin", "--spec", str(spec_file)]) == 0
    plan_out = json.loads(capsys.readouterr().out)
    assert plan_out["ok"] is True and plan_out["changed"] is True

    receipt_path = tmp_path / "cli-vex.json"
    audit_path = tmp_path / "cli-audit.log"
    assert (
        cli_main(
            [
                "apply",
                "--driver",
                "config-dropin",
                "--spec",
                str(spec_file),
                "--receipt-out",
                str(receipt_path),
                "--awdit-log",
                str(audit_path),
            ]
        )
        == 0
    )
    apply_out = json.loads(capsys.readouterr().out)
    assert apply_out["ok"] is True
    assert target.read_text(encoding="utf-8") == "net.ipv4.ip_forward = 1\n"
    assert receipt_path.is_file()
    assert audit_path.is_file()

    # Rollback via CLI --driver
    rb_spec = tmp_path / "rb-spec.json"
    rb_spec.write_text(json.dumps(apply_out), encoding="utf-8")
    assert cli_main(["rollback", "--driver", "config-dropin", "--spec", str(rb_spec)]) == 0
    rb_out = json.loads(capsys.readouterr().out)
    assert rb_out["ok"] is True
    assert target.read_text(encoding="utf-8") == "net.ipv4.ip_forward = 0\n"

    # rollout CLI (canary -> bake -> ring, plus prod block test)
    assert (
        cli_main(
            [
                "rollout",
                "--driver",
                "config-dropin",
                "--spec",
                str(spec_file),
                "--canary",
                "canary-1",
                "--ring",
                "ring-1",
                "--bake-seconds",
                "0",
                "--bake-checks",
                "1",
            ]
        )
        == 0
    )
    roll_out = json.loads(capsys.readouterr().out)
    assert roll_out["ok"] is True
    assert roll_out["completed_stages"] == ["canary", "bake", "ring"]

    # Unapproved prod via rollout CLI exits 1
    assert (
        cli_main(
            [
                "rollout",
                "--driver",
                "config-dropin",
                "--spec",
                str(spec_file),
                "--canary",
                "canary-1",
                "--prod",
                "prod-node-01",
            ]
        )
        == 1
    )
    roll_prod_out = json.loads(capsys.readouterr().out)
    assert roll_prod_out["status"] == "awaiting_prod_approval"

    # --self-test passes all v0.1 + v0.2 checks
    assert cli_main(["--self-test"]) == 0
    st_out = json.loads(capsys.readouterr().out)
    assert st_out["ok"] is True and st_out["version"] == "0.2.0"
