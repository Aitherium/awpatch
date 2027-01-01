"""Pluggable fail-closed Patch Driver architecture and built-in drivers.

Built-in drivers:
  - ``microsec-rules``: Ed25519-signed MicroSec rulepack bundles (backward-compatible v0.1 core)
  - ``config-dropin``: Atomic drop-in / config file deployment with pre-swap syntax check & rollback
  - ``os-pkg``: Cross-platform OS package planner/executor (apt, dnf, rpm-ostree, bootc, winget, brew)
  - ``container-oci``: OCI sha256 digest pin swap for quadlet/compose with healthcheck & auto-rollback
  - ``binary-wheel``: Static ELF64 / WASM / Python wheel drop with SHA-256 verification & rollback
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import tempfile
import urllib.request
import zipfile
from pathlib import Path
from typing import (
    Any,
    Callable,
    Dict,
    List,
    Optional,
    Protocol,
    Sequence,
    Tuple,
    runtime_checkable,
)

from .core import (
    DEFAULT_POLICY_DIR,
    AwpatchError,
    _utc_now,
    apply_patch,
    check_prod_approval_guard,
    rollback_patch,
    verify_patch_bundle,
)
from .microsec_bin import inspect_static_elf64
from .preflight import (
    DiskHeadroomPolicy,
    check_disk_headroom,
    create_preflight_snapshot,
    restore_preflight_snapshot,
)

CommandRunner = Callable[[Sequence[str], float], Tuple[int, str, str]]

_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_OCI_DIGEST_RE = re.compile(r"^sha256:[0-9a-fA-F]{64}$")
_WASM_HEADER = b"\x00asm\x01\x00\x00\x00"
_SAFE_PKG_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+_:@=-]{0,127}$")
_SAFE_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)

OS_PKG_MANAGERS = ("apt", "dnf", "rpm-ostree", "bootc", "winget", "brew")


def _default_cmd_runner(argv: Sequence[str], timeout: float = 60.0) -> Tuple[int, str, str]:
    cp = subprocess.run(
        list(argv),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
    )
    return int(cp.returncode), cp.stdout, cp.stderr


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _resolve_headroom_policy(spec: Dict[str, Any]) -> Optional[DiskHeadroomPolicy]:
    raw = spec.get("headroom_policy")
    if isinstance(raw, DiskHeadroomPolicy):
        return raw
    if isinstance(raw, dict):
        return DiskHeadroomPolicy(
            min_free_bytes=int(raw.get("min_free_bytes", DiskHeadroomPolicy.min_free_bytes)),
            min_free_percent=float(
                raw.get("min_free_percent", DiskHeadroomPolicy.min_free_percent)
            ),
            min_free_inodes=int(raw.get("min_free_inodes", DiskHeadroomPolicy.min_free_inodes)),
            required_bytes=int(raw.get("required_bytes", 0)),
        )
    return None


def _run_spec_prod_guard(spec: Dict[str, Any]) -> Dict[str, Any]:
    return check_prod_approval_guard(
        spec.get("targets"),
        include_prod=bool(spec.get("include_prod", False)),
        prod_approved=bool(spec.get("prod_approved", False)),
        approval_card_id=str(spec.get("approval_card_id") or ""),
    )


def _format_cmd_template(cmd: Sequence[str], *, path: Path) -> List[str]:
    return [str(part).replace("{path}", str(path)) for part in cmd]


@runtime_checkable
class PatchDriver(Protocol):
    """Protocol implemented by every pluggable awpatch change driver."""

    name: str
    description: str

    def plan(self, spec: Dict[str, Any]) -> Dict[str, Any]: ...

    def preflight(self, spec: Dict[str, Any]) -> Dict[str, Any]: ...

    def apply(self, spec: Dict[str, Any]) -> Dict[str, Any]: ...

    def verify(self, spec: Dict[str, Any]) -> Dict[str, Any]: ...

    def rollback(self, receipt_or_spec: Dict[str, Any]) -> Dict[str, Any]: ...


# ---------------------------------------------------------------------------
# 1. microsec-rules driver (100% backward-compatible with v0.1 core)
# ---------------------------------------------------------------------------


class MicrosecRulesDriver:
    """Ed25519-signed MicroSec rulepack driver wrapping awpatch v0.1 core."""

    name = "microsec-rules"
    description = "Ed25519-signed MicroSec security rulepacks with RED->PATCH->GREEN proofs"

    def plan(self, spec: Dict[str, Any]) -> Dict[str, Any]:
        ver = verify_patch_bundle(
            spec.get("bundle"),
            expect_key=spec.get("expect_key"),
            require_red_patch_green=bool(spec.get("require_red_patch_green", True)),
            base_url=spec.get("base_url"),
        )
        return {
            "ok": bool(ver.get("ok")),
            "driver": self.name,
            "mode": str(spec.get("mode") or "audit"),
            "policy_dir": str(spec.get("policy_dir") or DEFAULT_POLICY_DIR),
            "targets": list(spec.get("targets") or []),
            "files": list(ver.get("files_verified") or []),
            "advisory_ids": list((ver.get("red_patch_green") or {}).get("advisory_ids") or []),
            "verification": ver,
            "errors": list(ver.get("errors") or []),
        }

    def preflight(self, spec: Dict[str, Any]) -> Dict[str, Any]:
        guard = _run_spec_prod_guard(spec)
        if not guard["allowed"]:
            return {
                "ok": False,
                "driver": self.name,
                "status": "awaiting_prod_approval",
                "prod_guard": guard,
                "errors": [guard["reason"]],
            }
        plan_res = self.plan(spec)
        if not plan_res["ok"]:
            return {
                "ok": False,
                "driver": self.name,
                "status": "verification_failed",
                "prod_guard": guard,
                "verification": plan_res["verification"],
                "errors": plan_res["errors"],
            }
        headroom = None
        if spec.get("local_only") or spec.get("policy_dir") is not None:
            pdir = Path(spec.get("policy_dir") or DEFAULT_POLICY_DIR)
            headroom = check_disk_headroom(
                pdir,
                policy=_resolve_headroom_policy(spec),
                disk_usage_fn=spec.get("disk_usage_fn"),
                statvfs_fn=spec.get("statvfs_fn"),
                use_awstorage=bool(spec.get("use_awstorage", True)),
            )
            if not headroom["ok"]:
                return {
                    "ok": False,
                    "driver": self.name,
                    "status": headroom["status"],
                    "prod_guard": guard,
                    "headroom": headroom,
                    "errors": headroom["errors"],
                }
        return {
            "ok": True,
            "driver": self.name,
            "status": "preflight_ok",
            "prod_guard": guard,
            "headroom": headroom,
            "verification": plan_res["verification"],
            "errors": [],
        }

    def apply(self, spec: Dict[str, Any]) -> Dict[str, Any]:
        if spec.get("check_headroom", True) and (
            spec.get("local_only") or spec.get("policy_dir") is not None
        ):
            pdir = Path(spec.get("policy_dir") or DEFAULT_POLICY_DIR)
            headroom = check_disk_headroom(
                pdir,
                policy=_resolve_headroom_policy(spec),
                disk_usage_fn=spec.get("disk_usage_fn"),
                statvfs_fn=spec.get("statvfs_fn"),
                use_awstorage=bool(spec.get("use_awstorage", True)),
            )
            if not headroom["ok"]:
                return {
                    "ok": False,
                    "driver": self.name,
                    "status": headroom["status"],
                    "headroom": headroom,
                    "errors": headroom["errors"],
                }
        res = apply_patch(
            mode=str(spec.get("mode") or "audit"),
            targets=spec.get("targets"),
            bundle=spec.get("bundle"),
            expect_key=spec.get("expect_key"),
            require_red_patch_green=bool(spec.get("require_red_patch_green", True)),
            include_prod=bool(spec.get("include_prod", False)),
            prod_approved=bool(spec.get("prod_approved", False)),
            approval_card_id=str(spec.get("approval_card_id") or ""),
            base_url=spec.get("base_url"),
            policy_dir=spec.get("policy_dir"),
            local_only=bool(spec.get("local_only", False)),
        )
        out = dict(res)
        out["driver"] = self.name
        return out

    def verify(self, spec: Dict[str, Any]) -> Dict[str, Any]:
        target = spec.get("bundle") or spec.get("policy_dir")
        res = verify_patch_bundle(
            target,
            expect_key=spec.get("expect_key"),
            require_red_patch_green=bool(spec.get("require_red_patch_green", True)),
            base_url=spec.get("base_url"),
        )
        out = dict(res)
        out["driver"] = self.name
        return out

    def rollback(self, receipt_or_spec: Dict[str, Any]) -> Dict[str, Any]:
        res = rollback_patch(
            snapshot_id=receipt_or_spec.get("snapshot_id") or None,
            mode=receipt_or_spec.get("mode"),
            expect_key=receipt_or_spec.get("expect_key"),
            base_url=receipt_or_spec.get("base_url"),
            policy_dir=receipt_or_spec.get("policy_dir"),
            local_only=bool(
                receipt_or_spec.get("local_only")
                or receipt_or_spec.get("policy_dir") is not None
            ),
        )
        out = dict(res)
        out["driver"] = self.name
        return out


# ---------------------------------------------------------------------------
# 2. config-dropin driver
# ---------------------------------------------------------------------------


def _load_config_payload(spec: Dict[str, Any]) -> bytes:
    if "content" in spec and spec["content"] is not None:
        raw = spec["content"]
        return raw if isinstance(raw, bytes) else str(raw).encode("utf-8")
    if spec.get("source_path"):
        src = Path(spec["source_path"]).expanduser()
        if not src.is_file():
            raise AwpatchError(f"config source_path does not exist: {src}")
        return src.read_bytes()
    raise AwpatchError("config-dropin spec requires either 'content' or 'source_path'")


class ConfigDropinDriver:
    """Atomic drop-in / config deployment with pre-swap syntax check and verified rollback."""

    name = "config-dropin"
    description = (
        "Atomic config & drop-in deployment (systemd, sysctl, sshd, nginx, caddy, cloudflared) "
        "with pre-replace syntax check and verified snapshot rollback"
    )

    def _run_verify_cmd(
        self,
        verify_cmd: Sequence[str],
        staged_path: Path,
        *,
        cmd_runner: CommandRunner,
        timeout: float = 30.0,
    ) -> Dict[str, Any]:
        argv = _format_cmd_template(verify_cmd, path=staged_path)
        try:
            rc, stdout, stderr = cmd_runner(argv, timeout)
        except Exception as exc:
            return {
                "ok": False,
                "argv": argv,
                "returncode": -1,
                "stdout": "",
                "stderr": str(exc),
            }
        return {
            "ok": rc == 0,
            "argv": argv,
            "returncode": rc,
            "stdout": stdout[:400],
            "stderr": stderr[:400],
        }

    def plan(self, spec: Dict[str, Any]) -> Dict[str, Any]:
        raw_target = str(spec.get("target_path") or "").strip()
        if not raw_target or "\x00" in raw_target:
            return {
                "ok": False,
                "driver": self.name,
                "errors": ["config-dropin requires a valid target_path"],
            }
        try:
            payload = _load_config_payload(spec)
        except AwpatchError as exc:
            return {"ok": False, "driver": self.name, "errors": [str(exc)]}

        target = Path(raw_target).expanduser()
        new_sha = _sha256_bytes(payload)
        expected_sha = str(spec.get("expected_sha256") or "").strip().lower()
        if expected_sha and expected_sha != new_sha:
            return {
                "ok": False,
                "driver": self.name,
                "target_path": str(target),
                "new_sha256": new_sha,
                "expected_sha256": expected_sha,
                "errors": [
                    f"payload sha256 mismatch: expected {expected_sha[:16]}..., got {new_sha[:16]}..."
                ],
            }

        existed = target.is_file()
        old_sha = _sha256_file(target) if existed else ""
        return {
            "ok": True,
            "driver": self.name,
            "target_path": str(target),
            "existed": existed,
            "changed": (not existed) or (old_sha != new_sha),
            "old_sha256": old_sha,
            "new_sha256": new_sha,
            "bytes": len(payload),
            "verify_cmd": list(spec.get("verify_cmd") or []),
            "reload_cmd": list(spec.get("reload_cmd") or []),
            "errors": [],
        }

    def preflight(self, spec: Dict[str, Any]) -> Dict[str, Any]:
        guard = _run_spec_prod_guard(spec)
        if not guard["allowed"]:
            return {
                "ok": False,
                "driver": self.name,
                "status": "awaiting_prod_approval",
                "prod_guard": guard,
                "errors": [guard["reason"]],
            }
        plan_res = self.plan(spec)
        if not plan_res["ok"]:
            return {
                "ok": False,
                "driver": self.name,
                "status": "plan_failed",
                "prod_guard": guard,
                "errors": plan_res["errors"],
            }

        target = Path(plan_res["target_path"])
        headroom = check_disk_headroom(
            target,
            required_bytes=plan_res["bytes"],
            policy=_resolve_headroom_policy(spec),
            disk_usage_fn=spec.get("disk_usage_fn"),
            statvfs_fn=spec.get("statvfs_fn"),
            use_awstorage=bool(spec.get("use_awstorage", True)),
        )
        if not headroom["ok"]:
            return {
                "ok": False,
                "driver": self.name,
                "status": headroom["status"],
                "prod_guard": guard,
                "headroom": headroom,
                "errors": headroom["errors"],
            }

        verify_result = None
        verify_cmd = spec.get("verify_cmd")
        if verify_cmd:
            payload = _load_config_payload(spec)
            runner: CommandRunner = spec.get("cmd_runner") or _default_cmd_runner
            with tempfile.TemporaryDirectory(prefix="awpatch-cfg-check-") as td:
                staged = Path(td) / target.name
                staged.write_bytes(payload)
                verify_result = self._run_verify_cmd(
                    verify_cmd, staged, cmd_runner=runner, timeout=float(spec.get("timeout", 30.0))
                )
            if not verify_result["ok"]:
                return {
                    "ok": False,
                    "driver": self.name,
                    "status": "syntax_check_failed",
                    "prod_guard": guard,
                    "headroom": headroom,
                    "verify_cmd_result": verify_result,
                    "errors": [
                        f"verify_cmd failed (rc={verify_result['returncode']}): "
                        f"{verify_result['stderr']}"
                    ],
                }

        return {
            "ok": True,
            "driver": self.name,
            "status": "preflight_ok",
            "prod_guard": guard,
            "headroom": headroom,
            "plan": plan_res,
            "verify_cmd_result": verify_result,
            "errors": [],
        }

    def apply(self, spec: Dict[str, Any]) -> Dict[str, Any]:
        guard = _run_spec_prod_guard(spec)
        if not guard["allowed"]:
            return {
                "ok": False,
                "driver": self.name,
                "status": "awaiting_prod_approval",
                "prod_guard": guard,
                "errors": [guard["reason"]],
            }

        plan_res = self.plan(spec)
        if not plan_res["ok"]:
            return {
                "ok": False,
                "driver": self.name,
                "status": "plan_failed",
                "errors": plan_res["errors"],
            }

        target = Path(plan_res["target_path"]).resolve()
        payload = _load_config_payload(spec)
        headroom = check_disk_headroom(
            target,
            required_bytes=len(payload),
            policy=_resolve_headroom_policy(spec),
            disk_usage_fn=spec.get("disk_usage_fn"),
            statvfs_fn=spec.get("statvfs_fn"),
            use_awstorage=bool(spec.get("use_awstorage", True)),
        )
        if not headroom["ok"]:
            return {
                "ok": False,
                "driver": self.name,
                "status": headroom["status"],
                "headroom": headroom,
                "errors": headroom["errors"],
            }

        target.parent.mkdir(parents=True, exist_ok=True)
        runner: CommandRunner = spec.get("cmd_runner") or _default_cmd_runner
        timeout = float(spec.get("timeout", 30.0))

        # Write staged sibling temp file and validate BEFORE touching target_path
        fd, tmp_name = tempfile.mkstemp(
            prefix=f".{target.name}.", suffix=".staging", dir=str(target.parent)
        )
        os.close(fd)
        staged = Path(tmp_name)
        verify_result = None
        try:
            staged.write_bytes(payload)
            if spec.get("mode") is not None:
                os.chmod(staged, int(spec["mode"]))
            elif target.is_file():
                os.chmod(staged, target.stat().st_mode & 0o7777)

            verify_cmd = spec.get("verify_cmd")
            if verify_cmd:
                verify_result = self._run_verify_cmd(
                    verify_cmd, staged, cmd_runner=runner, timeout=timeout
                )
                if not verify_result["ok"]:
                    staged.unlink(missing_ok=True)
                    return {
                        "ok": False,
                        "driver": self.name,
                        "status": "syntax_check_failed",
                        "target_path": str(target),
                        "verify_cmd_result": verify_result,
                        "errors": [
                            f"verify_cmd failed before os.replace (rc={verify_result['returncode']}): "
                            f"{verify_result['stderr']}"
                        ],
                    }

            snap = create_preflight_snapshot(
                target,
                snapshot_store=spec.get("snapshot_store") or spec.get("backup_dir"),
                label=spec.get("snapshot_label"),
                reason=f"config-dropin:{target.name}",
                signing_key_path=spec.get("signing_key_path"),
                prefer_awrecover=False,
            )

            # Atomic replace
            os.replace(staged, target)
        except BaseException:
            staged.unlink(missing_ok=True)
            raise

        # Optional reload_cmd: if it fails, automatically roll back!
        reload_result = None
        reload_cmd = spec.get("reload_cmd")
        if reload_cmd:
            argv = _format_cmd_template(reload_cmd, path=target)
            try:
                rc, stdout, stderr = runner(argv, timeout)
            except Exception as exc:
                rc, stdout, stderr = -1, "", str(exc)
            reload_result = {
                "ok": rc == 0,
                "argv": argv,
                "returncode": rc,
                "stdout": stdout[:400],
                "stderr": stderr[:400],
            }
            if rc != 0:
                rb = restore_preflight_snapshot(
                    snap["snapshot_id"],
                    snapshot_store=snap["store_dir"],
                    target_path=target,
                    expect_key=spec.get("expect_key"),
                )
                return {
                    "ok": False,
                    "driver": self.name,
                    "status": "rolled_back_on_reload_failure",
                    "target_path": str(target),
                    "snapshot_id": snap["snapshot_id"],
                    "snapshot_store": snap["store_dir"],
                    "reload_cmd_result": reload_result,
                    "rollback": rb,
                    "errors": [f"reload_cmd failed (rc={rc}): {stderr[:300]}"],
                }

        actual_sha = _sha256_file(target)
        return {
            "ok": actual_sha == plan_res["new_sha256"],
            "driver": self.name,
            "status": "applied",
            "applied_utc": _utc_now(),
            "target_path": str(target),
            "existed_before": plan_res["existed"],
            "old_sha256": plan_res["old_sha256"],
            "new_sha256": actual_sha,
            "bytes": len(payload),
            "snapshot_id": snap["snapshot_id"],
            "snapshot_store": snap["store_dir"],
            "verify_cmd_result": verify_result,
            "reload_cmd_result": reload_result,
            "headroom": headroom,
            "errors": [],
        }

    def verify(self, spec: Dict[str, Any]) -> Dict[str, Any]:
        target = Path(str(spec.get("target_path") or "")).expanduser()
        if not target.is_file():
            return {
                "ok": False,
                "driver": self.name,
                "target_path": str(target),
                "errors": [f"target config file does not exist: {target}"],
            }
        actual_sha = _sha256_file(target)
        expected_sha = str(spec.get("expected_sha256") or spec.get("new_sha256") or "").strip().lower()
        errors: List[str] = []
        if expected_sha and actual_sha != expected_sha:
            errors.append(
                f"target sha256 mismatch: expected {expected_sha[:16]}..., got {actual_sha[:16]}..."
            )
        verify_result = None
        if spec.get("verify_cmd"):
            runner: CommandRunner = spec.get("cmd_runner") or _default_cmd_runner
            verify_result = self._run_verify_cmd(
                spec["verify_cmd"], target, cmd_runner=runner, timeout=float(spec.get("timeout", 30.0))
            )
            if not verify_result["ok"]:
                errors.append(f"verify_cmd failed (rc={verify_result['returncode']})")
        return {
            "ok": not errors,
            "driver": self.name,
            "target_path": str(target),
            "sha256": actual_sha,
            "verify_cmd_result": verify_result,
            "errors": errors,
        }

    def rollback(self, receipt_or_spec: Dict[str, Any]) -> Dict[str, Any]:
        sid = str(receipt_or_spec.get("snapshot_id") or "").strip()
        store = receipt_or_spec.get("snapshot_store") or receipt_or_spec.get("backup_dir")
        target = receipt_or_spec.get("target_path")
        if not sid or not store:
            return {
                "ok": False,
                "driver": self.name,
                "status": "missing_snapshot_ref",
                "errors": ["rollback requires snapshot_id and snapshot_store"],
            }
        rb = restore_preflight_snapshot(
            sid,
            snapshot_store=store,
            target_path=target,
            expect_key=receipt_or_spec.get("expect_key"),
        )
        if not rb["ok"]:
            return {**rb, "driver": self.name}

        # Verify restored digest matches previous sha256 if target existed before
        old_sha = str(receipt_or_spec.get("old_sha256") or "").strip().lower()
        restored_path = Path(rb["target_path"])
        if old_sha and restored_path.is_file():
            got = _sha256_file(restored_path)
            if got != old_sha:
                return {
                    "ok": False,
                    "driver": self.name,
                    "status": "rollback_digest_mismatch",
                    "snapshot_id": sid,
                    "errors": [f"restored sha256 {got[:16]}... != expected {old_sha[:16]}..."],
                }

        reload_cmd = receipt_or_spec.get("reload_cmd")
        reload_result = None
        if reload_cmd:
            runner: CommandRunner = receipt_or_spec.get("cmd_runner") or _default_cmd_runner
            argv = _format_cmd_template(reload_cmd, path=restored_path)
            rc, stdout, stderr = runner(argv, float(receipt_or_spec.get("timeout", 30.0)))
            reload_result = {
                "ok": rc == 0,
                "argv": argv,
                "returncode": rc,
                "stdout": stdout[:400],
                "stderr": stderr[:400],
            }
            if rc != 0:
                return {
                    "ok": False,
                    "driver": self.name,
                    "status": "rollback_reload_failed",
                    "snapshot_id": sid,
                    "reload_cmd_result": reload_result,
                    "errors": [f"reload_cmd failed after rollback (rc={rc}): {stderr[:300]}"],
                }

        return {
            **rb,
            "driver": self.name,
            "reload_cmd_result": reload_result,
        }


# ---------------------------------------------------------------------------
# 3. os-pkg driver
# ---------------------------------------------------------------------------


def _detect_pkg_manager(
    explicit: Optional[str] = None,
    *,
    which_fn: Optional[Callable[[str], Optional[str]]] = None,
) -> Optional[str]:
    finder = which_fn or shutil.which
    if explicit:
        norm = str(explicit).strip().lower()
        if norm not in OS_PKG_MANAGERS:
            raise AwpatchError(f"unsupported os-pkg manager {explicit!r}; expected {OS_PKG_MANAGERS}")
        return norm
    probe_order = (
        ("bootc", "bootc"),
        ("rpm-ostree", "rpm-ostree"),
        ("apt", "apt-get"),
        ("dnf", "dnf"),
        ("brew", "brew"),
        ("winget", "winget"),
    )
    for name, binary in probe_order:
        if finder(binary):
            return name
    return None


def _manager_binary(manager: str) -> str:
    return "apt-get" if manager == "apt" else manager


def _validate_packages_and_cves(
    packages: Sequence[str], cves: Sequence[str]
) -> Tuple[List[str], List[str], List[str]]:
    errors: List[str] = []
    clean_pkgs: List[str] = []
    clean_cves: List[str] = []
    for p in packages:
        s = str(p).strip()
        if not s:
            continue
        if not _SAFE_PKG_NAME_RE.match(s):
            errors.append(f"unsafe package name: {s!r}")
        else:
            clean_pkgs.append(s)
    for c in cves:
        s = str(c).strip().upper()
        if not s:
            continue
        if not _SAFE_CVE_RE.match(s):
            errors.append(f"invalid CVE identifier: {c!r}")
        else:
            clean_cves.append(s)
    return clean_pkgs, clean_cves, errors


def _build_pkg_commands(
    manager: str,
    *,
    packages: Sequence[str],
    cves: Sequence[str],
    previous_versions: Optional[Dict[str, str]] = None,
) -> Dict[str, List[str]]:
    pkgs = list(packages)
    cve_list = list(cves)
    prev = dict(previous_versions or {})

    if manager == "apt":
        plan_cmd = ["apt-get", "-s", "-y", "install", "--only-upgrade", *pkgs] if pkgs else [
            "apt-get", "-s", "-y", "upgrade"
        ]
        apply_cmd = ["apt-get", "-y", "install", "--only-upgrade", *pkgs] if pkgs else [
            "apt-get", "-y", "upgrade"
        ]
        if prev:
            pin_args = [f"{k}={v}" for k, v in sorted(prev.items())]
            rb_cmd = ["apt-get", "-y", "--allow-downgrades", "install", *pin_args]
        else:
            rb_cmd = []
        return {"plan": plan_cmd, "apply": apply_cmd, "rollback": rb_cmd}

    if manager == "dnf":
        cve_flags = [f"--cve={c}" for c in cve_list]
        plan_cmd = ["dnf", "-q", "check-update", *cve_flags, *pkgs]
        apply_cmd = ["dnf", "-y", "upgrade", *cve_flags, *pkgs]
        if prev:
            pin_args = [f"{k}-{v}" for k, v in sorted(prev.items())]
            rb_cmd = ["dnf", "-y", "downgrade", *pin_args]
        else:
            rb_cmd = ["dnf", "-y", "history", "undo", "last"]
        return {"plan": plan_cmd, "apply": apply_cmd, "rollback": rb_cmd}

    if manager == "rpm-ostree":
        plan_cmd = ["rpm-ostree", "upgrade", "--check"]
        apply_cmd = ["rpm-ostree", "upgrade", *pkgs]
        rb_cmd = ["rpm-ostree", "rollback"]
        return {"plan": plan_cmd, "apply": apply_cmd, "rollback": rb_cmd}

    if manager == "bootc":
        plan_cmd = ["bootc", "upgrade", "--check"]
        apply_cmd = ["bootc", "upgrade"]
        rb_cmd = ["bootc", "rollback"]
        return {"plan": plan_cmd, "apply": apply_cmd, "rollback": rb_cmd}

    if manager == "winget":
        base = ["winget", "upgrade", "--accept-package-agreements", "--accept-source-agreements"]
        plan_cmd = ["winget", "upgrade", "--include-unknown"]
        apply_cmd = (
            [*base, "--id", pkgs[0], "--exact"] if len(pkgs) == 1 else [*base, "--all"]
        )
        if prev and len(prev) == 1:
            k, v = next(iter(prev.items()))
            rb_cmd = ["winget", "install", "--id", k, "--version", v, "--exact", "--force"]
        else:
            rb_cmd = []
        return {"plan": plan_cmd, "apply": apply_cmd, "rollback": rb_cmd}

    if manager == "brew":
        plan_cmd = ["brew", "outdated", "--json=v2", *pkgs]
        apply_cmd = ["brew", "upgrade", *pkgs]
        rb_cmd = ["brew", "reinstall", *pkgs] if pkgs else []
        return {"plan": plan_cmd, "apply": apply_cmd, "rollback": rb_cmd}

    raise AwpatchError(f"unsupported os-pkg manager: {manager!r}")


class OsPkgDriver:
    """Cross-platform OS package planner/executor with CVE filtering and rollback metadata."""

    name = "os-pkg"
    description = (
        "Cross-platform OS package update planner & executor "
        "(apt, dnf, rpm-ostree, bootc, winget, brew) with CVE filtering and rollback metadata"
    )

    def _resolve_filtered_packages(
        self, spec: Dict[str, Any]
    ) -> Tuple[List[str], List[str], List[str]]:
        pkgs_in = list(spec.get("packages") or [])
        cves_in = list(spec.get("cves") or [])
        pkgs, cves, errors = _validate_packages_and_cves(pkgs_in, cves_in)
        cve_map = spec.get("cve_package_map") or {}
        if cves and isinstance(cve_map, dict) and cve_map:
            matched: List[str] = []
            norm_map = {str(k).upper(): v for k, v in cve_map.items()}
            for cve in cves:
                mapped = norm_map.get(cve, [])
                if isinstance(mapped, str):
                    mapped = [mapped]
                for pkg in mapped:
                    if pkg not in matched:
                        matched.append(str(pkg))
            if pkgs:
                pkgs = [p for p in pkgs if p in set(matched)]
            else:
                pkgs = matched
        return pkgs, cves, errors

    def plan(self, spec: Dict[str, Any]) -> Dict[str, Any]:
        which_fn = spec.get("which_fn") or shutil.which
        try:
            manager = _detect_pkg_manager(spec.get("manager"), which_fn=which_fn)
        except AwpatchError as exc:
            return {"ok": False, "driver": self.name, "errors": [str(exc)]}
        if not manager:
            return {
                "ok": False,
                "driver": self.name,
                "status": "manager_not_found",
                "errors": ["no supported OS package manager found on PATH"],
            }

        pkgs, cves, val_errors = self._resolve_filtered_packages(spec)
        if val_errors:
            return {
                "ok": False,
                "driver": self.name,
                "manager": manager,
                "errors": val_errors,
            }

        prev_versions = dict(spec.get("previous_versions") or {})
        cmds = _build_pkg_commands(
            manager, packages=pkgs, cves=cves, previous_versions=prev_versions
        )

        executed = False
        stdout = ""
        stderr = ""
        rc = 0
        if spec.get("execute_plan", True) and (
            spec.get("cmd_runner") is not None or which_fn(_manager_binary(manager))
        ):
            runner: CommandRunner = spec.get("cmd_runner") or _default_cmd_runner
            executed = True
            try:
                rc, stdout, stderr = runner(cmds["plan"], float(spec.get("timeout", 60.0)))
            except Exception as exc:
                return {
                    "ok": False,
                    "driver": self.name,
                    "manager": manager,
                    "plan_cmd": cmds["plan"],
                    "errors": [f"plan command failed: {exc}"],
                }
            # Note: `dnf check-update` exits 100 when updates are available
            acceptable = {0, 100} if manager == "dnf" else {0}
            if rc not in acceptable:
                return {
                    "ok": False,
                    "driver": self.name,
                    "manager": manager,
                    "plan_cmd": cmds["plan"],
                    "returncode": rc,
                    "stderr": stderr[:400],
                    "errors": [f"plan command exited {rc}: {stderr[:300]}"],
                }

        return {
            "ok": True,
            "driver": self.name,
            "manager": manager,
            "dry_run": True,
            "packages": pkgs,
            "cves": cves,
            "plan_cmd": cmds["plan"],
            "apply_cmd": cmds["apply"],
            "rollback_metadata": {
                "manager": manager,
                "previous_versions": prev_versions,
                "rollback_cmd": cmds["rollback"],
                "transactional_image": manager in ("rpm-ostree", "bootc"),
            },
            "executed": executed,
            "returncode": rc,
            "stdout": stdout[:2000],
            "errors": [],
        }

    def preflight(self, spec: Dict[str, Any]) -> Dict[str, Any]:
        guard = _run_spec_prod_guard(spec)
        if not guard["allowed"]:
            return {
                "ok": False,
                "driver": self.name,
                "status": "awaiting_prod_approval",
                "prod_guard": guard,
                "errors": [guard["reason"]],
            }
        root_path = Path(str(spec.get("target_root") or "/"))
        headroom = check_disk_headroom(
            root_path,
            policy=_resolve_headroom_policy(spec),
            disk_usage_fn=spec.get("disk_usage_fn"),
            statvfs_fn=spec.get("statvfs_fn"),
            use_awstorage=bool(spec.get("use_awstorage", True)),
        )
        if not headroom["ok"]:
            return {
                "ok": False,
                "driver": self.name,
                "status": headroom["status"],
                "prod_guard": guard,
                "headroom": headroom,
                "errors": headroom["errors"],
            }
        plan_res = self.plan(spec)
        if not plan_res["ok"]:
            return {
                "ok": False,
                "driver": self.name,
                "status": "plan_failed",
                "prod_guard": guard,
                "headroom": headroom,
                "errors": plan_res["errors"],
            }
        return {
            "ok": True,
            "driver": self.name,
            "status": "preflight_ok",
            "prod_guard": guard,
            "headroom": headroom,
            "plan": plan_res,
            "errors": [],
        }

    def apply(self, spec: Dict[str, Any]) -> Dict[str, Any]:
        pf = self.preflight(spec)
        if not pf["ok"]:
            return pf

        plan_res = pf["plan"]
        if spec.get("dry_run", False):
            return {
                "ok": True,
                "driver": self.name,
                "status": "dry_run_planned",
                "dry_run": True,
                "manager": plan_res["manager"],
                "packages": plan_res["packages"],
                "cves": plan_res["cves"],
                "apply_cmd": plan_res["apply_cmd"],
                "rollback_metadata": plan_res["rollback_metadata"],
                "headroom": pf["headroom"],
                "errors": [],
            }

        runner: CommandRunner = spec.get("cmd_runner") or _default_cmd_runner
        try:
            rc, stdout, stderr = runner(
                plan_res["apply_cmd"], float(spec.get("timeout", 300.0))
            )
        except Exception as exc:
            return {
                "ok": False,
                "driver": self.name,
                "status": "apply_failed",
                "manager": plan_res["manager"],
                "apply_cmd": plan_res["apply_cmd"],
                "errors": [f"package apply execution error: {exc}"],
            }

        if rc != 0:
            return {
                "ok": False,
                "driver": self.name,
                "status": "apply_failed",
                "manager": plan_res["manager"],
                "apply_cmd": plan_res["apply_cmd"],
                "returncode": rc,
                "stdout": stdout[:1000],
                "stderr": stderr[:1000],
                "rollback_metadata": plan_res["rollback_metadata"],
                "errors": [f"{plan_res['manager']} apply failed (rc={rc}): {stderr[:300]}"],
            }

        return {
            "ok": True,
            "driver": self.name,
            "status": "applied",
            "applied_utc": _utc_now(),
            "manager": plan_res["manager"],
            "packages": plan_res["packages"],
            "cves": plan_res["cves"],
            "apply_cmd": plan_res["apply_cmd"],
            "returncode": rc,
            "stdout": stdout[:2000],
            "rollback_metadata": plan_res["rollback_metadata"],
            "headroom": pf["headroom"],
            "errors": [],
        }

    def verify(self, spec: Dict[str, Any]) -> Dict[str, Any]:
        plan_res = self.plan(spec)
        if not plan_res["ok"]:
            return plan_res
        return {
            "ok": True,
            "driver": self.name,
            "manager": plan_res["manager"],
            "packages": plan_res["packages"],
            "cves": plan_res["cves"],
            "verified": True,
            "stdout": plan_res.get("stdout", ""),
            "errors": [],
        }

    def rollback(self, receipt_or_spec: Dict[str, Any]) -> Dict[str, Any]:
        rb_meta = receipt_or_spec.get("rollback_metadata") or receipt_or_spec
        manager = str(rb_meta.get("manager") or "").strip().lower()
        rb_cmd = list(rb_meta.get("rollback_cmd") or [])
        if not rb_cmd and manager:
            cmds = _build_pkg_commands(
                manager,
                packages=list(receipt_or_spec.get("packages") or []),
                cves=[],
                previous_versions=dict(rb_meta.get("previous_versions") or {}),
            )
            rb_cmd = cmds["rollback"]

        if not rb_cmd:
            return {
                "ok": False,
                "driver": self.name,
                "status": "rollback_unsupported",
                "manager": manager,
                "errors": [
                    f"no rollback command or previous_versions available for manager {manager!r}"
                ],
            }

        runner: CommandRunner = receipt_or_spec.get("cmd_runner") or _default_cmd_runner
        try:
            rc, stdout, stderr = runner(rb_cmd, float(receipt_or_spec.get("timeout", 300.0)))
        except Exception as exc:
            return {
                "ok": False,
                "driver": self.name,
                "status": "rollback_failed",
                "manager": manager,
                "rollback_cmd": rb_cmd,
                "errors": [str(exc)],
            }
        return {
            "ok": rc == 0,
            "driver": self.name,
            "status": "rolled_back" if rc == 0 else "rollback_failed",
            "manager": manager,
            "rollback_cmd": rb_cmd,
            "returncode": rc,
            "stdout": stdout[:1000],
            "stderr": stderr[:1000],
            "errors": [] if rc == 0 else [f"rollback failed (rc={rc}): {stderr[:300]}"],
        }


# ---------------------------------------------------------------------------
# 4. container-oci driver
# ---------------------------------------------------------------------------


def _normalize_oci_digest(digest: str) -> str:
    raw = str(digest or "").strip().lower()
    if _SHA256_RE.match(raw):
        raw = f"sha256:{raw}"
    if not _OCI_DIGEST_RE.match(raw):
        raise AwpatchError(
            f"invalid OCI digest {digest!r}; expected pinned 'sha256:<64-hex>' (refusing unpinned tag)"
        )
    return raw


def _split_image_repo(image_ref: str) -> Tuple[str, str]:
    """Return ``(repository, existing_digest_or_tag)`` for an OCI image reference."""
    ref = image_ref.strip().strip('"').strip("'")
    if "@sha256:" in ref:
        repo, digest = ref.split("@", 1)
        return repo, digest.lower()
    # Handle registry port e.g. localhost:5000/app:v1
    last_slash = ref.rfind("/")
    last_colon = ref.rfind(":")
    if last_colon > last_slash:
        return ref[:last_colon], ref[last_colon + 1 :]
    return ref, ""


def _rewrite_oci_manifest(
    text: str,
    *,
    fmt: str,
    new_digest: str,
    image_repo: Optional[str] = None,
    service: Optional[str] = None,
) -> Tuple[str, str, str, str]:
    """Rewrite a quadlet ``Image=`` or compose ``image:`` line to pin ``@sha256:...``.

    Returns ``(new_text, old_image_ref, new_image_ref, previous_digest)``.
    """
    lines = text.splitlines(keepends=True)
    if fmt == "quadlet":
        for idx, line in enumerate(lines):
            m = re.match(r"^(\s*Image\s*=\s*)([^\s#]+)(.*)$", line)
            if not m:
                continue
            old_ref = m.group(2).strip()
            repo, prev_qual = _split_image_repo(old_ref)
            if image_repo and repo != image_repo:
                continue
            new_ref = f"{repo}@{new_digest}"
            lines[idx] = f"{m.group(1)}{new_ref}{m.group(3)}"
            if line.endswith("\n") and not lines[idx].endswith("\n"):
                lines[idx] += "\n"
            prev_digest = prev_qual if prev_qual.startswith("sha256:") else ""
            return "".join(lines), old_ref, new_ref, prev_digest
        raise AwpatchError("no matching Image= directive found in quadlet file")

    # compose YAML line-preserving rewrite (keeps comments/formatting intact)
    in_services = False
    current_service = ""
    service_indent: Optional[int] = None
    for idx, line in enumerate(lines):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        if indent == 0:
            in_services = stripped.startswith("services:")
            current_service = ""
            service_indent = None
            continue
        if in_services:
            if service_indent is None and stripped.endswith(":") and not stripped.startswith("-"):
                service_indent = indent
                current_service = stripped[:-1].strip()
                continue
            if service_indent is not None and indent == service_indent and stripped.endswith(":"):
                current_service = stripped[:-1].strip()
                continue
        if service and current_service != service:
            continue
        m = re.match(r"^(\s*image\s*:\s*)(['\"]?)([^\s#'\"]+)(['\"]?)(.*)$", line)
        if not m:
            continue
        old_ref = m.group(3).strip()
        repo, prev_qual = _split_image_repo(old_ref)
        if image_repo and repo != image_repo:
            continue
        new_ref = f"{repo}@{new_digest}"
        lines[idx] = f"{m.group(1)}{m.group(2)}{new_ref}{m.group(4)}{m.group(5)}"
        if line.endswith("\n") and not lines[idx].endswith("\n"):
            lines[idx] += "\n"
        prev_digest = prev_qual if prev_qual.startswith("sha256:") else ""
        return "".join(lines), old_ref, new_ref, prev_digest

    raise AwpatchError(
        f"no matching image: directive found in compose file (service={service!r}, repo={image_repo!r})"
    )


def _detect_oci_format(path: Path, explicit: Optional[str] = None) -> str:
    if explicit:
        norm = str(explicit).strip().lower()
        if norm not in ("quadlet", "compose"):
            raise AwpatchError(f"unsupported container-oci format: {explicit!r}")
        return norm
    if path.suffix.lower() in (".container", ".kube", ".pod", ".service"):
        return "quadlet"
    return "compose"


def _evaluate_healthcheck(spec: Dict[str, Any]) -> Dict[str, Any]:
    oracle = spec.get("healthcheck")
    if callable(oracle):
        res = oracle()
        if isinstance(res, dict):
            return {"ok": bool(res.get("ok", res.get("healthy", False))), "detail": res}
        return {"ok": bool(res), "detail": {"healthy": bool(res)}}

    hc_cmd = spec.get("healthcheck_cmd")
    if hc_cmd:
        runner: CommandRunner = spec.get("cmd_runner") or _default_cmd_runner
        try:
            rc, stdout, stderr = runner(hc_cmd, float(spec.get("timeout", 30.0)))
            return {
                "ok": rc == 0,
                "returncode": rc,
                "stdout": stdout[:400],
                "stderr": stderr[:400],
            }
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    hc_url = str(spec.get("healthcheck_url") or "").strip()
    if hc_url:
        try:
            req = urllib.request.Request(hc_url, method="GET")
            with urllib.request.urlopen(req, timeout=float(spec.get("timeout", 10.0))) as resp:
                code = int(resp.status)
                expected = int(spec.get("expected_status", 200))
                return {"ok": code == expected, "http": code, "url": hc_url}
        except Exception as exc:
            return {"ok": False, "url": hc_url, "error": str(exc)}

    return {"ok": True, "detail": "no_healthcheck_configured"}


class ContainerOciDriver:
    """OCI sha256 digest pin updater for quadlet/compose with healthcheck and auto-rollback."""

    name = "container-oci"
    description = (
        "OCI sha256 digest pin update for Podman quadlets & Compose files with "
        "healthcheck oracle and automatic previous-digest rollback"
    )

    def plan(self, spec: Dict[str, Any]) -> Dict[str, Any]:
        raw_manifest = str(spec.get("manifest_path") or spec.get("target_path") or "").strip()
        if not raw_manifest:
            return {
                "ok": False,
                "driver": self.name,
                "errors": ["container-oci requires manifest_path (or target_path)"],
            }
        manifest = Path(raw_manifest).expanduser()
        if not manifest.is_file():
            return {
                "ok": False,
                "driver": self.name,
                "manifest_path": str(manifest),
                "errors": [f"manifest file not found: {manifest}"],
            }
        try:
            new_digest = _normalize_oci_digest(str(spec.get("new_digest") or ""))
            fmt = _detect_oci_format(manifest, spec.get("format"))
            text = manifest.read_text(encoding="utf-8")
            new_text, old_image, new_image, prev_digest = _rewrite_oci_manifest(
                text,
                fmt=fmt,
                new_digest=new_digest,
                image_repo=spec.get("image_repo"),
                service=spec.get("service"),
            )
        except AwpatchError as exc:
            return {"ok": False, "driver": self.name, "errors": [str(exc)]}

        return {
            "ok": True,
            "driver": self.name,
            "format": fmt,
            "manifest_path": str(manifest),
            "previous_image": old_image,
            "previous_digest": prev_digest,
            "new_image": new_image,
            "new_digest": new_digest,
            "changed": old_image != new_image,
            "bytes": len(new_text.encode("utf-8")),
            "errors": [],
        }

    def preflight(self, spec: Dict[str, Any]) -> Dict[str, Any]:
        guard = _run_spec_prod_guard(spec)
        if not guard["allowed"]:
            return {
                "ok": False,
                "driver": self.name,
                "status": "awaiting_prod_approval",
                "prod_guard": guard,
                "errors": [guard["reason"]],
            }
        plan_res = self.plan(spec)
        if not plan_res["ok"]:
            return {
                "ok": False,
                "driver": self.name,
                "status": "plan_failed",
                "prod_guard": guard,
                "errors": plan_res["errors"],
            }
        headroom = check_disk_headroom(
            plan_res["manifest_path"],
            required_bytes=plan_res["bytes"],
            policy=_resolve_headroom_policy(spec),
            disk_usage_fn=spec.get("disk_usage_fn"),
            statvfs_fn=spec.get("statvfs_fn"),
            use_awstorage=bool(spec.get("use_awstorage", True)),
        )
        if not headroom["ok"]:
            return {
                "ok": False,
                "driver": self.name,
                "status": headroom["status"],
                "prod_guard": guard,
                "headroom": headroom,
                "errors": headroom["errors"],
            }
        return {
            "ok": True,
            "driver": self.name,
            "status": "preflight_ok",
            "prod_guard": guard,
            "headroom": headroom,
            "plan": plan_res,
            "errors": [],
        }

    def apply(self, spec: Dict[str, Any]) -> Dict[str, Any]:
        pf = self.preflight(spec)
        if not pf["ok"]:
            return pf
        plan_res = pf["plan"]
        manifest = Path(plan_res["manifest_path"]).resolve()
        fmt = plan_res["format"]
        new_digest = plan_res["new_digest"]
        text = manifest.read_text(encoding="utf-8")
        new_text, old_image, new_image, prev_digest = _rewrite_oci_manifest(
            text,
            fmt=fmt,
            new_digest=new_digest,
            image_repo=spec.get("image_repo"),
            service=spec.get("service"),
        )

        runner: CommandRunner = spec.get("cmd_runner") or _default_cmd_runner
        timeout = float(spec.get("timeout", 60.0))

        # Optional pre-swap image pull
        pull_cmd = spec.get("pull_cmd")
        if pull_cmd:
            argv = [str(p).replace("{image}", new_image) for p in pull_cmd]
            rc, stdout, stderr = runner(argv, timeout)
            if rc != 0:
                return {
                    "ok": False,
                    "driver": self.name,
                    "status": "pull_failed",
                    "new_image": new_image,
                    "returncode": rc,
                    "stderr": stderr[:400],
                    "errors": [f"OCI pull failed (rc={rc}): {stderr[:300]}"],
                }

        snap = create_preflight_snapshot(
            manifest,
            snapshot_store=spec.get("snapshot_store"),
            label=spec.get("snapshot_label"),
            reason=f"container-oci:{manifest.name}",
            signing_key_path=spec.get("signing_key_path"),
            prefer_awrecover=False,
        )

        # Atomic manifest swap
        fd, tmp_name = tempfile.mkstemp(
            prefix=f".{manifest.name}.", suffix=".oci", dir=str(manifest.parent)
        )
        os.close(fd)
        tmp = Path(tmp_name)
        try:
            tmp.write_text(new_text, encoding="utf-8", newline="\n")
            os.chmod(tmp, manifest.stat().st_mode & 0o7777)
            os.replace(tmp, manifest)
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise

        restart_cmd = spec.get("restart_cmd")
        if restart_cmd:
            argv = _format_cmd_template(restart_cmd, path=manifest)
            rc, stdout, stderr = runner(argv, timeout)
            if rc != 0:
                rb = restore_preflight_snapshot(
                    snap["snapshot_id"], snapshot_store=snap["store_dir"], target_path=manifest
                )
                return {
                    "ok": False,
                    "driver": self.name,
                    "status": "rolled_back_on_restart_failure",
                    "manifest_path": str(manifest),
                    "previous_image": old_image,
                    "previous_digest": prev_digest,
                    "new_image": new_image,
                    "new_digest": new_digest,
                    "snapshot_id": snap["snapshot_id"],
                    "snapshot_store": snap["store_dir"],
                    "rollback": rb,
                    "errors": [f"restart_cmd failed (rc={rc}): {stderr[:300]}"],
                }

        hc = _evaluate_healthcheck(spec)
        if not hc["ok"]:
            rb = restore_preflight_snapshot(
                snap["snapshot_id"], snapshot_store=snap["store_dir"], target_path=manifest
            )
            if restart_cmd:
                runner(_format_cmd_template(restart_cmd, path=manifest), timeout)
            return {
                "ok": False,
                "driver": self.name,
                "status": "rolled_back_on_healthcheck_failure",
                "manifest_path": str(manifest),
                "previous_image": old_image,
                "previous_digest": prev_digest,
                "new_image": new_image,
                "new_digest": new_digest,
                "snapshot_id": snap["snapshot_id"],
                "snapshot_store": snap["store_dir"],
                "healthcheck": hc,
                "rollback": rb,
                "errors": ["container healthcheck failed; rolled back to previous digest"],
            }

        return {
            "ok": True,
            "driver": self.name,
            "status": "applied",
            "applied_utc": _utc_now(),
            "format": fmt,
            "manifest_path": str(manifest),
            "previous_image": old_image,
            "previous_digest": prev_digest,
            "new_image": new_image,
            "new_digest": new_digest,
            "snapshot_id": snap["snapshot_id"],
            "snapshot_store": snap["store_dir"],
            "healthcheck": hc,
            "headroom": pf["headroom"],
            "errors": [],
        }

    def verify(self, spec: Dict[str, Any]) -> Dict[str, Any]:
        manifest = Path(str(spec.get("manifest_path") or spec.get("target_path") or "")).expanduser()
        if not manifest.is_file():
            return {
                "ok": False,
                "driver": self.name,
                "errors": [f"manifest file not found: {manifest}"],
            }
        text = manifest.read_text(encoding="utf-8")
        expected = str(spec.get("expected_digest") or spec.get("new_digest") or "").strip().lower()
        errors: List[str] = []
        if expected:
            try:
                norm = _normalize_oci_digest(expected)
            except AwpatchError as exc:
                return {"ok": False, "driver": self.name, "errors": [str(exc)]}
            if f"@{norm}" not in text:
                errors.append(f"expected digest @{norm} not found in {manifest}")
        hc = _evaluate_healthcheck(spec)
        if not hc["ok"]:
            errors.append("healthcheck failed")
        return {
            "ok": not errors,
            "driver": self.name,
            "manifest_path": str(manifest),
            "healthcheck": hc,
            "errors": errors,
        }

    def rollback(self, receipt_or_spec: Dict[str, Any]) -> Dict[str, Any]:
        sid = str(receipt_or_spec.get("snapshot_id") or "").strip()
        store = receipt_or_spec.get("snapshot_store")
        manifest_raw = receipt_or_spec.get("manifest_path") or receipt_or_spec.get("target_path")
        if sid and store:
            rb = restore_preflight_snapshot(
                sid,
                snapshot_store=store,
                target_path=manifest_raw,
                expect_key=receipt_or_spec.get("expect_key"),
            )
            if not rb["ok"]:
                return {**rb, "driver": self.name}
            if receipt_or_spec.get("restart_cmd"):
                runner: CommandRunner = receipt_or_spec.get("cmd_runner") or _default_cmd_runner
                argv = _format_cmd_template(
                    receipt_or_spec["restart_cmd"], path=Path(rb["target_path"])
                )
                rc, _out, stderr = runner(argv, float(receipt_or_spec.get("timeout", 60.0)))
                if rc != 0:
                    return {
                        "ok": False,
                        "driver": self.name,
                        "status": "rollback_restart_failed",
                        "errors": [f"restart after rollback failed (rc={rc}): {stderr[:300]}"],
                    }
            return {
                **rb,
                "driver": self.name,
                "restored_digest": receipt_or_spec.get("previous_digest", ""),
                "restored_image": receipt_or_spec.get("previous_image", ""),
            }

        prev_digest = str(receipt_or_spec.get("previous_digest") or "").strip()
        if manifest_raw and prev_digest:
            return self.apply(
                {
                    **receipt_or_spec,
                    "manifest_path": manifest_raw,
                    "new_digest": prev_digest,
                }
            )
        return {
            "ok": False,
            "driver": self.name,
            "status": "missing_rollback_target",
            "errors": ["rollback requires snapshot_id+snapshot_store or manifest_path+previous_digest"],
        }


# ---------------------------------------------------------------------------
# 5. binary-wheel driver (ELF64 / WASM / Python wheel)
# ---------------------------------------------------------------------------


def _inspect_wasm(path: Path) -> Dict[str, Any]:
    raw = path.read_bytes()
    valid = len(raw) >= 8 and raw[:8] == _WASM_HEADER
    return {
        "exists": True,
        "path": str(path),
        "bytes": len(raw),
        "sha256": _sha256_bytes(raw),
        "wasm_v1_valid": valid,
    }


def _inspect_wheel(path: Path) -> Dict[str, Any]:
    if not path.is_file():
        return {"exists": False, "path": str(path), "wheel_valid": False}
    sha = _sha256_file(path)
    has_metadata = False
    has_record = False
    unsafe_entries: List[str] = []
    entries_count = 0
    try:
        with zipfile.ZipFile(path, "r") as zf:
            for info in zf.infolist():
                entries_count += 1
                name = info.filename
                p = Path(name)
                if p.is_absolute() or ".." in p.parts or "\\" in name:
                    unsafe_entries.append(name)
                if ".dist-info/METADATA" in name:
                    has_metadata = True
                if ".dist-info/RECORD" in name:
                    has_record = True
    except (zipfile.BadZipFile, OSError) as exc:
        return {
            "exists": True,
            "path": str(path),
            "sha256": sha,
            "wheel_valid": False,
            "error": str(exc),
        }
    return {
        "exists": True,
        "path": str(path),
        "bytes": path.stat().st_size,
        "sha256": sha,
        "entries": entries_count,
        "has_metadata": has_metadata,
        "has_record": has_record,
        "unsafe_entries": unsafe_entries,
        "wheel_valid": bool(has_metadata and has_record and not unsafe_entries),
    }


def _detect_artifact_type(path: Path, explicit: Optional[str] = None) -> str:
    if explicit:
        norm = str(explicit).strip().lower()
        if norm not in ("elf", "wasm", "wheel"):
            raise AwpatchError(f"unsupported artifact_type {explicit!r}; expected elf|wasm|wheel")
        return norm
    if path.suffix.lower() == ".whl":
        return "wheel"
    if path.suffix.lower() == ".wasm":
        return "wasm"
    head = path.read_bytes()[:8] if path.is_file() else b""
    if head[:4] == b"\x7fELF":
        return "elf"
    if head[:8] == _WASM_HEADER:
        return "wasm"
    if head[:2] == b"PK":
        return "wheel"
    return "elf"


class BinaryWheelDriver:
    """Static ELF64, WASM, or Python wheel drop with SHA-256 verification and atomic rollback."""

    name = "binary-wheel"
    description = (
        "Static ELF64 (zero-libc verified), WASM v1, or Python wheel deployment "
        "with mandatory SHA-256 verification and atomic swap/rollback"
    )

    def _inspect_artifact(
        self, src: Path, artifact_type: str, *, require_zero_libc_elf: bool
    ) -> Tuple[bool, Dict[str, Any], List[str]]:
        errors: List[str] = []
        if artifact_type == "elf":
            info = inspect_static_elf64(src)
            if not info.get("is_elf64"):
                errors.append(f"artifact {src} is not a valid little-endian ELF64 binary")
            elif require_zero_libc_elf and not info.get("elf64_static_zero_libc"):
                errors.append(
                    f"ELF64 artifact {src} is not static zero-libc "
                    f"(has_pt_interp={info.get('has_pt_interp')}, "
                    f"has_pt_dynamic={info.get('has_pt_dynamic')})"
                )
            return not errors, info, errors
        if artifact_type == "wasm":
            info = _inspect_wasm(src)
            if not info.get("wasm_v1_valid"):
                errors.append(f"artifact {src} is not a valid WASM v1 module")
            return not errors, info, errors
        info = _inspect_wheel(src)
        if not info.get("wheel_valid"):
            errors.append(
                f"artifact {src} is not a valid Python wheel "
                f"(metadata={info.get('has_metadata')}, record={info.get('has_record')}, "
                f"unsafe={info.get('unsafe_entries')})"
            )
        return not errors, info, errors

    def plan(self, spec: Dict[str, Any]) -> Dict[str, Any]:
        raw_src = str(spec.get("source_path") or "").strip()
        raw_dst = str(spec.get("target_path") or "").strip()
        expected_sha = str(spec.get("expected_sha256") or "").strip().lower()
        if not raw_src or not raw_dst:
            return {
                "ok": False,
                "driver": self.name,
                "errors": ["binary-wheel requires source_path and target_path"],
            }
        if not _SHA256_RE.match(expected_sha):
            return {
                "ok": False,
                "driver": self.name,
                "errors": ["binary-wheel requires a valid 64-hex expected_sha256 (fail-closed)"],
            }
        src = Path(raw_src).expanduser()
        dst = Path(raw_dst).expanduser()
        if not src.is_file():
            return {
                "ok": False,
                "driver": self.name,
                "errors": [f"source artifact not found: {src}"],
            }

        try:
            atype = _detect_artifact_type(src, spec.get("artifact_type"))
        except AwpatchError as exc:
            return {"ok": False, "driver": self.name, "errors": [str(exc)]}

        actual_sha = _sha256_file(src)
        errors: List[str] = []
        if actual_sha != expected_sha:
            errors.append(
                f"SHA-256 mismatch for {src}: expected {expected_sha[:16]}..., got {actual_sha[:16]}..."
            )

        require_zero_libc = bool(spec.get("require_zero_libc_elf", True))
        ok_fmt, inspection, fmt_errors = self._inspect_artifact(
            src, atype, require_zero_libc_elf=require_zero_libc
        )
        errors.extend(fmt_errors)

        existed = dst.is_file()
        prev_sha = _sha256_file(dst) if existed else ""
        return {
            "ok": not errors and ok_fmt,
            "driver": self.name,
            "artifact_type": atype,
            "source_path": str(src),
            "target_path": str(dst),
            "sha256": actual_sha,
            "expected_sha256": expected_sha,
            "previous_sha256": prev_sha,
            "existed": existed,
            "bytes": src.stat().st_size,
            "inspection": inspection,
            "errors": errors,
        }

    def preflight(self, spec: Dict[str, Any]) -> Dict[str, Any]:
        guard = _run_spec_prod_guard(spec)
        if not guard["allowed"]:
            return {
                "ok": False,
                "driver": self.name,
                "status": "awaiting_prod_approval",
                "prod_guard": guard,
                "errors": [guard["reason"]],
            }
        plan_res = self.plan(spec)
        if not plan_res["ok"]:
            return {
                "ok": False,
                "driver": self.name,
                "status": "artifact_verification_failed",
                "prod_guard": guard,
                "plan": plan_res,
                "errors": plan_res["errors"],
            }
        headroom = check_disk_headroom(
            plan_res["target_path"],
            required_bytes=plan_res["bytes"],
            policy=_resolve_headroom_policy(spec),
            disk_usage_fn=spec.get("disk_usage_fn"),
            statvfs_fn=spec.get("statvfs_fn"),
            use_awstorage=bool(spec.get("use_awstorage", True)),
        )
        if not headroom["ok"]:
            return {
                "ok": False,
                "driver": self.name,
                "status": headroom["status"],
                "prod_guard": guard,
                "headroom": headroom,
                "errors": headroom["errors"],
            }
        return {
            "ok": True,
            "driver": self.name,
            "status": "preflight_ok",
            "prod_guard": guard,
            "headroom": headroom,
            "plan": plan_res,
            "errors": [],
        }

    def apply(self, spec: Dict[str, Any]) -> Dict[str, Any]:
        pf = self.preflight(spec)
        if not pf["ok"]:
            return pf
        plan_res = pf["plan"]
        src = Path(plan_res["source_path"]).resolve()
        dst = Path(plan_res["target_path"]).resolve()
        atype = plan_res["artifact_type"]
        default_mode = 0o755 if atype == "elf" else 0o644
        file_mode = int(spec["mode"]) if spec.get("mode") is not None else default_mode

        dst.parent.mkdir(parents=True, exist_ok=True)
        snap = create_preflight_snapshot(
            dst,
            snapshot_store=spec.get("snapshot_store"),
            label=spec.get("snapshot_label"),
            reason=f"binary-wheel:{atype}:{dst.name}",
            signing_key_path=spec.get("signing_key_path"),
            prefer_awrecover=False,
        )

        fd, tmp_name = tempfile.mkstemp(
            prefix=f".{dst.name}.", suffix=".bin", dir=str(dst.parent)
        )
        os.close(fd)
        staged = Path(tmp_name)
        try:
            shutil.copyfile(src, staged)
            os.chmod(staged, file_mode)
            if spec.get("verify_cmd"):
                runner: CommandRunner = spec.get("cmd_runner") or _default_cmd_runner
                argv = _format_cmd_template(spec["verify_cmd"], path=staged)
                rc, _out, stderr = runner(argv, float(spec.get("timeout", 30.0)))
                if rc != 0:
                    staged.unlink(missing_ok=True)
                    return {
                        "ok": False,
                        "driver": self.name,
                        "status": "verify_cmd_failed",
                        "errors": [f"staged verify_cmd failed (rc={rc}): {stderr[:300]}"],
                    }
            os.replace(staged, dst)
        except BaseException:
            staged.unlink(missing_ok=True)
            raise

        final_sha = _sha256_file(dst)
        return {
            "ok": final_sha == plan_res["expected_sha256"],
            "driver": self.name,
            "status": "applied",
            "applied_utc": _utc_now(),
            "artifact_type": atype,
            "target_path": str(dst),
            "sha256": final_sha,
            "previous_sha256": plan_res["previous_sha256"],
            "existed_before": plan_res["existed"],
            "bytes": plan_res["bytes"],
            "inspection": plan_res["inspection"],
            "snapshot_id": snap["snapshot_id"],
            "snapshot_store": snap["store_dir"],
            "headroom": pf["headroom"],
            "errors": [],
        }

    def verify(self, spec: Dict[str, Any]) -> Dict[str, Any]:
        dst = Path(str(spec.get("target_path") or "")).expanduser()
        if not dst.is_file():
            return {
                "ok": False,
                "driver": self.name,
                "target_path": str(dst),
                "errors": [f"target artifact does not exist: {dst}"],
            }
        expected_sha = str(spec.get("expected_sha256") or spec.get("sha256") or "").strip().lower()
        actual_sha = _sha256_file(dst)
        errors: List[str] = []
        if expected_sha and actual_sha != expected_sha:
            errors.append(
                f"SHA-256 mismatch: expected {expected_sha[:16]}..., got {actual_sha[:16]}..."
            )
        atype = _detect_artifact_type(dst, spec.get("artifact_type"))
        ok_fmt, inspection, fmt_errors = self._inspect_artifact(
            dst, atype, require_zero_libc_elf=bool(spec.get("require_zero_libc_elf", True))
        )
        errors.extend(fmt_errors)
        return {
            "ok": not errors and ok_fmt,
            "driver": self.name,
            "artifact_type": atype,
            "target_path": str(dst),
            "sha256": actual_sha,
            "inspection": inspection,
            "errors": errors,
        }

    def rollback(self, receipt_or_spec: Dict[str, Any]) -> Dict[str, Any]:
        sid = str(receipt_or_spec.get("snapshot_id") or "").strip()
        store = receipt_or_spec.get("snapshot_store")
        if not sid or not store:
            return {
                "ok": False,
                "driver": self.name,
                "status": "missing_snapshot_ref",
                "errors": ["rollback requires snapshot_id and snapshot_store"],
            }
        rb = restore_preflight_snapshot(
            sid,
            snapshot_store=store,
            target_path=receipt_or_spec.get("target_path"),
            expect_key=receipt_or_spec.get("expect_key"),
        )
        if not rb["ok"]:
            return {**rb, "driver": self.name}
        prev_sha = str(receipt_or_spec.get("previous_sha256") or "").strip().lower()
        dest = Path(rb["target_path"])
        if prev_sha and dest.is_file():
            got = _sha256_file(dest)
            if got != prev_sha:
                return {
                    "ok": False,
                    "driver": self.name,
                    "status": "rollback_digest_mismatch",
                    "errors": [f"restored sha256 {got[:16]}... != expected {prev_sha[:16]}..."],
                }
        return {**rb, "driver": self.name}


# ---------------------------------------------------------------------------
# Driver Registry & High-Level Dispatch
# ---------------------------------------------------------------------------

_DRIVER_REGISTRY: Dict[str, PatchDriver] = {}


def register_driver(driver: PatchDriver, *, overwrite: bool = False) -> None:
    """Register a custom ``PatchDriver`` implementation."""
    name = str(getattr(driver, "name", "") or "").strip().lower()
    if not name:
        raise AwpatchError("driver must define a non-empty 'name'")
    if name in _DRIVER_REGISTRY and not overwrite:
        raise AwpatchError(f"patch driver {name!r} is already registered")
    _DRIVER_REGISTRY[name] = driver


def get_driver(name: str) -> PatchDriver:
    """Retrieve a registered ``PatchDriver`` by name (fail-closed on unknown name)."""
    norm = str(name or "").strip().lower()
    if norm not in _DRIVER_REGISTRY:
        raise AwpatchError(
            f"unknown patch driver {name!r}; registered: {sorted(_DRIVER_REGISTRY.keys())}"
        )
    return _DRIVER_REGISTRY[norm]


def list_drivers() -> List[Dict[str, str]]:
    """Return metadata for all registered patch drivers sorted by name."""
    return [
        {"name": drv.name, "description": drv.description}
        for _k, drv in sorted(_DRIVER_REGISTRY.items())
    ]


def plan_change(driver: str, spec: Dict[str, Any]) -> Dict[str, Any]:
    """Run ``plan`` on the named patch driver."""
    return get_driver(driver).plan(spec)


def apply_change(driver: str, spec: Dict[str, Any]) -> Dict[str, Any]:
    """Run ``apply`` on the named patch driver."""
    return get_driver(driver).apply(spec)


def rollback_change(driver: str, receipt_or_spec: Dict[str, Any]) -> Dict[str, Any]:
    """Run ``rollback`` on the named patch driver."""
    return get_driver(driver).rollback(receipt_or_spec)


# Register all five built-in drivers
for _builtin in (
    MicrosecRulesDriver(),
    ConfigDropinDriver(),
    OsPkgDriver(),
    ContainerOciDriver(),
    BinaryWheelDriver(),
):
    register_driver(_builtin, overwrite=True)
