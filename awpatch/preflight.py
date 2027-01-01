"""Pre-flight disk headroom checks and snapshot/restore coupling for awpatch.

Provides fail-closed pre-mutation checks:
  - Disk headroom floor verification (bytes, percent, and POSIX inodes) with
    optional ``awstorage`` volume-floor integration and stdlib ``shutil.disk_usage``
    fallback.
  - Labelled pre-apply snapshot creation and verified atomic restore, integrating
    with ``awrecover`` when installed or falling back to a built-in SHA-256 /
    ``awseal``-verified snapshot store.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import shutil
import tempfile
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple, Union

from awseal import seal as awseal_mod
from awseal.digest import SealError

from .core import (
    AwpatchError,
    _atomic_write_bytes,
    _safe_rel_path,
    _utc_now,
    check_prod_approval_guard,
)

DEFAULT_MIN_FREE_BYTES = 512 * 1024 * 1024  # 512 MiB
DEFAULT_MIN_FREE_PERCENT = 5.0
DEFAULT_MIN_FREE_INODES = 1000

_LABEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_SNAPSHOT_INDEX = "index.json"
_SNAPSHOT_META = "snapshot_meta.json"


@dataclass(frozen=True)
class DiskHeadroomPolicy:
    """Minimum free-space floors enforced before any patch mutation."""

    min_free_bytes: int = DEFAULT_MIN_FREE_BYTES
    min_free_percent: float = DEFAULT_MIN_FREE_PERCENT
    min_free_inodes: int = DEFAULT_MIN_FREE_INODES
    required_bytes: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _existing_ancestor(path: Path) -> Path:
    cur = path.expanduser()
    try:
        cur = cur.resolve()
    except OSError:
        cur = Path(os.path.abspath(str(cur)))
    while not cur.exists() and cur != cur.parent:
        cur = cur.parent
    return cur


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _validate_snapshot_label(label: str) -> str:
    cleaned = str(label or "").strip()
    if (
        not cleaned
        or not _LABEL_RE.match(cleaned)
        or ".." in cleaned
        or "/" in cleaned
        or "\\" in cleaned
    ):
        raise AwpatchError(f"unsafe or invalid snapshot label: {label!r}")
    return cleaned


def _default_snapshot_store(target_path: Path) -> Path:
    resolved = target_path.expanduser().resolve()
    return resolved.parent / f".{resolved.name}.awpatch-preflight-snapshots"


def check_disk_headroom(
    path: Union[str, Path],
    *,
    min_free_bytes: Optional[int] = None,
    min_free_percent: Optional[float] = None,
    min_free_inodes: Optional[int] = None,
    required_bytes: int = 0,
    policy: Optional[DiskHeadroomPolicy] = None,
    disk_usage_fn: Optional[Callable[[Union[str, Path]], Any]] = None,
    statvfs_fn: Optional[Callable[[Union[str, Path]], Any]] = None,
    use_awstorage: bool = True,
) -> Dict[str, Any]:
    """Check free disk bytes, percentage, and inodes before mutating ``path``.

    Uses ``awstorage`` volume floors when installed and configured (via
    ``$AWSTORAGE_FLOORS``), alongside stdlib ``shutil.disk_usage`` /
    ``os.statvfs`` checks. Fails closed if usage cannot be measured or if any
    configured floor would be breached.
    """
    eff_policy = DiskHeadroomPolicy(
        min_free_bytes=(
            policy.min_free_bytes if policy is not None else DEFAULT_MIN_FREE_BYTES
        )
        if min_free_bytes is None
        else int(min_free_bytes),
        min_free_percent=(
            policy.min_free_percent if policy is not None else DEFAULT_MIN_FREE_PERCENT
        )
        if min_free_percent is None
        else float(min_free_percent),
        min_free_inodes=(
            policy.min_free_inodes if policy is not None else DEFAULT_MIN_FREE_INODES
        )
        if min_free_inodes is None
        else int(min_free_inodes),
        required_bytes=int(
            required_bytes
            if required_bytes
            else (policy.required_bytes if policy is not None else 0)
        ),
    )

    if eff_policy.min_free_bytes < 0 or eff_policy.required_bytes < 0:
        return {
            "ok": False,
            "status": "invalid_headroom_policy",
            "path": str(path),
            "backend": "stdlib",
            "policy": eff_policy.to_dict(),
            "errors": ["min_free_bytes and required_bytes must be non-negative"],
        }

    probe_path = _existing_ancestor(Path(path))
    errors: List[str] = []
    backend = "stdlib"
    awstorage_detail: Optional[Dict[str, Any]] = None

    usage_reader = disk_usage_fn or shutil.disk_usage
    try:
        usage = usage_reader(probe_path)
        if isinstance(usage, dict):
            total_bytes = int(usage["total"])
            used_bytes = int(usage.get("used", total_bytes - int(usage["free"])))
            free_bytes = int(usage["free"])
        elif isinstance(usage, tuple) and not hasattr(usage, "total"):
            total_bytes, used_bytes, free_bytes = int(usage[0]), int(usage[1]), int(usage[2])
        else:
            total_bytes = int(usage.total)
            used_bytes = int(usage.used)
            free_bytes = int(usage.free)
    except Exception as exc:
        return {
            "ok": False,
            "status": "headroom_probe_failed",
            "path": str(path),
            "probe_path": str(probe_path),
            "backend": backend,
            "policy": eff_policy.to_dict(),
            "errors": [f"failed to measure disk usage for {probe_path}: {exc}"],
        }

    free_after_bytes = free_bytes - eff_policy.required_bytes
    free_percent = (free_bytes / total_bytes * 100.0) if total_bytes > 0 else 0.0
    free_after_percent = (free_after_bytes / total_bytes * 100.0) if total_bytes > 0 else 0.0

    # Optional awstorage integration when installed
    if use_awstorage:
        try:
            import awstorage  # type: ignore[import-not-found]
            from awstorage import (
                space as awstorage_space,  # type: ignore[import-not-found]
            )

            backend = "awstorage"
            floors = awstorage.parse_floors(None)
            floor_gb = awstorage_space.floor_for(str(probe_path), floors) if floors else None
            awstorage_ok = True
            awstorage_reason = "ok"
            if floor_gb is not None:
                floor_bytes = int(floor_gb * (2**30))
                if free_after_bytes < floor_bytes:
                    awstorage_ok = False
                    awstorage_reason = (
                        f"awstorage volume floor breached: {free_after_bytes} B free after "
                        f"patch < {floor_bytes} B ({floor_gb:g} GiB floor)"
                    )
                    errors.append(awstorage_reason)
            awstorage_detail = {
                "version": getattr(awstorage, "__version__", "unknown"),
                "floor_gb": floor_gb,
                "ok": awstorage_ok,
                "reason": awstorage_reason,
            }
        except ImportError:
            backend = "stdlib"
        except Exception as exc:
            awstorage_detail = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    # POSIX inode check (skipped cleanly if platform lacks statvfs or fs reports f_files == 0)
    free_inodes: Optional[int] = None
    total_inodes: Optional[int] = None
    vfs_reader = statvfs_fn or getattr(os, "statvfs", None)
    if vfs_reader is not None:
        try:
            st = vfs_reader(probe_path)
            if isinstance(st, dict):
                total_inodes = int(st.get("f_files", 0))
                free_inodes = int(st.get("f_favail", st.get("f_ffree", 0)))
            else:
                total_inodes = int(getattr(st, "f_files", 0))
                free_inodes = int(getattr(st, "f_favail", getattr(st, "f_ffree", 0)))
        except OSError as exc:
            errors.append(f"statvfs failed on {probe_path}: {exc}")

    if free_after_bytes < eff_policy.min_free_bytes:
        errors.append(
            f"insufficient free disk space on {probe_path}: "
            f"{free_after_bytes} B remaining after {eff_policy.required_bytes} B patch "
            f"< floor {eff_policy.min_free_bytes} B"
        )
    if total_bytes > 0 and free_after_percent < eff_policy.min_free_percent:
        errors.append(
            f"insufficient free disk percent on {probe_path}: "
            f"{free_after_percent:.2f}% remaining < floor {eff_policy.min_free_percent:.2f}%"
        )
    if (
        total_inodes is not None
        and total_inodes > 0
        and free_inodes is not None
        and free_inodes < eff_policy.min_free_inodes
    ):
        errors.append(
            f"insufficient free inodes on {probe_path}: "
            f"{free_inodes} free < floor {eff_policy.min_free_inodes}"
        )

    ok = len(errors) == 0
    result: Dict[str, Any] = {
        "ok": ok,
        "status": "headroom_ok" if ok else "insufficient_headroom",
        "path": str(path),
        "probe_path": str(probe_path),
        "backend": backend,
        "total_bytes": total_bytes,
        "used_bytes": used_bytes,
        "free_bytes": free_bytes,
        "free_after_bytes": free_after_bytes,
        "free_percent": round(free_percent, 4),
        "free_after_percent": round(free_after_percent, 4),
        "free_inodes": free_inodes,
        "total_inodes": total_inodes,
        "policy": eff_policy.to_dict(),
        "errors": errors,
    }
    if awstorage_detail is not None:
        result["awstorage"] = awstorage_detail
    return result


def _load_snapshot_index(store_dir: Path) -> List[Dict[str, Any]]:
    idx_file = store_dir / _SNAPSHOT_INDEX
    if not idx_file.is_file():
        return []
    try:
        data = json.loads(idx_file.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except Exception:
        return []


def _save_snapshot_index(store_dir: Path, entries: List[Dict[str, Any]]) -> None:
    _atomic_write_bytes(
        store_dir / _SNAPSHOT_INDEX,
        (json.dumps(entries[-50:], indent=2, sort_keys=True) + "\n").encode("utf-8"),
    )


def create_preflight_snapshot(
    target_path: Union[str, Path],
    *,
    snapshot_store: Optional[Union[str, Path]] = None,
    label: Optional[str] = None,
    reason: str = "pre-apply",
    signing_key_path: Optional[Union[str, Path]] = None,
    metadata: Optional[Dict[str, Any]] = None,
    prefer_awrecover: bool = True,
) -> Dict[str, Any]:
    """Create a labelled pre-apply snapshot of a file or directory.

    Uses ``awrecover`` when installed and snapshotting an existing directory;
    otherwise uses a built-in SHA-256 / ``awseal``-verified snapshot fallback
    supporting files, directories, and not-yet-existing targets.
    """
    target = Path(target_path).expanduser().resolve()
    store_dir = (
        Path(snapshot_store).expanduser().resolve()
        if snapshot_store is not None
        else _default_snapshot_store(target)
    )
    store_dir.mkdir(parents=True, exist_ok=True)

    raw_label = label or (
        f"snap-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{secrets.token_hex(4)}"
    )
    snap_id = _validate_snapshot_label(raw_label)
    extra_meta = dict(metadata or {})
    created_utc = _utc_now()

    # Try awrecover for existing non-empty directories when requested
    if prefer_awrecover and target.is_dir():
        try:
            import awrecover  # type: ignore[import-not-found]

            aw_store = store_dir / "awrecover"
            aw_store.mkdir(parents=True, exist_ok=True)
            key_p = Path(signing_key_path).expanduser() if signing_key_path else None
            snap_obj = awrecover.snapshot(
                target,
                aw_store,
                snap_id,
                seal=bool(key_p is not None),
                key_path=key_p,
                meta={"reason": reason, "target_path": str(target), **extra_meta},
            )
            record: Dict[str, Any] = {
                "ok": True,
                "snapshot_id": snap_id,
                "backend": "awrecover",
                "kind": "directory",
                "existed": True,
                "target_path": str(target),
                "store_dir": str(store_dir),
                "awrecover_store": str(aw_store),
                "digest": snap_obj.digest,
                "files_count": snap_obj.files,
                "sealed": bool(key_p is not None),
                "signer_public_key_hex": "",
                "created_utc": snap_obj.created,
                "reason": reason,
                "metadata": extra_meta,
            }
            entries = _load_snapshot_index(store_dir)
            entries.append(record)
            _save_snapshot_index(store_dir, entries)
            return record
        except ImportError:
            pass
        except Exception:
            # Fall back to built-in snapshot if awrecover lacks optional runtime dependency
            pass

    # Built-in SHA-256 + optional awseal snapshot fallback
    snap_dir = _safe_rel_path(store_dir, snap_id)
    if snap_dir.exists():
        raise AwpatchError(f"snapshot {snap_id!r} already exists in {store_dir}")
    snap_dir.mkdir(parents=True, exist_ok=False)

    payload_dir = snap_dir / "payload"
    file_hashes: Dict[str, str] = {}
    file_modes: Dict[str, int] = {}
    existed = target.exists()
    kind = "absent"

    if existed and target.is_file():
        kind = "file"
        payload_dir.mkdir(parents=True, exist_ok=True)
        dst = payload_dir / target.name
        shutil.copy2(target, dst)
        file_hashes[target.name] = _sha256_file(dst)
        file_modes[target.name] = target.stat().st_mode & 0o7777
    elif existed and target.is_dir():
        kind = "directory"
        payload_dir.mkdir(parents=True, exist_ok=True)
        for src in sorted(target.rglob("*")):
            if src.is_symlink():
                raise AwpatchError(f"refusing to snapshot symlink: {src}")
            if src.is_file():
                rel = src.relative_to(target).as_posix()
                if rel == awseal_mod.SEAL_NAME:
                    continue
                dst = _safe_rel_path(payload_dir, rel)
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dst)
                file_hashes[rel] = _sha256_file(dst)
                file_modes[rel] = src.stat().st_mode & 0o7777

    sealed = False
    signer_pub = ""
    if file_hashes:
        tree_digest = awseal_mod.tree_digest(file_hashes)
        if signing_key_path is not None:
            key_p = Path(signing_key_path).expanduser()
            seal = awseal_mod.sign(
                payload_dir,
                key_path=key_p,
                subject=f"awpatch-snapshot:{snap_id}",
                meta={"reason": reason, "target_path": str(target)},
            )
            awseal_mod.write(seal, payload_dir)
            sealed = True
            signer_pub = seal.public_key.lower()
            tree_digest = seal.tree_digest
    else:
        tree_digest = hashlib.sha256(b"awpatch-empty-snapshot").hexdigest()

    meta_doc: Dict[str, Any] = {
        "snapshot_id": snap_id,
        "backend": "builtin",
        "kind": kind,
        "existed": existed,
        "target_path": str(target),
        "target_name": target.name,
        "store_dir": str(store_dir),
        "digest": tree_digest,
        "files": file_hashes,
        "modes": file_modes,
        "files_count": len(file_hashes),
        "sealed": sealed,
        "signer_public_key_hex": signer_pub,
        "created_utc": created_utc,
        "reason": reason,
        "metadata": extra_meta,
    }
    _atomic_write_bytes(
        snap_dir / _SNAPSHOT_META,
        (json.dumps(meta_doc, indent=2, sort_keys=True) + "\n").encode("utf-8"),
    )

    record = {
        "ok": True,
        "snapshot_id": snap_id,
        "backend": "builtin",
        "kind": kind,
        "existed": existed,
        "target_path": str(target),
        "store_dir": str(store_dir),
        "digest": tree_digest,
        "files_count": len(file_hashes),
        "sealed": sealed,
        "signer_public_key_hex": signer_pub,
        "created_utc": created_utc,
        "reason": reason,
        "metadata": extra_meta,
    }
    entries = _load_snapshot_index(store_dir)
    entries.append(record)
    _save_snapshot_index(store_dir, entries)
    return record


def restore_preflight_snapshot(
    snapshot_id: str,
    *,
    snapshot_store: Union[str, Path],
    target_path: Optional[Union[str, Path]] = None,
    expect_key: Optional[str] = None,
) -> Dict[str, Any]:
    """Verify and atomically restore a pre-flight snapshot (fail-closed on tamper)."""
    try:
        sid = _validate_snapshot_label(snapshot_id)
    except AwpatchError as exc:
        return {
            "ok": False,
            "status": "snapshot_unsafe_id",
            "snapshot_id": str(snapshot_id),
            "errors": [str(exc)],
        }

    store_dir = Path(snapshot_store).expanduser().resolve()
    entries = _load_snapshot_index(store_dir)
    entry = next((e for e in reversed(entries) if e.get("snapshot_id") == sid), None)

    if entry and entry.get("backend") == "awrecover":
        try:
            import awrecover  # type: ignore[import-not-found]
        except ImportError:
            return {
                "ok": False,
                "status": "awrecover_unavailable",
                "snapshot_id": sid,
                "errors": ["snapshot was created with awrecover, which is not installed"],
            }
        aw_store = Path(entry.get("awrecover_store") or (store_dir / "awrecover"))
        dest = Path(target_path or entry["target_path"]).expanduser().resolve()
        try:
            awrecover.verify(aw_store, sid, expect_key=expect_key)
            awrecover.restore(aw_store, sid, dest, expect_key=expect_key)
        except Exception as exc:
            return {
                "ok": False,
                "status": "awrecover_restore_failed",
                "snapshot_id": sid,
                "target_path": str(dest),
                "errors": [str(exc)],
            }
        return {
            "ok": True,
            "status": "restored",
            "snapshot_id": sid,
            "backend": "awrecover",
            "target_path": str(dest),
            "digest": entry.get("digest", ""),
            "verified": True,
            "errors": [],
        }

    snap_dir = _safe_rel_path(store_dir, sid)
    meta_file = snap_dir / _SNAPSHOT_META
    if not meta_file.is_file():
        return {
            "ok": False,
            "status": "snapshot_not_found",
            "snapshot_id": sid,
            "store_dir": str(store_dir),
            "errors": [f"snapshot metadata not found for {sid!r} in {store_dir}"],
        }

    try:
        meta = json.loads(meta_file.read_text(encoding="utf-8"))
    except Exception as exc:
        return {
            "ok": False,
            "status": "snapshot_corrupt_metadata",
            "snapshot_id": sid,
            "errors": [f"unreadable snapshot metadata: {exc}"],
        }

    dest = Path(target_path or meta["target_path"]).expanduser().resolve()
    kind = str(meta.get("kind") or "absent")
    existed = bool(meta.get("existed"))
    recorded_files: Dict[str, str] = dict(meta.get("files") or {})
    recorded_modes: Dict[str, int] = dict(meta.get("modes") or {})
    payload_dir = snap_dir / "payload"

    if existed and recorded_files:
        if not payload_dir.is_dir():
            return {
                "ok": False,
                "status": "snapshot_payload_missing",
                "snapshot_id": sid,
                "errors": [f"snapshot payload directory missing: {payload_dir}"],
            }

        # Fail-closed Ed25519 awseal verification when sealed or when expect_key is requested
        seal_file = payload_dir / awseal_mod.SEAL_NAME
        if meta.get("sealed") or expect_key is not None:
            if not seal_file.is_file():
                return {
                    "ok": False,
                    "status": "snapshot_unsealed",
                    "snapshot_id": sid,
                    "errors": [f"snapshot {sid!r} missing required awseal.json"],
                }
            try:
                vres = awseal_mod.verify(payload_dir, expect_key=expect_key)
            except SealError as exc:
                return {
                    "ok": False,
                    "status": "snapshot_invalid_seal",
                    "snapshot_id": sid,
                    "errors": [f"awseal verification failed: {exc}"],
                }
            diff = vres.get("diff") or {"added": [], "removed": [], "modified": []}
            if not (
                vres.get("ok")
                and vres.get("signature_ok")
                and vres.get("content_ok")
                and vres.get("key_trusted") is not False
                and not (diff.get("added") or diff.get("removed") or diff.get("modified"))
            ):
                return {
                    "ok": False,
                    "status": "snapshot_tampered",
                    "snapshot_id": sid,
                    "verification": vres,
                    "errors": [f"snapshot {sid!r} failed Ed25519 verification"],
                }

        # Always re-verify every file SHA-256 and tree_digest (fail-closed on 1-byte tamper)
        actual_hashes: Dict[str, str] = {}
        for rel, expected_sha in recorded_files.items():
            try:
                src_fp = _safe_rel_path(payload_dir, rel)
            except AwpatchError as exc:
                return {
                    "ok": False,
                    "status": "snapshot_unsafe_path",
                    "snapshot_id": sid,
                    "errors": [str(exc)],
                }
            if not src_fp.is_file():
                return {
                    "ok": False,
                    "status": "snapshot_tampered",
                    "snapshot_id": sid,
                    "errors": [f"snapshot file missing: {rel}"],
                }
            got_sha = _sha256_file(src_fp)
            if got_sha != expected_sha:
                return {
                    "ok": False,
                    "status": "snapshot_tampered",
                    "snapshot_id": sid,
                    "errors": [
                        f"snapshot file tampered ({rel}): expected {expected_sha[:16]}..., "
                        f"got {got_sha[:16]}..."
                    ],
                }
            actual_hashes[rel] = got_sha

        if awseal_mod.tree_digest(actual_hashes) != str(meta.get("digest") or ""):
            return {
                "ok": False,
                "status": "snapshot_tampered",
                "snapshot_id": sid,
                "errors": ["snapshot tree_digest mismatch"],
            }

    # Execute atomic restore
    restored_files: List[str] = []
    if not existed or kind == "absent":
        if dest.is_file() or dest.is_symlink():
            dest.unlink(missing_ok=True)
        elif dest.is_dir():
            shutil.rmtree(dest)
    elif kind == "file":
        fname = str(meta.get("target_name") or dest.name)
        src_fp = _safe_rel_path(payload_dir, fname)
        data = src_fp.read_bytes()
        dest.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(
            prefix=f".{dest.name}.", suffix=".restore", dir=str(dest.parent)
        )
        os.close(fd)
        tmp = Path(tmp_name)
        try:
            tmp.write_bytes(data)
            if fname in recorded_modes:
                os.chmod(tmp, int(recorded_modes[fname]))
            os.replace(tmp, dest)
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
        restored_files.append(fname)
    elif kind == "directory":
        dest.mkdir(parents=True, exist_ok=True)
        restore_items: List[Tuple[str, Path, bytes, Optional[int]]] = []
        for rel in recorded_files:
            src_fp = _safe_rel_path(payload_dir, rel)
            dst_fp = _safe_rel_path(dest, rel)
            restore_items.append((rel, dst_fp, src_fp.read_bytes(), recorded_modes.get(rel)))
        for rel, dst_fp, data, mode_val in restore_items:
            _atomic_write_bytes(dst_fp, data)
            if mode_val is not None:
                os.chmod(dst_fp, int(mode_val))
            restored_files.append(rel)
        keep = {Path(r).as_posix() for r in recorded_files}
        for existing in list(dest.rglob("*")):
            if existing.is_file() or existing.is_symlink():
                if existing.relative_to(dest).as_posix() not in keep:
                    existing.unlink(missing_ok=True)

    return {
        "ok": True,
        "status": "restored",
        "snapshot_id": sid,
        "backend": "builtin",
        "kind": kind,
        "existed_before": existed,
        "target_path": str(dest),
        "digest": str(meta.get("digest") or ""),
        "restored_files": sorted(restored_files),
        "verified": True,
        "errors": [],
    }


def run_preflight(
    target_path: Union[str, Path],
    *,
    required_bytes: int = 0,
    headroom_policy: Optional[DiskHeadroomPolicy] = None,
    create_snapshot: bool = True,
    snapshot_store: Optional[Union[str, Path]] = None,
    snapshot_label: Optional[str] = None,
    snapshot_reason: str = "pre-apply",
    signing_key_path: Optional[Union[str, Path]] = None,
    targets: Optional[Sequence[str]] = None,
    include_prod: bool = False,
    prod_approved: bool = False,
    approval_card_id: str = "",
    disk_usage_fn: Optional[Callable[[Union[str, Path]], Any]] = None,
    statvfs_fn: Optional[Callable[[Union[str, Path]], Any]] = None,
    use_awstorage: bool = True,
    prefer_awrecover: bool = True,
) -> Dict[str, Any]:
    """Run full fail-closed preflight: prod guard -> disk headroom -> snapshot."""
    errors: List[str] = []

    prod_guard = check_prod_approval_guard(
        targets,
        include_prod=include_prod,
        prod_approved=prod_approved,
        approval_card_id=approval_card_id,
    )
    if not prod_guard["allowed"]:
        return {
            "ok": False,
            "status": "awaiting_prod_approval",
            "prod_guard": prod_guard,
            "headroom": None,
            "snapshot": None,
            "snapshot_id": "",
            "errors": [prod_guard["reason"]],
        }

    headroom = check_disk_headroom(
        target_path,
        required_bytes=required_bytes,
        policy=headroom_policy,
        disk_usage_fn=disk_usage_fn,
        statvfs_fn=statvfs_fn,
        use_awstorage=use_awstorage,
    )
    if not headroom["ok"]:
        return {
            "ok": False,
            "status": headroom["status"],
            "prod_guard": prod_guard,
            "headroom": headroom,
            "snapshot": None,
            "snapshot_id": "",
            "errors": list(headroom["errors"]),
        }

    snap: Optional[Dict[str, Any]] = None
    snapshot_id = ""
    if create_snapshot:
        try:
            snap = create_preflight_snapshot(
                target_path,
                snapshot_store=snapshot_store,
                label=snapshot_label,
                reason=snapshot_reason,
                signing_key_path=signing_key_path,
                prefer_awrecover=prefer_awrecover,
            )
            snapshot_id = str(snap.get("snapshot_id") or "")
        except Exception as exc:
            errors.append(f"preflight snapshot failed: {exc}")
            return {
                "ok": False,
                "status": "snapshot_failed",
                "prod_guard": prod_guard,
                "headroom": headroom,
                "snapshot": None,
                "snapshot_id": "",
                "errors": errors,
            }

    return {
        "ok": True,
        "status": "preflight_ok",
        "prod_guard": prod_guard,
        "headroom": headroom,
        "snapshot": snap,
        "snapshot_id": snapshot_id,
        "errors": [],
    }
