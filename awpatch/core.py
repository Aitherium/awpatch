"""Core fail-closed security patch verification, approval-gated apply, and rollback.

Integrates natively with:
  - ``awseal`` Ed25519 seals + SHA-256 ``tree_digest`` (fail-closed on any 1-byte tamper)
  - AitherThreatFeed (``:8240``) signed patch distribution, deploy, status & rollback APIs
  - Atomic local policy store with Ed25519-verified rollback snapshots
  - Strict ``prod`` (``approval_required: true``) human-approval guard
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import tarfile
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

from awseal import keys as awseal_keys
from awseal import seal as awseal_mod
from awseal.digest import SealError

DEFAULT_THREAT_FEED_URL = "http://127.0.0.1:8240"
DEFAULT_POLICY_DIR = Path("/etc/aither/microsec-rules")
DEFAULT_TRUSTED_PUBKEY_HEX = (
    "3249be9b8c7f7ad43a93494adf804377682f2c21d0d14f0008724c4d98680626"
)
VALID_MODES = ("audit", "enforce")
PROD_TARGETS = frozenset({"prod", "production"})
ARCHIVE_SUFFIXES = (".awpack", ".tar.gz", ".tgz")


class AwpatchError(RuntimeError):
    """Fail-closed operational or cryptographic error in awpatch."""


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _resolve_base_url(base_url: Optional[str] = None) -> str:
    raw = (base_url or os.environ.get("AITHER_THREAT_FEED_URL") or DEFAULT_THREAT_FEED_URL).strip()
    return raw.rstrip("/")


def _resolve_trusted_keys(expect_key: Optional[str] = None) -> Optional[set[str]]:
    if expect_key is not None and str(expect_key).strip():
        return {k.strip().lower() for k in str(expect_key).split(",") if k.strip()}
    env_keys = os.environ.get("AWPATCH_TRUSTED_PUBKEYS", "").strip()
    if env_keys:
        return {k.strip().lower() for k in env_keys.split(",") if k.strip()}
    return None


def _http_json(
    method: str,
    url: str,
    payload: Optional[Dict[str, Any]] = None,
    *,
    timeout: float = 15.0,
) -> Tuple[int, Any]:
    data = None
    headers = {"User-Agent": "awpatch/0.2.0", "Accept": "application/json"}
    if payload is not None:
        data = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method.upper())
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            try:
                body = json.loads(raw) if raw.strip() else {}
            except ValueError:
                body = {"raw": raw}
            return int(resp.status), body
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            body = json.loads(raw) if raw.strip() else {"error": str(exc)}
        except ValueError:
            body = {"error": raw or str(exc)}
        return int(exc.code), body
    except Exception as exc:
        return 0, {"error": f"{type(exc).__name__}: {exc}"}


def fetch_signed_patch_bundle(
    *,
    base_url: Optional[str] = None,
    url: Optional[str] = None,
    timeout: float = 15.0,
) -> Dict[str, Any]:
    """Fetch the live Ed25519-signed patch bundle from AitherThreatFeed (:8240)."""
    target_url = (url or f"{_resolve_base_url(base_url)}/agents/microsec-soc-sweep/patches/signed").strip()
    status, body = _http_json("GET", target_url, timeout=timeout)
    if status != 200 or not isinstance(body, dict):
        raise AwpatchError(
            f"failed to fetch signed patch bundle from {target_url} (HTTP {status}): {body}"
        )
    return body


def _encode_raw_file(value: Any) -> bytes:
    if isinstance(value, bytes):
        return value
    if isinstance(value, str):
        return value.encode("utf-8")
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _extract_patch_records_from_files(files_raw: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Extract patch/rule proof records from bundle files when outer ``patches`` is omitted."""
    candidates: List[Dict[str, Any]] = []
    for fname in ("active_rules.json", "tier2_patches.json", "patches.json", "manifest.json"):
        if fname not in files_raw:
            continue
        raw = files_raw[fname]
        try:
            parsed = json.loads(raw) if isinstance(raw, (str, bytes)) else raw
        except Exception:
            continue
        if isinstance(parsed, list):
            items = [x for x in parsed if isinstance(x, dict)]
            if items:
                candidates.extend(items)
                break
        elif isinstance(parsed, dict):
            for key in ("patches", "rules", "verified_patches"):
                sub = parsed.get(key)
                if isinstance(sub, list) and sub:
                    items = [x for x in sub if isinstance(x, dict)]
                    if items:
                        candidates.extend(items)
                        break
            if candidates:
                break
    return candidates


def _safe_rel_path(base_dir: Path, rel: str, *, allow_seal_name: bool = False) -> Path:
    """Resolve a bundle-relative path strictly inside ``base_dir`` (fail-closed)."""
    raw = str(rel or "")
    if not raw or "\x00" in raw or "\\" in raw:
        raise AwpatchError(f"refusing unsafe relative path in bundle: {rel!r}")
    if len(raw) >= 2 and raw[1] == ":" and raw[0].isalpha():
        raise AwpatchError(f"refusing drive-qualified path in bundle: {rel!r}")
    rel_p = Path(raw)
    if rel_p.is_absolute() or ".." in rel_p.parts or rel_p.parts in ((), (".",)):
        raise AwpatchError(f"refusing unsafe relative path in bundle: {rel!r}")
    if not allow_seal_name and rel_p.as_posix() == awseal_mod.SEAL_NAME:
        raise AwpatchError(f"refusing reserved seal filename in files_raw: {rel!r}")
    base_resolved = base_dir.resolve()
    target = (base_resolved / rel_p).resolve()
    if target == base_resolved or base_resolved not in target.parents:
        raise AwpatchError(f"path escapes destination directory: {rel!r}")
    return target


def _parse_nonneg_int(
    value: Any, *, field: str, adv_id: str
) -> Tuple[Optional[int], Optional[str]]:
    if value is None:
        return 0, None
    if isinstance(value, bool):
        return None, f"{adv_id}: {field} must be an integer, got bool ({value!r})"
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return None, f"{adv_id}: {field} is not an integer ({value!r})"
    return parsed, None


def verify_red_patch_green_proofs(
    patches: Optional[Sequence[Dict[str, Any]]],
    *,
    files_raw: Optional[Dict[str, Any]] = None,
    require_non_empty: bool = True,
) -> Dict[str, Any]:
    """Verify that every patch carries valid RED->PATCH->GREEN proof receipts.

    Fails closed if:
      - ``require_non_empty`` is True and zero patch records exist;
      - any patch has ``verified`` not strictly True;
      - any check inside ``checks`` (pre_patch_exploited, post_patch_attacker_blocked,
        post_patch_rotated_ip_blocked, post_patch_benign_preserved) is missing or not True;
      - any ``live_exploit_proof`` shows ``yaml_valid is False``, attacker/rotated-IP not 403,
        ``leaked_bytes != 0`` (or malformed), or benign traffic not 200.
    """
    records: List[Dict[str, Any]] = []
    if patches is not None:
        records = [p for p in patches if isinstance(p, dict)]
    if not records and files_raw:
        records = _extract_patch_records_from_files(files_raw)

    errors: List[str] = []
    verified_ids: List[str] = []

    if not records:
        if require_non_empty:
            errors.append("no verified RED->PATCH->GREEN patch records found in bundle")
        return {
            "ok": not errors,
            "patch_count": 0,
            "verified_count": 0,
            "advisory_ids": [],
            "errors": errors,
        }

    required_checks = (
        "pre_patch_exploited",
        "post_patch_attacker_blocked",
        "post_patch_rotated_ip_blocked",
        "post_patch_benign_preserved",
    )

    for idx, rec in enumerate(records):
        adv_id = str(rec.get("advisory_id") or rec.get("rule_id") or f"patch[{idx}]")
        if rec.get("verified") is not True:
            errors.append(f"{adv_id}: verified is not True ({rec.get('verified')!r})")
            continue

        status = str(rec.get("status") or "").strip().lower()
        if status and any(bad in status for bad in ("fail", "unverified", "reject", "tamper", "error")):
            errors.append(f"{adv_id}: invalid patch status {status!r}")
            continue

        raw_checks = rec["checks"] if "checks" in rec else rec.get("proof_checks")
        if raw_checks is not None:
            if not isinstance(raw_checks, dict):
                errors.append(f"{adv_id}: RED->PATCH->GREEN checks must be a dict")
                continue
            missing_or_false = [
                k for k in required_checks if raw_checks.get(k) is not True
            ]
            if missing_or_false:
                errors.append(f"{adv_id}: RED->PATCH->GREEN checks failed: {missing_or_false}")
                continue

        if "live_exploit_proof" in rec and rec["live_exploit_proof"] is not None:
            proof = rec["live_exploit_proof"]
            if not isinstance(proof, dict):
                errors.append(f"{adv_id}: live_exploit_proof must be a dict")
                continue
            if proof.get("yaml_valid") is False:
                errors.append(f"{adv_id}: live_exploit_proof.yaml_valid is False")
                continue
            before = proof.get("before_patch_exploit")
            if isinstance(before, dict) and before.get("http") not in (None, 200):
                errors.append(f"{adv_id}: pre-patch exploit HTTP={before.get('http')!r} (expected 200)")
                continue
            after = proof.get("after_patch_exploit")
            if isinstance(after, dict):
                if after.get("http") not in (None, 403):
                    errors.append(f"{adv_id}: post-patch exploit HTTP={after.get('http')!r} (expected 403)")
                    continue
                resp = after.get("response") or {}
                if isinstance(resp, dict):
                    leaked, err = _parse_nonneg_int(
                        resp.get("leaked_bytes", 0),
                        field="after_patch_exploit.leaked_bytes",
                        adv_id=adv_id,
                    )
                    if err:
                        errors.append(err)
                        continue
                    if leaked != 0:
                        errors.append(
                            f"{adv_id}: post-patch exploit "
                            f"leaked_bytes={resp.get('leaked_bytes')!r}"
                        )
                        continue
            rotated = proof.get("after_patch_rotated_ip_exploit")
            if isinstance(rotated, dict):
                if rotated.get("http") not in (None, 403):
                    errors.append(f"{adv_id}: rotated-IP exploit HTTP={rotated.get('http')!r} (expected 403)")
                    continue
                resp = rotated.get("response") or {}
                if isinstance(resp, dict):
                    leaked, err = _parse_nonneg_int(
                        resp.get("leaked_bytes", 0),
                        field="rotated_ip_exploit.leaked_bytes",
                        adv_id=adv_id,
                    )
                    if err:
                        errors.append(err)
                        continue
                    if leaked != 0:
                        errors.append(
                            f"{adv_id}: rotated-IP exploit "
                            f"leaked_bytes={resp.get('leaked_bytes')!r}"
                        )
                        continue
            benign = proof.get("after_patch_benign")
            if isinstance(benign, dict) and benign.get("http") not in (None, 200):
                errors.append(f"{adv_id}: benign request HTTP={benign.get('http')!r} (expected 200)")
                continue

        verified_ids.append(adv_id)

    return {
        "ok": (len(errors) == 0 and (len(verified_ids) > 0 or not require_non_empty)),
        "patch_count": len(records),
        "verified_count": len(verified_ids),
        "advisory_ids": verified_ids,
        "errors": errors,
    }


def _safe_extract_tar(archive_path: Path, dest_dir: Path) -> None:
    """Safely extract a tar.gz/.awpack archive, refusing symlinks and path traversal."""
    dest_resolved = dest_dir.resolve()
    with tarfile.open(archive_path, mode="r:*") as tf:
        for member in tf.getmembers():
            if member.issym() or member.islnk():
                raise AwpatchError(f"refusing symlink/hardlink in archive: {member.name}")
            if member.isdev() or member.isfifo():
                raise AwpatchError(f"refusing special device entry in archive: {member.name}")
            norm = Path(member.name)
            if norm.is_absolute() or ".." in norm.parts:
                raise AwpatchError(f"refusing unsafe path in archive: {member.name}")
            target = (dest_resolved / norm).resolve()
            if target != dest_resolved and dest_resolved not in target.parents:
                raise AwpatchError(f"archive member escapes destination: {member.name}")
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
            elif member.isfile():
                target.parent.mkdir(parents=True, exist_ok=True)
                src = tf.extractfile(member)
                if src is None:
                    raise AwpatchError(f"unreadable file in archive: {member.name}")
                target.write_bytes(src.read())


def _seal_from_dict(d: Any, *, where: str = "seal") -> awseal_mod.Seal:
    """Parse an awseal v1 document in memory (compatible with awseal 0.1.1 and 0.1.2+)."""
    if hasattr(awseal_mod, "from_dict"):
        return awseal_mod.from_dict(d, where=where)
    if not isinstance(d, dict):
        raise SealError(f"{where} is not a seal document")
    version = d.get("version")
    if version != awseal_mod.SEAL_VERSION:
        raise SealError(
            f"{where} is seal version {version!r}, expected {awseal_mod.SEAL_VERSION} (fail-closed)"
        )
    for req in ("tree_digest", "files", "public_key", "signature", "created"):
        if req not in d:
            raise SealError(f"{where} is missing required field {req!r}")
    if not isinstance(d["files"], dict) or not d["files"]:
        raise SealError(f"{where} covers no files (fail-closed)")
    return awseal_mod.Seal(
        version=version,
        tree_digest=str(d["tree_digest"]),
        files={str(k): str(v) for k, v in d["files"].items()},
        public_key=str(d["public_key"]),
        signature=str(d["signature"]),
        created=str(d["created"]),
        subject=str(d.get("subject") or ""),
        meta=dict(d.get("meta") or {}),
    )


def _verify_seal_files(
    seal: awseal_mod.Seal,
    files: Dict[str, str],
    *,
    expect_key: Optional[str] = None,
) -> Dict[str, Any]:
    """Verify an awseal Seal against a {posix_path: sha256} map (awseal 0.1.1 & 0.1.2+)."""
    if hasattr(awseal_mod, "verify_files"):
        return awseal_mod.verify_files(seal, files, expect_key=expect_key)
    result: Dict[str, Any] = {
        "subject": seal.subject,
        "created": seal.created,
        "public_key": seal.public_key,
        "signature_ok": False,
        "content_ok": False,
        "key_trusted": None,
        "diff": {"added": [], "removed": [], "modified": []},
    }
    try:
        pub = awseal_keys.load_public_key(seal.public_key)
        pub.verify(bytes.fromhex(seal.signature), awseal_mod.canonical(seal.payload()))
        result["signature_ok"] = True
    except SealError:
        raise
    except Exception:  # noqa: BLE001
        result["signature_ok"] = False

    actual = {str(k): str(v) for k, v in dict(files or {}).items()}
    result["content_ok"] = (awseal_mod.tree_digest(actual) == seal.tree_digest)
    result["diff"] = awseal_mod.diff(seal.files, actual)
    if expect_key is not None:
        result["key_trusted"] = (seal.public_key.lower() == expect_key.strip().lower())
    result["ok"] = bool(
        result["signature_ok"]
        and result["content_ok"]
        and (result["key_trusted"] is not False)
    )
    return result


def _verify_in_memory_bundle(
    bundle: Dict[str, Any],
    *,
    expect_key: Optional[str] = None,
    require_red_patch_green: bool = True,
) -> Dict[str, Any]:
    out: Dict[str, Any] = {
        "ok": False,
        "source_type": "bundle_dict",
        "bundle_id": str(bundle.get("bundle_id") or ""),
        "signature_ok": False,
        "content_ok": False,
        "key_trusted": None,
        "red_patch_green_ok": False,
        "public_key": "",
        "tree_digest": "",
        "diff": {"added": [], "removed": [], "modified": []},
        "errors": [],
    }

    seal_raw = bundle.get("awseal")
    files_raw = bundle.get("files_raw")
    if not isinstance(seal_raw, dict):
        out["errors"].append("missing or invalid 'awseal' object (fail-closed)")
        return out
    if not isinstance(files_raw, dict) or not files_raw:
        out["errors"].append("missing or empty 'files_raw' map (fail-closed)")
        return out

    try:
        seal = _seal_from_dict(seal_raw, where="bundle.awseal")
    except SealError as exc:
        out["errors"].append(f"invalid awseal document: {exc}")
        return out

    out["public_key"] = seal.public_key.lower()
    out["tree_digest"] = seal.tree_digest
    out["subject"] = seal.subject
    out["created"] = seal.created

    declared_signer = str(bundle.get("signer_public_key_hex") or "").strip().lower()
    if declared_signer and declared_signer != seal.public_key.lower():
        out["errors"].append(
            f"signer_public_key_hex ({declared_signer[:16]}...) does not match awseal.public_key "
            f"({seal.public_key[:16]}...)"
        )
        return out

    computed_digests: Dict[str, str] = {}
    for rel_path, content in files_raw.items():
        computed_digests[str(rel_path)] = _sha256_bytes(_encode_raw_file(content))

    trusted = _resolve_trusted_keys(expect_key)
    verify_expect = None
    if trusted is not None and len(trusted) == 1:
        verify_expect = next(iter(trusted))

    try:
        vres = _verify_seal_files(seal, computed_digests, expect_key=verify_expect)
    except SealError as exc:
        out["errors"].append(f"awseal verification error: {exc}")
        return out

    sig_ok = bool(vres.get("signature_ok"))
    diff = vres.get("diff") or {"added": [], "removed": [], "modified": []}
    diff_clean = not (diff.get("added") or diff.get("removed") or diff.get("modified"))
    content_ok = bool(vres.get("content_ok")) and diff_clean and (seal.files == computed_digests)

    key_trusted: Optional[bool] = vres.get("key_trusted")
    if trusted is not None:
        key_trusted = seal.public_key.lower() in trusted

    out["signature_ok"] = sig_ok
    out["content_ok"] = content_ok
    out["key_trusted"] = key_trusted
    out["diff"] = diff
    out["files_verified"] = sorted(computed_digests.keys())

    if not sig_ok:
        out["errors"].append("Ed25519 signature verification failed (tampered seal or wrong key)")
    if not content_ok:
        out["errors"].append(f"content digest mismatch / file tamper detected: {diff}")
    if key_trusted is False:
        out["errors"].append(f"signer public key {seal.public_key[:16]}... is not trusted")

    signed_records = _extract_patch_records_from_files(files_raw)
    if signed_records:
        rpg = verify_red_patch_green_proofs(
            signed_records,
            require_non_empty=require_red_patch_green,
        )
        # If outer unsigned `patches` was also supplied, ensure it does not introduce
        # unverified/failing entries either (never allowing outer metadata to weaken signed proofs).
        outer_patches = bundle.get("patches")
        if outer_patches is not None:
            outer_rpg = verify_red_patch_green_proofs(
                outer_patches,
                require_non_empty=False,
            )
            if not outer_rpg["ok"]:
                rpg = {
                    **rpg,
                    "ok": False,
                    "errors": list(rpg["errors"]) + list(outer_rpg["errors"]),
                }
    else:
        rpg = verify_red_patch_green_proofs(
            bundle.get("patches"),
            files_raw=files_raw,
            require_non_empty=require_red_patch_green,
        )
    out["red_patch_green"] = rpg
    out["red_patch_green_ok"] = bool(rpg["ok"])
    if require_red_patch_green and not rpg["ok"]:
        out["errors"].extend(rpg["errors"])

    out["ok"] = bool(
        sig_ok
        and content_ok
        and (key_trusted is not False)
        and (out["red_patch_green_ok"] or not require_red_patch_green)
        and not out["errors"]
    )
    return out


def _verify_sealed_directory(
    root: Path,
    *,
    expect_key: Optional[str] = None,
    require_red_patch_green: bool = True,
) -> Dict[str, Any]:
    out: Dict[str, Any] = {
        "ok": False,
        "source_type": "directory",
        "path": str(root),
        "signature_ok": False,
        "content_ok": False,
        "key_trusted": None,
        "red_patch_green_ok": False,
        "public_key": "",
        "tree_digest": "",
        "diff": {"added": [], "removed": [], "modified": []},
        "errors": [],
    }
    if not root.is_dir():
        out["errors"].append(f"directory does not exist: {root}")
        return out

    seal_path = root / awseal_mod.SEAL_NAME
    if not seal_path.is_file():
        out["errors"].append(f"missing {awseal_mod.SEAL_NAME} in {root} (unsealed, fail-closed)")
        return out

    trusted = _resolve_trusted_keys(expect_key)
    verify_expect = next(iter(trusted)) if (trusted is not None and len(trusted) == 1) else None
    try:
        seal = awseal_mod.load(root)
        vres = awseal_mod.verify(root, expect_key=verify_expect)
    except SealError as exc:
        out["errors"].append(f"awseal verification error: {exc}")
        return out

    diff = vres.get("diff") or {"added": [], "removed": [], "modified": []}
    diff_clean = not (diff.get("added") or diff.get("removed") or diff.get("modified"))
    sig_ok = bool(vres.get("signature_ok"))
    content_ok = bool(vres.get("content_ok")) and diff_clean
    key_trusted: Optional[bool] = vres.get("key_trusted")
    if trusted is not None:
        key_trusted = seal.public_key.lower() in trusted

    out["public_key"] = seal.public_key.lower()
    out["tree_digest"] = seal.tree_digest
    out["subject"] = seal.subject
    out["created"] = seal.created
    out["signature_ok"] = sig_ok
    out["content_ok"] = content_ok
    out["key_trusted"] = key_trusted
    out["diff"] = diff
    out["files_verified"] = sorted(seal.files.keys())

    if not sig_ok:
        out["errors"].append("Ed25519 signature verification failed")
    if not content_ok:
        out["errors"].append(f"directory content tampered: {diff}")
    if key_trusted is False:
        out["errors"].append(f"signer public key {seal.public_key[:16]}... is not trusted")

    files_raw: Dict[str, str] = {}
    for fname in ("active_rules.json", "tier2_patches.json", "patches.json", "manifest.json"):
        p = root / fname
        if p.is_file():
            try:
                files_raw[fname] = p.read_text(encoding="utf-8")
            except OSError:
                pass

    rpg = verify_red_patch_green_proofs(
        None,
        files_raw=files_raw,
        require_non_empty=require_red_patch_green,
    )
    out["red_patch_green"] = rpg
    out["red_patch_green_ok"] = bool(rpg["ok"])
    if require_red_patch_green and not rpg["ok"]:
        out["errors"].extend(rpg["errors"])

    out["ok"] = bool(
        sig_ok
        and content_ok
        and (key_trusted is not False)
        and (out["red_patch_green_ok"] or not require_red_patch_green)
        and not out["errors"]
    )
    return out


def _verify_archive_bundle(
    archive_path: Path,
    *,
    expect_key: Optional[str] = None,
    expect_bundle_key: Optional[str] = None,
    require_bundle_sig: bool = False,
    require_red_patch_green: bool = True,
) -> Dict[str, Any]:
    out: Dict[str, Any] = {
        "ok": False,
        "source_type": "awpack_archive",
        "path": str(archive_path),
        "bundle_sha256": "",
        "bundle_sha256_ok": True,
        "bundle_signature_ok": None,
        "signature_ok": False,
        "content_ok": False,
        "key_trusted": None,
        "red_patch_green_ok": False,
        "errors": [],
    }
    if not archive_path.is_file():
        out["errors"].append(f"archive not found: {archive_path}")
        return out

    data = archive_path.read_bytes()
    actual_sha = _sha256_bytes(data)
    out["bundle_sha256"] = actual_sha

    sha_sidecar = archive_path.with_name(archive_path.name + ".sha256")
    if sha_sidecar.is_file():
        parts = sha_sidecar.read_text(encoding="utf-8").split()
        expected_sha = parts[0].strip().lower() if parts else ""
        if expected_sha != actual_sha:
            out["bundle_sha256_ok"] = False
            out["errors"].append(
                f"archive sha256 mismatch: sidecar {expected_sha[:16]}... != actual {actual_sha[:16]}..."
            )
            return out

    sig_sidecar = archive_path.with_name(archive_path.name + ".sig")
    if sig_sidecar.is_file() or require_bundle_sig or expect_bundle_key:
        if not sig_sidecar.is_file():
            out["bundle_signature_ok"] = False
            out["errors"].append(f"missing required .sig sidecar for {archive_path.name}")
            return out
        sig_hex = sig_sidecar.read_text(encoding="utf-8").strip()
        try:
            from cryptography.exceptions import InvalidSignature
            from cryptography.hazmat.primitives.asymmetric.ed25519 import (
                Ed25519PublicKey,
            )
        except ImportError:
            out["bundle_signature_ok"] = False
            out["errors"].append("cryptography unavailable for bundle signature verification")
            return out

        pub_hex = (expect_bundle_key or "").strip()
        if not pub_hex:
            pub_sidecar = archive_path.with_name(archive_path.name + ".pub")
            if pub_sidecar.is_file():
                pub_hex = pub_sidecar.read_text(encoding="utf-8").strip()
            else:
                pub_hex = os.environ.get("AITHER_PACK_PUBLIC_KEY", "").strip()

        if not pub_hex:
            out["bundle_signature_ok"] = False
            out["errors"].append("no public key available to verify bundle .sig sidecar (fail-closed)")
            return out
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex)).verify(
                bytes.fromhex(sig_hex), data
            )
            out["bundle_signature_ok"] = True
            out["bundle_public_key"] = pub_hex.lower()
        except (InvalidSignature, ValueError) as exc:
            out["bundle_signature_ok"] = False
            out["errors"].append(f"bundle Ed25519 .sig verification failed: {exc}")
            return out

    with tempfile.TemporaryDirectory(prefix="awpatch-verify-") as tmp:
        stage = Path(tmp) / "extracted"
        stage.mkdir()
        try:
            _safe_extract_tar(archive_path, stage)
        except Exception as exc:
            out["errors"].append(f"archive extraction failed: {exc}")
            return out

        entries = list(stage.iterdir())
        root = entries[0] if len(entries) == 1 and entries[0].is_dir() else stage

        seal_dir: Optional[Path] = None
        for candidate in (root / "patches", root):
            if (candidate / awseal_mod.SEAL_NAME).is_file():
                seal_dir = candidate
                break
        if seal_dir is None:
            out["errors"].append("archive contains no embedded awseal.json (fail-closed)")
            return out

        inner = _verify_sealed_directory(
            seal_dir,
            expect_key=expect_key,
            require_red_patch_green=require_red_patch_green,
        )
        out.update({
            "signature_ok": inner["signature_ok"],
            "content_ok": inner["content_ok"],
            "key_trusted": inner["key_trusted"],
            "red_patch_green_ok": inner["red_patch_green_ok"],
            "red_patch_green": inner.get("red_patch_green"),
            "public_key": inner.get("public_key", ""),
            "tree_digest": inner.get("tree_digest", ""),
            "subject": inner.get("subject", ""),
            "created": inner.get("created", ""),
            "diff": inner.get("diff"),
            "files_verified": inner.get("files_verified", []),
            "inner_seal_relpath": str(seal_dir.relative_to(root)),
        })
        if (root / ".toolpack.yaml").is_file():
            out["has_toolpack_manifest"] = True
        if inner["errors"]:
            out["errors"].extend(inner["errors"])

    out["ok"] = bool(
        out["bundle_sha256_ok"]
        and (out["bundle_signature_ok"] is not False)
        and out["signature_ok"]
        and out["content_ok"]
        and (out["key_trusted"] is not False)
        and (out["red_patch_green_ok"] or not require_red_patch_green)
        and not out["errors"]
    )
    return out


def verify_patch_bundle(
    source: Union[None, str, Path, Dict[str, Any]] = None,
    *,
    expect_key: Optional[str] = None,
    expect_bundle_key: Optional[str] = None,
    require_bundle_sig: bool = False,
    require_red_patch_green: bool = True,
    base_url: Optional[str] = None,
    timeout: float = 15.0,
) -> Dict[str, Any]:
    """Fail-closed cryptographic verification of a signed security-patch bundle.

    ``source`` may be:
      - ``None``: fetches ``GET <base_url>/agents/microsec-soc-sweep/patches/signed``
      - an ``http://`` or ``https://`` URL
      - a ``dict`` (exact `:8240` signed bundle shape ``{awseal, files_raw, patches}``)
      - a JSON string representing a bundle dict
      - a local directory path containing ``awseal.json``
      - a local JSON file path containing a bundle dict
      - a local ``.awpack``, ``.tar.gz``, or ``.tgz`` archive
    """
    if isinstance(source, dict):
        return _verify_in_memory_bundle(
            source,
            expect_key=expect_key,
            require_red_patch_green=require_red_patch_green,
        )

    if source is None:
        try:
            bundle = fetch_signed_patch_bundle(base_url=base_url, timeout=timeout)
        except AwpatchError as exc:
            return {
                "ok": False,
                "source_type": "http",
                "signature_ok": False,
                "content_ok": False,
                "red_patch_green_ok": False,
                "errors": [str(exc)],
            }
        res = _verify_in_memory_bundle(
            bundle,
            expect_key=expect_key,
            require_red_patch_green=require_red_patch_green,
        )
        res["source_type"] = "http"
        res["source_url"] = f"{_resolve_base_url(base_url)}/agents/microsec-soc-sweep/patches/signed"
        return res

    if isinstance(source, str):
        stripped = source.strip()
        if stripped.startswith(("http://", "https://")):
            try:
                bundle = fetch_signed_patch_bundle(url=stripped, timeout=timeout)
            except AwpatchError as exc:
                return {
                    "ok": False,
                    "source_type": "http",
                    "source_url": stripped,
                    "signature_ok": False,
                    "content_ok": False,
                    "red_patch_green_ok": False,
                    "errors": [str(exc)],
                }
            res = _verify_in_memory_bundle(
                bundle,
                expect_key=expect_key,
                require_red_patch_green=require_red_patch_green,
            )
            res["source_type"] = "http"
            res["source_url"] = stripped
            return res

        if stripped.startswith("{"):
            try:
                parsed = json.loads(stripped)
            except ValueError as exc:
                return {
                    "ok": False,
                    "source_type": "json_str",
                    "signature_ok": False,
                    "content_ok": False,
                    "red_patch_green_ok": False,
                    "errors": [f"invalid JSON bundle: {exc}"],
                }
            return _verify_in_memory_bundle(
                parsed,
                expect_key=expect_key,
                require_red_patch_green=require_red_patch_green,
            )

    path = Path(source).expanduser()
    if path.is_dir():
        return _verify_sealed_directory(
            path,
            expect_key=expect_key,
            require_red_patch_green=require_red_patch_green,
        )
    if path.is_file():
        if path.name.endswith(ARCHIVE_SUFFIXES):
            return _verify_archive_bundle(
                path,
                expect_key=expect_key,
                expect_bundle_key=expect_bundle_key,
                require_bundle_sig=require_bundle_sig,
                require_red_patch_green=require_red_patch_green,
            )
        if path.suffix.lower() == ".json":
            try:
                parsed = json.loads(path.read_text(encoding="utf-8"))
            except Exception as exc:
                return {
                    "ok": False,
                    "source_type": "json_file",
                    "path": str(path),
                    "signature_ok": False,
                    "content_ok": False,
                    "red_patch_green_ok": False,
                    "errors": [f"failed to read JSON bundle {path}: {exc}"],
                }
            if isinstance(parsed, dict) and "awseal" in parsed and "files_raw" in parsed:
                res = _verify_in_memory_bundle(
                    parsed,
                    expect_key=expect_key,
                    require_red_patch_green=require_red_patch_green,
                )
                res["source_type"] = "json_file"
                res["path"] = str(path)
                return res
            if path.name == awseal_mod.SEAL_NAME:
                return _verify_sealed_directory(
                    path.parent,
                    expect_key=expect_key,
                    require_red_patch_green=require_red_patch_green,
                )

    return {
        "ok": False,
        "source_type": "unknown",
        "path": str(source),
        "signature_ok": False,
        "content_ok": False,
        "red_patch_green_ok": False,
        "errors": [f"unrecognized or missing patch bundle source: {source}"],
    }


def _is_prod_target(target: str) -> bool:
    import re

    t = str(target or "").strip().lower()
    extra = {
        item.strip().lower()
        for item in os.environ.get("AWPATCH_PROD_TARGETS", "").split(",")
        if item.strip()
    }
    if t in PROD_TARGETS or t in extra:
        return True
    tokens = [tok for tok in re.split(r"[:\-_./\s]+", t) if tok]
    return any(tok in PROD_TARGETS for tok in tokens)


def check_prod_approval_guard(
    targets: Optional[Sequence[str]] = None,
    *,
    include_prod: bool = False,
    prod_approved: bool = False,
    approval_card_id: str = "",
) -> Dict[str, Any]:
    """Enforce ``approval_required: true`` on prod targets (e.g. ``prod-node-01``).

    Never allows mutating or auto-enforcing ``prod`` without explicit
    ``include_prod=True``, ``prod_approved=True``, AND a non-empty ``approval_card_id``.
    """
    target_list = [str(t).strip() for t in (targets or []) if str(t).strip()]
    prod_requested = bool(include_prod) or any(_is_prod_target(t) for t in target_list)
    card = str(approval_card_id or "").strip()

    if not prod_requested:
        return {
            "allowed": True,
            "prod_requested": False,
            "approval_required": False,
            "status": "non_prod_allowed",
        }

    if include_prod and prod_approved and card:
        return {
            "allowed": True,
            "prod_requested": True,
            "approval_required": True,
            "prod_approved": True,
            "approval_card_id": card,
            "status": "prod_approved",
        }

    missing: List[str] = []
    if not include_prod:
        missing.append("include_prod=true")
    if not prod_approved:
        missing.append("prod_approved=true")
    if not card:
        missing.append("approval_card_id=<decision-card-id>")

    return {
        "allowed": False,
        "prod_requested": True,
        "approval_required": True,
        "prod_approved": bool(prod_approved),
        "approval_card_id": card,
        "status": "awaiting_prod_approval",
        "reason": (
            "prod targets (e.g. prod-node-01) have approval_required: true; "
            f"refusing automatic mutation without {', '.join(missing)}"
        ),
    }


def _state_file_for(policy_dir: Path) -> Path:
    """Store unsealed runtime state OUTSIDE the sealed policy directory so
    canonical ``awseal verify <policy_dir>`` always passes with zero added files."""
    resolved = policy_dir.resolve()
    return resolved.parent / f".{resolved.name}.awpatch-state.json"


def _snapshots_root_for(policy_dir: Path) -> Path:
    """Store rollback snapshots OUTSIDE the sealed policy directory so
    canonical ``awseal verify <policy_dir>`` and ``awseal verify <snap_dir>`` stay clean."""
    resolved = policy_dir.resolve()
    return resolved.parent / f".{resolved.name}.awpatch-snapshots"


def _read_local_policy_status(policy_dir: Path) -> Dict[str, Any]:
    info: Dict[str, Any] = {
        "policy_dir": str(policy_dir),
        "exists": policy_dir.is_dir(),
        "awseal_present": False,
        "awseal_verified": False,
        "signer_public_key_hex": "",
        "mode": "unknown",
        "bundle_id": "",
        "rules_count": 0,
        "snapshots": [],
    }
    if not policy_dir.is_dir():
        return info

    # Read sibling state file (never stored inside the sealed directory!)
    for state_candidate in (
        _state_file_for(policy_dir),
        policy_dir.parent / f"{policy_dir.name}-mode.json",
        policy_dir.parent / f"{policy_dir.name}.mode.json",
    ):
        if state_candidate.is_file():
            try:
                st = json.loads(state_candidate.read_text(encoding="utf-8"))
                if isinstance(st, dict):
                    if st.get("mode"):
                        info["mode"] = str(st["mode"])
                    if st.get("bundle_id"):
                        info["bundle_id"] = str(st["bundle_id"])
                    if st.get("updated_utc"):
                        info["updated_utc"] = str(st["updated_utc"])
                    break
            except Exception:
                pass

    active_rules = policy_dir / "active_rules.json"
    if active_rules.is_file():
        try:
            parsed = json.loads(active_rules.read_text(encoding="utf-8"))
            if isinstance(parsed, list):
                info["rules_count"] = len(parsed)
            elif isinstance(parsed, dict):
                rules = parsed.get("rules") or parsed.get("patches") or []
                info["rules_count"] = len(rules) if isinstance(rules, list) else 0
        except Exception:
            pass

    seal_path = policy_dir / awseal_mod.SEAL_NAME
    if seal_path.is_file():
        info["awseal_present"] = True
        try:
            seal = awseal_mod.load(policy_dir)
            info["signer_public_key_hex"] = seal.public_key.lower()
            vres = awseal_mod.verify(policy_dir)
            diff = vres.get("diff") or {"added": [], "removed": [], "modified": []}
            info["awseal_verified"] = bool(
                vres.get("ok")
                and vres.get("signature_ok")
                and vres.get("content_ok")
                and not (diff.get("added") or diff.get("removed") or diff.get("modified"))
            )
            info["awseal_diff"] = diff
            info["tree_digest"] = seal.tree_digest
        except Exception as exc:
            info["awseal_error"] = str(exc)

    snap_index = _snapshots_root_for(policy_dir) / "index.json"
    if snap_index.is_file():
        try:
            snaps = json.loads(snap_index.read_text(encoding="utf-8"))
            if isinstance(snaps, list):
                info["snapshots"] = snaps
        except Exception:
            pass

    return info


def get_patch_status(
    *,
    base_url: Optional[str] = None,
    policy_dir: Optional[Union[str, Path]] = None,
    limit: int = 10,
    timeout: float = 10.0,
) -> Dict[str, Any]:
    """Inspect active deployed patches, signer pubkey, mode, and per-host convergence."""
    resolved_url = _resolve_base_url(base_url)
    pdir = Path(policy_dir).expanduser() if policy_dir is not None else DEFAULT_POLICY_DIR
    local_state = _read_local_policy_status(pdir)

    dep_url = f"{resolved_url}/agents/microsec-soc-sweep/deployments?limit={int(limit)}"
    dep_code, dep_body = _http_json("GET", dep_url, timeout=timeout)

    signed_url = f"{resolved_url}/agents/microsec-soc-sweep/patches/signed"
    signed_code, signed_body = _http_json("GET", signed_url, timeout=timeout)

    result: Dict[str, Any] = {
        "ok": False,
        "threat_feed_url": resolved_url,
        "deployments_endpoint": {"http": dep_code, "available": dep_code == 200},
        "signed_patches_endpoint": {"http": signed_code, "available": signed_code == 200},
        "active_enforcement": {},
        "signer_public_key_hex": local_state.get("signer_public_key_hex", ""),
        "mode": local_state.get("mode", "unknown"),
        "snapshots": list(local_state.get("snapshots") or []),
        "deployments": [],
        "hosts": [],
        "local_policy": local_state,
    }

    if dep_code == 200 and isinstance(dep_body, dict):
        result["ok"] = True
        active = dep_body.get("active_enforcement") or {}
        result["active_enforcement"] = active
        if active.get("mode"):
            result["mode"] = str(active["mode"])
        if dep_body.get("snapshots") is not None:
            result["snapshots"] = dep_body["snapshots"]
        deployments = dep_body.get("deployments") or []
        result["deployments"] = deployments
        if deployments and isinstance(deployments[0], dict):
            result["hosts"] = deployments[0].get("targets") or []
    elif local_state["exists"]:
        result["ok"] = True

    if signed_code == 200 and isinstance(signed_body, dict):
        result["ok"] = True
        result["available_signed_bundle"] = {
            "bundle_id": signed_body.get("bundle_id"),
            "created_utc": signed_body.get("created_utc"),
            "rules_count": signed_body.get("rules_count"),
            "advisory_ids": signed_body.get("advisory_ids") or [],
            "signer_public_key_hex": signed_body.get("signer_public_key_hex")
            or (signed_body.get("awseal") or {}).get("public_key", ""),
        }
        if not result["signer_public_key_hex"]:
            result["signer_public_key_hex"] = result["available_signed_bundle"]["signer_public_key_hex"]

    if dep_code != 200:
        latest_code, latest_body = _http_json(
            "GET", f"{resolved_url}/agents/microsec-soc-sweep/latest", timeout=timeout
        )
        if latest_code == 200 and isinstance(latest_body, dict):
            latest = latest_body.get("latest") or {}
            aw = latest.get("awseal") or {}
            result["latest_sweep"] = {
                "sweep_id": latest.get("sweep_id"),
                "signer_public_key_hex": aw.get("public_key_hex") or aw.get("public_key", ""),
                "verified": aw.get("verified"),
            }
            if not result["signer_public_key_hex"] and result["latest_sweep"]["signer_public_key_hex"]:
                result["signer_public_key_hex"] = result["latest_sweep"]["signer_public_key_hex"]
            result["ok"] = True

    return result


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent)
    )
    os.close(fd)
    tmp = Path(tmp_name)
    try:
        tmp.write_bytes(data)
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def _snapshot_local_policy(policy_dir: Path, *, reason: str) -> Optional[Dict[str, Any]]:
    """Snapshot the currently active sealed local policy OUTSIDE policy_dir before mutation.

    Each snapshot directory contains ONLY the exact sealed files + ``awseal.json`` so
    canonical ``awseal verify <snap_dir>`` passes with zero added files.
    """
    seal_path = policy_dir / awseal_mod.SEAL_NAME
    if not seal_path.is_file():
        return None
    seal = awseal_mod.load(policy_dir)
    snap_id = f"snap-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{seal.tree_digest[:8]}"
    snap_root = _snapshots_root_for(policy_dir)
    snap_dir = snap_root / snap_id
    if snap_dir.exists():
        snap_id = f"{snap_id}-{os.getpid()}"
        snap_dir = snap_root / snap_id
    snap_dir.mkdir(parents=True, exist_ok=True)

    for rel in seal.files:
        src = _safe_rel_path(policy_dir, str(rel))
        if src.is_file():
            dst = _safe_rel_path(snap_dir, str(rel))
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
    shutil.copy2(seal_path, snap_dir / awseal_mod.SEAL_NAME)

    prev_mode = "unknown"
    prev_bundle_id = ""
    state_file = _state_file_for(policy_dir)
    if state_file.is_file():
        try:
            st = json.loads(state_file.read_text(encoding="utf-8"))
            prev_mode = str(st.get("mode") or "unknown")
            prev_bundle_id = str(st.get("bundle_id") or "")
        except Exception:
            pass

    meta = {
        "snapshot_id": snap_id,
        "created_utc": _utc_now(),
        "reason": reason,
        "bundle_id": prev_bundle_id,
        "mode": prev_mode,
        "signer_public_key_hex": seal.public_key.lower(),
        "tree_digest": seal.tree_digest,
        "files": sorted(seal.files.keys()),
    }

    index_file = snap_root / "index.json"
    index: List[Dict[str, Any]] = []
    if index_file.is_file():
        try:
            loaded = json.loads(index_file.read_text(encoding="utf-8"))
            if isinstance(loaded, list):
                index = loaded
        except Exception:
            pass
    index.append(meta)
    _atomic_write_bytes(
        index_file,
        (json.dumps(index[-25:], indent=2, sort_keys=True) + "\n").encode("utf-8"),
    )
    return meta


def _apply_local_policy(
    bundle: Dict[str, Any],
    *,
    policy_dir: Path,
    mode: str,
    expect_key: Optional[str] = None,
    require_red_patch_green: bool = True,
) -> Dict[str, Any]:
    ver = verify_patch_bundle(
        bundle,
        expect_key=expect_key,
        require_red_patch_green=require_red_patch_green,
    )
    if not ver["ok"]:
        return {
            "ok": False,
            "status": "verification_failed",
            "mode": mode,
            "policy_dir": str(policy_dir),
            "verification": ver,
            "errors": ver["errors"],
        }

    files_raw = bundle["files_raw"]
    # Validate ALL relative paths strictly BEFORE taking snapshots or writing any file!
    resolved_targets: List[Tuple[str, Path, bytes]] = []
    try:
        for rel, content in files_raw.items():
            target = _safe_rel_path(policy_dir, str(rel))
            resolved_targets.append((str(rel), target, _encode_raw_file(content)))
    except AwpatchError as exc:
        return {
            "ok": False,
            "status": "unsafe_path",
            "errors": [str(exc)],
        }

    policy_dir.mkdir(parents=True, exist_ok=True)
    snap_meta = _snapshot_local_policy(policy_dir, reason=f"pre-apply:{bundle.get('bundle_id', 'local')}")

    written_files: List[str] = []
    for rel, target, raw_bytes in resolved_targets:
        _atomic_write_bytes(target, raw_bytes)
        written_files.append(rel)

    # Remove any stale files or symlinks inside policy_dir that are NOT in the new sealed
    # file set so canonical `awseal verify <policy_dir>` stays 100% clean (zero extraneous files).
    keep_rel = {Path(str(rel)).as_posix() for rel in files_raw} | {awseal_mod.SEAL_NAME}
    for existing in list(policy_dir.rglob("*")):
        if existing.is_file() or existing.is_symlink():
            rel_posix = existing.relative_to(policy_dir).as_posix()
            if rel_posix not in keep_rel:
                existing.unlink(missing_ok=True)

    _atomic_write_bytes(
        policy_dir / awseal_mod.SEAL_NAME,
        (json.dumps(bundle["awseal"], indent=2, sort_keys=True) + "\n").encode("utf-8"),
    )

    state_doc = {
        "bundle_id": str(bundle.get("bundle_id") or ver.get("tree_digest", "")[:16]),
        "mode": mode,
        "updated_utc": _utc_now(),
        "signer_public_key_hex": ver["public_key"],
        "tree_digest": ver["tree_digest"],
        "files": sorted(written_files),
        "previous_snapshot_id": (snap_meta or {}).get("snapshot_id", ""),
    }
    _atomic_write_bytes(
        _state_file_for(policy_dir),
        (json.dumps(state_doc, indent=2, sort_keys=True) + "\n").encode("utf-8"),
    )

    post_state = _read_local_policy_status(policy_dir)
    if not post_state.get("awseal_verified"):
        return {
            "ok": False,
            "status": "post_write_verification_failed",
            "policy_dir": str(policy_dir),
            "local_policy": post_state,
            "errors": ["post-write awseal verification failed"],
        }

    return {
        "ok": True,
        "deploy_id": f"local-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}",
        "deployed_utc": state_doc["updated_utc"],
        "mode": mode,
        "bundle_id": state_doc["bundle_id"],
        "snapshot_id": (snap_meta or {}).get("snapshot_id", ""),
        "policy_dir": str(policy_dir),
        "verification": ver,
        "files_written": sorted(written_files),
        "enforcement": {
            "mode": mode,
            "bundle_id": state_doc["bundle_id"],
            "rules_count": post_state["rules_count"],
            "awseal_verified": True,
        },
    }


def apply_patch(
    *,
    mode: str = "audit",
    targets: Optional[Sequence[str]] = None,
    bundle: Optional[Union[str, Path, Dict[str, Any]]] = None,
    expect_key: Optional[str] = None,
    require_red_patch_green: bool = True,
    include_prod: bool = False,
    prod_approved: bool = False,
    approval_card_id: str = "",
    base_url: Optional[str] = None,
    policy_dir: Optional[Union[str, Path]] = None,
    local_only: bool = False,
    timeout: float = 30.0,
) -> Dict[str, Any]:
    """Verify Ed25519 + RED->PATCH->GREEN first, enforce prod guard, then deploy.

    When ``local_only=True`` (or ``policy_dir`` is explicitly provided), applies atomically
    to the local policy directory with a pre-apply rollback snapshot. Otherwise invokes
    ``POST <base_url>/agents/microsec-soc-sweep/deploy`` after local fail-closed verification.
    """
    norm_mode = str(mode or "audit").strip().lower()
    if norm_mode not in VALID_MODES:
        return {
            "ok": False,
            "status": "invalid_mode",
            "errors": [f"invalid mode {mode!r}; expected one of {VALID_MODES}"],
        }

    guard = check_prod_approval_guard(
        targets,
        include_prod=include_prod,
        prod_approved=prod_approved,
        approval_card_id=approval_card_id,
    )
    if not guard["allowed"]:
        return {
            "ok": False,
            "status": "awaiting_prod_approval",
            "mode": norm_mode,
            "prod_guard": guard,
            "errors": [guard["reason"]],
        }

    bundle_dict: Optional[Dict[str, Any]] = None
    if bundle is None:
        try:
            bundle_dict = fetch_signed_patch_bundle(base_url=base_url, timeout=timeout)
        except AwpatchError as exc:
            return {
                "ok": False,
                "status": "fetch_failed",
                "mode": norm_mode,
                "errors": [str(exc)],
            }
    elif isinstance(bundle, dict):
        bundle_dict = bundle
    else:
        bundle_dict = _load_bundle_dict_from_source(bundle, base_url=base_url, timeout=timeout)
        if bundle_dict is None:
            return {
                "ok": False,
                "status": "invalid_bundle",
                "mode": norm_mode,
                "errors": [f"could not load signed patch bundle from {bundle!r}"],
            }

    ver = verify_patch_bundle(
        bundle_dict,
        expect_key=expect_key,
        require_red_patch_green=require_red_patch_green,
    )
    if not ver["ok"]:
        return {
            "ok": False,
            "status": "verification_failed",
            "mode": norm_mode,
            "verification": ver,
            "errors": ver["errors"],
        }

    if local_only or policy_dir is not None:
        pdir = Path(policy_dir).expanduser() if policy_dir is not None else DEFAULT_POLICY_DIR
        return _apply_local_policy(
            bundle_dict,
            policy_dir=pdir,
            mode=norm_mode,
            expect_key=expect_key,
            require_red_patch_green=require_red_patch_green,
        )

    deploy_url = f"{_resolve_base_url(base_url)}/agents/microsec-soc-sweep/deploy"
    req_body: Dict[str, Any] = {
        "mode": norm_mode,
        "include_prod": bool(include_prod),
        "prod_approved": bool(prod_approved),
        "approval_card_id": str(approval_card_id or "").strip(),
        "bundle": {
            "awseal": bundle_dict["awseal"],
            "files_raw": bundle_dict["files_raw"],
        },
    }
    if targets:
        req_body["targets"] = [str(t).strip() for t in targets if str(t).strip()]

    status_code, resp = _http_json("POST", deploy_url, req_body, timeout=timeout)
    if status_code != 200 or not isinstance(resp, dict) or not resp.get("ok"):
        return {
            "ok": False,
            "status": "deploy_rejected",
            "http": status_code,
            "deploy_url": deploy_url,
            "local_verification": ver,
            "response": resp,
            "errors": [f"deploy endpoint returned HTTP {status_code}: {resp}"],
        }

    resp = dict(resp)
    resp["local_verification"] = ver
    resp["prod_guard"] = guard
    return resp


def rollback_patch(
    *,
    snapshot_id: Optional[str] = None,
    mode: Optional[str] = None,
    expect_key: Optional[str] = None,
    base_url: Optional[str] = None,
    policy_dir: Optional[Union[str, Path]] = None,
    local_only: bool = False,
    timeout: float = 20.0,
) -> Dict[str, Any]:
    """Re-verify snapshot Ed25519 signature and restore the previous verified rule snapshot."""
    if mode is not None and str(mode).strip().lower() not in VALID_MODES:
        return {
            "ok": False,
            "status": "invalid_mode",
            "errors": [f"invalid mode {mode!r}; expected one of {VALID_MODES}"],
        }

    if local_only or policy_dir is not None:
        pdir = Path(policy_dir).expanduser() if policy_dir is not None else DEFAULT_POLICY_DIR
        return _rollback_local_policy(
            pdir,
            snapshot_id=snapshot_id,
            mode=mode,
            expect_key=expect_key,
        )

    rb_url = f"{_resolve_base_url(base_url)}/agents/microsec-soc-sweep/rollback"
    payload: Dict[str, Any] = {}
    if snapshot_id:
        payload["snapshot_id"] = str(snapshot_id).strip()
    if mode:
        payload["mode"] = str(mode).strip().lower()

    status_code, resp = _http_json("POST", rb_url, payload, timeout=timeout)
    if status_code != 200 or not isinstance(resp, dict) or not resp.get("ok"):
        return {
            "ok": False,
            "status": "rollback_failed",
            "http": status_code,
            "rollback_url": rb_url,
            "response": resp,
            "errors": [f"rollback endpoint returned HTTP {status_code}: {resp}"],
        }
    return resp


def _rollback_local_policy(
    policy_dir: Path,
    *,
    snapshot_id: Optional[str] = None,
    mode: Optional[str] = None,
    expect_key: Optional[str] = None,
) -> Dict[str, Any]:
    snap_root = _snapshots_root_for(policy_dir)
    index_file = snap_root / "index.json"
    if not index_file.is_file():
        return {
            "ok": False,
            "status": "no_snapshots",
            "policy_dir": str(policy_dir),
            "errors": [f"no rollback snapshots found in {snap_root}"],
        }

    try:
        entries = json.loads(index_file.read_text(encoding="utf-8"))
    except Exception as exc:
        return {
            "ok": False,
            "status": "corrupt_snapshot_index",
            "errors": [f"failed to read snapshot index: {exc}"],
        }
    if not isinstance(entries, list) or not entries:
        return {
            "ok": False,
            "status": "no_snapshots",
            "errors": ["snapshot index is empty"],
        }

    chosen: Optional[Dict[str, Any]] = None
    if snapshot_id:
        for entry in reversed(entries):
            if str(entry.get("snapshot_id")) == str(snapshot_id).strip():
                chosen = entry
                break
    else:
        chosen = entries[-1]

    if chosen is None:
        return {
            "ok": False,
            "status": "snapshot_not_found",
            "errors": [f"snapshot {snapshot_id!r} not found"],
        }

    sid = str(chosen["snapshot_id"])
    try:
        snap_dir = _safe_rel_path(snap_root, sid)
    except AwpatchError as exc:
        return {
            "ok": False,
            "status": "snapshot_unsafe_id",
            "errors": [f"unsafe snapshot_id {sid!r}: {exc}"],
        }
    if not snap_dir.is_dir():
        return {
            "ok": False,
            "status": "snapshot_dir_missing",
            "errors": [f"snapshot directory missing: {snap_dir}"],
        }

    # Verify the snapshot's awseal.json via canonical awseal.verify strictly FAIL-CLOSED!
    seal_path = snap_dir / awseal_mod.SEAL_NAME
    if not seal_path.is_file():
        return {
            "ok": False,
            "status": "snapshot_unsealed",
            "errors": [f"snapshot {sid} missing awseal.json (refusing rollback)"],
        }

    trusted = _resolve_trusted_keys(expect_key)
    verify_expect = next(iter(trusted)) if (trusted is not None and len(trusted) == 1) else None
    try:
        seal = awseal_mod.load(snap_dir)
        vres = awseal_mod.verify(snap_dir, expect_key=verify_expect)
    except SealError as exc:
        return {
            "ok": False,
            "status": "snapshot_invalid_seal",
            "errors": [f"snapshot {sid} invalid seal: {exc}"],
        }

    diff = vres.get("diff") or {"added": [], "removed": [], "modified": []}
    key_ok = (seal.public_key.lower() in trusted) if trusted is not None else (vres.get("key_trusted") is not False)
    if not (
        vres.get("ok")
        and vres.get("signature_ok")
        and vres.get("content_ok")
        and key_ok
        and not (diff.get("added") or diff.get("removed") or diff.get("modified"))
    ):
        return {
            "ok": False,
            "status": "snapshot_tampered",
            "snapshot_id": sid,
            "verification": vres,
            "errors": [f"snapshot {sid} failed Ed25519 verification; refusing rollback"],
        }

    files_raw: Dict[str, bytes] = {}
    restore_plan: List[Tuple[str, Path, bytes]] = []
    try:
        for rel in seal.files:
            src_fp = _safe_rel_path(snap_dir, str(rel))
            dst_fp = _safe_rel_path(policy_dir, str(rel))
            raw_bytes = src_fp.read_bytes()
            files_raw[str(rel)] = raw_bytes
            restore_plan.append((str(rel), dst_fp, raw_bytes))
    except (AwpatchError, OSError) as exc:
        return {
            "ok": False,
            "status": "snapshot_unsafe_path",
            "snapshot_id": sid,
            "errors": [f"snapshot {sid} contains unsafe or unreadable file path: {exc}"],
        }

    # Atomically restore every verified file + awseal.json first, then clean stale unsealed files
    policy_dir.mkdir(parents=True, exist_ok=True)
    for _rel, dst_fp, data in restore_plan:
        _atomic_write_bytes(dst_fp, data)
    _atomic_write_bytes(policy_dir / awseal_mod.SEAL_NAME, seal_path.read_bytes())

    keep_rel = {Path(str(rel)).as_posix() for rel in files_raw} | {awseal_mod.SEAL_NAME}
    for existing in list(policy_dir.rglob("*")):
        if existing.is_file() or existing.is_symlink():
            if existing.relative_to(policy_dir).as_posix() not in keep_rel:
                existing.unlink(missing_ok=True)

    restored_mode = str(mode or chosen.get("mode") or "audit").strip().lower()
    state_doc = {
        "bundle_id": str(chosen.get("bundle_id") or seal.tree_digest[:16]),
        "mode": restored_mode,
        "updated_utc": _utc_now(),
        "rolled_back_from_snapshot": sid,
        "signer_public_key_hex": seal.public_key.lower(),
        "tree_digest": seal.tree_digest,
        "files": sorted(files_raw.keys()),
    }
    _atomic_write_bytes(
        _state_file_for(policy_dir),
        (json.dumps(state_doc, indent=2, sort_keys=True) + "\n").encode("utf-8"),
    )

    post_state = _read_local_policy_status(policy_dir)
    return {
        "ok": True,
        "rollback_id": f"rb-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}",
        "restored_snapshot_id": sid,
        "bundle_id": state_doc["bundle_id"],
        "mode": restored_mode,
        "signer_public_key_hex": seal.public_key.lower(),
        "tree_digest": seal.tree_digest,
        "files_restored": sorted(files_raw.keys()),
        "enforcement": {
            "mode": restored_mode,
            "bundle_id": state_doc["bundle_id"],
            "rules_count": post_state["rules_count"],
            "awseal_verified": bool(post_state.get("awseal_verified")),
        },
    }


def _read_sealed_dir_files(seal_dir: Path, seal_dict: Dict[str, Any]) -> Dict[str, Any]:
    """Read sealed files from ``seal_dir`` safely (rejecting path traversal)."""
    files_raw: Dict[str, Any] = {}
    for rel in (seal_dict.get("files") or {}).keys():
        fp = _safe_rel_path(seal_dir, str(rel))
        if fp.is_file():
            raw = fp.read_bytes()
            try:
                files_raw[str(rel)] = raw.decode("utf-8")
            except UnicodeDecodeError:
                files_raw[str(rel)] = raw
    return files_raw


def _load_bundle_dict_from_source(
    source: Union[str, Path, Dict[str, Any]],
    *,
    base_url: Optional[str] = None,
    timeout: float = 15.0,
) -> Optional[Dict[str, Any]]:
    if isinstance(source, dict):
        return source
    if isinstance(source, str):
        s = source.strip()
        if s.startswith(("http://", "https://")):
            return fetch_signed_patch_bundle(url=s, timeout=timeout)
        if s.startswith("{"):
            parsed = json.loads(s)
            return parsed if isinstance(parsed, dict) else None

    p = Path(source).expanduser()
    if p.is_file() and p.name.endswith(ARCHIVE_SUFFIXES):
        with tempfile.TemporaryDirectory(prefix="awpatch-load-") as tmp:
            stage = Path(tmp) / "extracted"
            stage.mkdir()
            _safe_extract_tar(p, stage)
            entries = list(stage.iterdir())
            root = entries[0] if len(entries) == 1 and entries[0].is_dir() else stage
            seal_dir: Optional[Path] = None
            for candidate in (root / "patches", root):
                if (candidate / awseal_mod.SEAL_NAME).is_file():
                    seal_dir = candidate
                    break
            if seal_dir is not None:
                seal_dict = json.loads((seal_dir / awseal_mod.SEAL_NAME).read_text(encoding="utf-8"))
                files_raw_arc = _read_sealed_dir_files(seal_dir, seal_dict)
                subject = str(seal_dict.get("subject") or "")
                bid = subject.split(":", 1)[1] if ":" in subject else p.stem
                return {
                    "bundle_id": bid,
                    "signer_public_key_hex": str(seal_dict.get("public_key") or ""),
                    "awseal": seal_dict,
                    "files_raw": files_raw_arc,
                }
    if p.is_file() and p.suffix.lower() == ".json":
        parsed = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(parsed, dict) and "awseal" in parsed and "files_raw" in parsed:
            return parsed
    if p.is_dir() and (p / awseal_mod.SEAL_NAME).is_file():
        seal_dict = json.loads((p / awseal_mod.SEAL_NAME).read_text(encoding="utf-8"))
        files_raw = _read_sealed_dir_files(p, seal_dict)
        return {
            "bundle_id": p.name,
            "signer_public_key_hex": str(seal_dict.get("public_key") or ""),
            "awseal": seal_dict,
            "files_raw": files_raw,
        }
    return None
