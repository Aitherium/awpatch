"""Deterministic CycloneDX delta + VEX compliance receipts and awdit ledger emitter.

Produces CycloneDX 1.5-compatible JSON attestations linking:
  - ``awseal`` Ed25519 tree digest & signer public key
  - ``RED->PATCH->GREEN`` verification proof status
  - pre-apply ``snapshot_id`` for verified atomic rollback
  - affected component deltas and VEX vulnerability resolutions

Optionally signs the canonical receipt with Ed25519 and appends it to an
``awdit`` tamper-evident hash-chained ledger (with a stdlib hash-chained JSONL
fallback when ``awdit`` is not installed).
"""

from __future__ import annotations

import hashlib
import json
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Union

from .awpack_bridge import _load_ed25519_signing_seed
from .core import AwpatchError, _atomic_write_bytes, _utc_now

CYCLONEDX_SPEC_VERSION = "1.5"
_UUID_NAMESPACE = uuid.UUID("7f44a2c6-9e77-4f82-8e4c-0e2c618a0f12")
_GENESIS = "0" * 64


def _canonical_bytes(doc: Dict[str, Any]) -> bytes:
    return json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def _extract_advisories(
    apply_result: Dict[str, Any],
    verification: Optional[Dict[str, Any]],
    explicit: Optional[Sequence[Dict[str, Any]]],
) -> List[Dict[str, Any]]:
    if explicit:
        return [dict(a) for a in explicit if isinstance(a, dict)]

    ids: List[str] = []
    ver = verification or apply_result.get("verification") or {}
    rpg = ver.get("red_patch_green") if isinstance(ver, dict) else None
    if isinstance(rpg, dict):
        for aid in rpg.get("advisory_ids") or []:
            s = str(aid).strip()
            if s and s not in ids:
                ids.append(s)
    for cve in apply_result.get("cves") or []:
        s = str(cve).strip()
        if s and s not in ids:
            ids.append(s)
    return [{"id": aid} for aid in ids]


def _extract_components(
    driver: str,
    apply_result: Dict[str, Any],
    explicit: Optional[Sequence[Dict[str, Any]]],
) -> List[Dict[str, Any]]:
    if explicit:
        return [dict(c) for c in explicit if isinstance(c, dict)]

    components: List[Dict[str, Any]] = []
    if driver == "container-oci":
        new_img = str(apply_result.get("new_image") or "")
        new_dig = str(apply_result.get("new_digest") or "")
        prev_dig = str(apply_result.get("previous_digest") or "")
        if new_img:
            comp: Dict[str, Any] = {
                "type": "container",
                "name": new_img.split("@", 1)[0],
                "version": new_dig,
                "properties": [
                    {"name": "awpatch:driver", "value": driver},
                    {"name": "awpatch:previous_digest", "value": prev_dig},
                    {"name": "awpatch:new_digest", "value": new_dig},
                ],
            }
            if new_dig.startswith("sha256:"):
                comp["hashes"] = [{"alg": "SHA-256", "content": new_dig.split(":", 1)[1]}]
            components.append(comp)
    elif driver in ("config-dropin", "binary-wheel"):
        target = str(apply_result.get("target_path") or "")
        sha = str(apply_result.get("new_sha256") or apply_result.get("sha256") or "")
        prev_sha = str(
            apply_result.get("old_sha256") or apply_result.get("previous_sha256") or ""
        )
        comp = {
            "type": "file" if driver == "config-dropin" else "application",
            "name": target,
            "properties": [
                {"name": "awpatch:driver", "value": driver},
                {"name": "awpatch:previous_sha256", "value": prev_sha},
            ],
        }
        if sha:
            comp["hashes"] = [{"alg": "SHA-256", "content": sha}]
        components.append(comp)
    elif driver == "os-pkg":
        mgr = str(apply_result.get("manager") or "os-pkg")
        prev_vers = dict((apply_result.get("rollback_metadata") or {}).get("previous_versions") or {})
        for pkg in apply_result.get("packages") or []:
            components.append(
                {
                    "type": "library",
                    "name": str(pkg),
                    "properties": [
                        {"name": "awpatch:driver", "value": driver},
                        {"name": "awpatch:manager", "value": mgr},
                        {"name": "awpatch:previous_version", "value": str(prev_vers.get(pkg, ""))},
                    ],
                }
            )
    else:
        bundle_id = str(apply_result.get("bundle_id") or "microsec-rules")
        components.append(
            {
                "type": "data",
                "name": bundle_id,
                "properties": [
                    {"name": "awpatch:driver", "value": driver},
                    {"name": "awpatch:mode", "value": str(apply_result.get("mode") or "")},
                ],
            }
        )
    return components


def build_cyclonedx_vex_receipt(
    *,
    driver: str,
    apply_result: Dict[str, Any],
    verification: Optional[Dict[str, Any]] = None,
    snapshot_id: Optional[str] = None,
    advisories: Optional[Sequence[Dict[str, Any]]] = None,
    components: Optional[Sequence[Dict[str, Any]]] = None,
    rollout: Optional[Dict[str, Any]] = None,
    subject: str = "",
    timestamp_utc: Optional[str] = None,
    signing_key_path: Optional[Union[str, Path]] = None,
) -> Dict[str, Any]:
    """Build a deterministic CycloneDX 1.5 delta + VEX compliance attestation."""
    from . import __version__

    ver = verification or (
        apply_result.get("verification")
        if isinstance(apply_result.get("verification"), dict)
        else {}
    )
    eff_snapshot_id = str(
        snapshot_id if snapshot_id is not None else (apply_result.get("snapshot_id") or "")
    )
    ts = str(timestamp_utc or _utc_now())
    ok = bool(apply_result.get("ok"))
    awseal_digest = str(ver.get("tree_digest") or apply_result.get("tree_digest") or "")
    awseal_pub = str(
        ver.get("public_key") or apply_result.get("signer_public_key_hex") or ""
    ).lower()
    rpg_ok = bool(ver.get("red_patch_green_ok"))

    adv_list = _extract_advisories(apply_result, ver, advisories)
    comp_list = _extract_components(driver, apply_result, components)

    vex_entries: List[Dict[str, Any]] = []
    for adv in adv_list:
        adv_id = str(adv.get("id") or adv.get("advisory_id") or "").strip()
        if not adv_id:
            continue
        state = str(adv.get("state") or ("resolved" if ok else "in_triage"))
        entry: Dict[str, Any] = {
            "id": adv_id,
            "analysis": {
                "state": state,
                "response": ["update"] if ok else ["will_not_fix"],
                "detail": str(
                    adv.get("detail")
                    or (
                        f"Patched via awpatch driver={driver}"
                        + (" with RED->PATCH->GREEN proof verified" if rpg_ok else "")
                    )
                ),
            },
        }
        if eff_snapshot_id:
            entry["analysis"]["snapshot_id"] = eff_snapshot_id
        vex_entries.append(entry)

    core_body: Dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": CYCLONEDX_SPEC_VERSION,
        "version": 1,
        "metadata": {
            "timestamp": ts,
            "tools": [
                {
                    "vendor": "Aitherium",
                    "name": "awpatch",
                    "version": __version__,
                }
            ],
            "properties": [
                {"name": "awpatch:driver", "value": str(driver)},
                {"name": "awpatch:subject", "value": str(subject or apply_result.get("bundle_id") or "")},
                {"name": "awpatch:snapshot_id", "value": eff_snapshot_id},
                {"name": "awpatch:awseal_tree_digest", "value": awseal_digest},
                {"name": "awpatch:awseal_public_key", "value": awseal_pub},
                {"name": "awpatch:red_patch_green_verified", "value": str(rpg_ok).lower()},
            ],
        },
        "components": comp_list,
        "vulnerabilities": vex_entries,
        "awpatch_attestation": {
            "driver": str(driver),
            "ok": ok,
            "status": str(apply_result.get("status") or ("applied" if ok else "failed")),
            "awseal_tree_digest": awseal_digest,
            "awseal_public_key": awseal_pub,
            "red_patch_green_verified": rpg_ok,
            "snapshot_id": eff_snapshot_id,
            "rollout_status": str((rollout or {}).get("status") or ""),
        },
    }

    digest_hex = hashlib.sha256(_canonical_bytes(core_body)).hexdigest()
    serial = f"urn:uuid:{uuid.uuid5(_UUID_NAMESPACE, digest_hex)}"
    receipt: Dict[str, Any] = {
        **core_body,
        "serialNumber": serial,
        "awpatch_attestation": {
            **core_body["awpatch_attestation"],
            "receipt_sha256": digest_hex,
        },
    }

    if signing_key_path is not None:
        key_p = Path(signing_key_path).expanduser()
        if not key_p.is_file():
            raise AwpatchError(f"receipt signing key not found: {key_p}")
        priv, _seed_hex, pub_hex = _load_ed25519_signing_seed(key_p)
        sig_hex = priv.sign(_canonical_bytes(receipt)).hex()
        receipt["signature"] = {
            "algorithm": "Ed25519",
            "public_key": pub_hex,
            "value": sig_hex,
        }

    return receipt


def verify_vex_receipt(
    receipt: Dict[str, Any],
    *,
    expect_key: Optional[str] = None,
) -> Dict[str, Any]:
    """Verify deterministic SHA-256 digest and optional Ed25519 signature of a VEX receipt."""
    errors: List[str] = []
    if not isinstance(receipt, dict) or receipt.get("bomFormat") != "CycloneDX":
        return {"ok": False, "errors": ["not a CycloneDX awpatch receipt"]}

    att = receipt.get("awpatch_attestation")
    if not isinstance(att, dict) or not att.get("receipt_sha256"):
        return {"ok": False, "errors": ["missing awpatch_attestation.receipt_sha256"]}

    recorded_sha = str(att["receipt_sha256"])
    unsigned = {k: v for k, v in receipt.items() if k != "signature"}
    core_body = {k: v for k, v in unsigned.items() if k != "serialNumber"}
    core_body["awpatch_attestation"] = {
        k: v for k, v in att.items() if k != "receipt_sha256"
    }
    computed_sha = hashlib.sha256(_canonical_bytes(core_body)).hexdigest()
    digest_ok = computed_sha == recorded_sha
    if not digest_ok:
        errors.append(
            f"receipt digest mismatch: recorded {recorded_sha[:16]}... != computed {computed_sha[:16]}..."
        )

    sig_ok: Optional[bool] = None
    key_trusted: Optional[bool] = None
    sig_obj = receipt.get("signature")
    if sig_obj is not None or expect_key is not None:
        if not isinstance(sig_obj, dict):
            sig_ok = False
            errors.append("missing required Ed25519 receipt signature")
        else:
            pub_hex = str(sig_obj.get("public_key") or "").strip().lower()
            sig_hex = str(sig_obj.get("value") or "").strip()
            try:
                from cryptography.hazmat.primitives.asymmetric.ed25519 import (
                    Ed25519PublicKey,
                )

                Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex)).verify(
                    bytes.fromhex(sig_hex), _canonical_bytes(unsigned)
                )
                sig_ok = True
            except Exception as exc:
                sig_ok = False
                errors.append(f"Ed25519 receipt signature verification failed: {exc}")
            if expect_key is not None:
                key_trusted = pub_hex == str(expect_key).strip().lower()
                if not key_trusted:
                    errors.append(f"receipt signer {pub_hex[:16]}... is not trusted")

    ok = digest_ok and (sig_ok is not False) and (key_trusted is not False) and not errors
    return {
        "ok": ok,
        "digest_ok": digest_ok,
        "signature_ok": sig_ok,
        "key_trusted": key_trusted,
        "receipt_sha256": computed_sha,
        "errors": errors,
    }


def _append_fallback_ledger(log_path: Path, event: str, fields: Dict[str, Any]) -> Dict[str, Any]:
    """Append a hash-chained JSONL record when ``awdit`` is not installed."""
    log_path.parent.mkdir(parents=True, exist_ok=True)
    prev = _GENESIS
    if log_path.is_file():
        lines = [ln for ln in log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        if lines:
            try:
                last = json.loads(lines[-1])
                if isinstance(last, dict) and isinstance(last.get("hash"), str):
                    prev = last["hash"]
            except ValueError:
                pass
    body = {"ts": _utc_now(), "event": event, "prev": prev, "data": fields}
    h = hashlib.sha256()
    h.update(prev.encode("ascii"))
    h.update(b"\x00")
    h.update(_canonical_bytes(body))
    rec = {**body, "hash": h.hexdigest()}
    with log_path.open("a", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(rec, sort_keys=True, separators=(",", ":")) + "\n")
    return rec


def emit_receipt(
    receipt: Dict[str, Any],
    *,
    output_path: Optional[Union[str, Path]] = None,
    awdit_log_path: Optional[Union[str, Path]] = None,
    use_awdit: bool = True,
) -> Dict[str, Any]:
    """Persist a CycloneDX/VEX receipt to disk and optionally append to an ``awdit`` ledger."""
    out: Dict[str, Any] = {
        "ok": True,
        "serialNumber": str(receipt.get("serialNumber") or ""),
        "receipt_sha256": str((receipt.get("awpatch_attestation") or {}).get("receipt_sha256") or ""),
        "output_path": None,
        "awdit_log_path": None,
        "awdit_backend": None,
        "awdit_hash": "",
        "errors": [],
    }

    if output_path is not None:
        dst = Path(output_path).expanduser().resolve()
        _atomic_write_bytes(
            dst, (json.dumps(receipt, indent=2, sort_keys=True) + "\n").encode("utf-8")
        )
        out["output_path"] = str(dst)

    if awdit_log_path is not None:
        log_p = Path(awdit_log_path).expanduser().resolve()
        att = dict(receipt.get("awpatch_attestation") or {})
        fields = {
            "serialNumber": out["serialNumber"],
            "receipt_sha256": out["receipt_sha256"],
            "driver": att.get("driver", ""),
            "ok": att.get("ok", False),
            "status": att.get("status", ""),
            "snapshot_id": att.get("snapshot_id", ""),
            "awseal_tree_digest": att.get("awseal_tree_digest", ""),
            "red_patch_green_verified": att.get("red_patch_green_verified", False),
            "vulnerabilities": [v.get("id") for v in (receipt.get("vulnerabilities") or [])],
        }
        used_awdit = False
        if use_awdit:
            try:
                import awdit  # type: ignore[import-not-found]

                rec = awdit.append(log_p, "awpatch.vex_receipt", **fields)
                out["awdit_backend"] = "awdit"
                out["awdit_hash"] = str(rec.get("hash") or "")
                out["awdit_log_path"] = str(log_p)
                used_awdit = True
            except ImportError:
                used_awdit = False
        if not used_awdit:
            rec = _append_fallback_ledger(log_p, "awpatch.vex_receipt", fields)
            out["awdit_backend"] = "stdlib_jsonl"
            out["awdit_hash"] = str(rec.get("hash") or "")
            out["awdit_log_path"] = str(log_p)

    return out
