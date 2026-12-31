"""Bridge between verified awpatch bundles and the native awpack / adk pack supply chain.

Packages verified, awseal-signed security patches into a reproducible PKA001-PKA009-clean
``.awpack`` bundle (PAX+gzip ``adk pack build`` format + ``.sha256`` + optional Ed25519
``.sig`` + embedded ``patches/awseal.json``), and optionally publishes the bundle into an
Ed25519-signed ``awpack`` ``repo-index.json`` so ``awnix`` endpoints and fleet agents can
sync, check, install, upgrade, and roll back patches directly through ``awpack``.
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional, Sequence, Tuple, Union

from awseal import seal as awseal_mod

from .core import (
    AwpatchError,
    _encode_raw_file,
    _load_bundle_dict_from_source,
    _safe_rel_path,
    fetch_signed_patch_bundle,
    verify_patch_bundle,
)

_ID_RE = re.compile(r"^[a-z][a-z0-9._-]{2,63}$")
_SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")
_RESERVED_PREFIXES = ("aither", "aitherium", "adk", "awdk")


_EXPORTED_INIT = '''\
"""Signed security-patch rule bundle exported by awpatch for awpack distribution."""

from __future__ import annotations

from importlib import util
from pathlib import Path


def _load_tools():
    tools_path = Path(__file__).resolve().parent / "tools.py"
    spec = util.spec_from_file_location("awpatch_exported_bundle_tools", tools_path)
    mod = util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


_MOD = _load_tools()

TOOLS = [
    _MOD.awpatch_bundle_verify,
    _MOD.awpatch_bundle_manifest,
]


def register(registry) -> int:
    count = 0
    for fn in TOOLS:
        try:
            if hasattr(registry, "register_function"):
                registry.register_function(fn)
            elif hasattr(registry, "register"):
                registry.register(fn)
            elif callable(registry):
                registry(fn)
            count += 1
        except Exception:
            continue
    return count
'''


_EXPORTED_TOOLS = '''\
"""Verification and inspection tools embedded inside an exported .awpack patch bundle."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

from awseal import seal as awseal_mod

_PACK_DIR = Path(__file__).resolve().parent
_PATCHES_DIR = _PACK_DIR / "patches"


def awpatch_bundle_verify(expect_key: Optional[str] = None) -> str:
    """Verify the embedded awseal Ed25519 signature over this patch bundle's rule files.

    Fails closed on any 1-byte mutation or untrusted signer public key.
    """
    try:
        res = awseal_mod.verify(_PATCHES_DIR, expect_key=expect_key)
    except Exception as exc:
        return json.dumps({"ok": False, "error": str(exc)}, indent=2, sort_keys=True)
    return json.dumps(res, indent=2, sort_keys=True)


def awpatch_bundle_manifest() -> str:
    """Return the signed manifest and embedded file list shipped inside this .awpack patch bundle."""
    seal_file = _PATCHES_DIR / awseal_mod.SEAL_NAME
    if not seal_file.is_file():
        return json.dumps({"ok": False, "error": "missing patches/awseal.json"}, indent=2)
    seal = json.loads(seal_file.read_text(encoding="utf-8"))
    return json.dumps(
        {
            "ok": True,
            "pack_dir": str(_PACK_DIR),
            "subject": seal.get("subject", ""),
            "created": seal.get("created", ""),
            "signer_public_key_hex": seal.get("public_key", ""),
            "tree_digest": seal.get("tree_digest", ""),
            "files": sorted((seal.get("files") or {}).keys()),
        },
        indent=2,
        sort_keys=True,
    )
'''


def _load_ed25519_signing_seed_from_text(raw_text: str, *, label: str = "signing_key") -> Tuple[Any, str, str]:
    """Load either a raw 64-hex Ed25519 seed (adk/awpack format) or PKCS8 PEM (awseal format)."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    text = str(raw_text or "").strip()
    if not text:
        raise AwpatchError(f"{label} is empty")
    try:
        if "BEGIN" in text:
            priv = serialization.load_pem_private_key(text.encode("utf-8"), password=None)
            if not isinstance(priv, Ed25519PrivateKey):
                raise AwpatchError(f"{label} is not an Ed25519 private key")
        else:
            raw_bytes = bytes.fromhex(text)
            if len(raw_bytes) != 32:
                raise ValueError("Ed25519 seed must be exactly 32 bytes")
            priv = Ed25519PrivateKey.from_private_bytes(raw_bytes)
    except AwpatchError:
        raise
    except Exception as exc:
        raise AwpatchError(f"invalid Ed25519 {label} format") from exc
    seed_hex = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    ).hex()
    pub_hex = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    ).hex()
    return priv, seed_hex, pub_hex


def _load_ed25519_signing_seed(key_path: Path) -> Tuple[Any, str, str]:
    """Load either a raw 64-hex Ed25519 seed (adk/awpack format) or PKCS8 PEM (awseal format)."""
    raw = key_path.read_bytes()
    text = raw.decode("utf-8", errors="ignore").strip()
    return _load_ed25519_signing_seed_from_text(text, label=str(key_path))


def _resolve_signing_key(
    signing_key_path: Optional[Union[str, Path]],
    *,
    allow_default_lookup: bool = True,
) -> Optional[Path]:
    if signing_key_path is not None and str(signing_key_path).strip():
        p = Path(signing_key_path).expanduser()
        if not p.is_file():
            raise AwpatchError(f"signing key not found: {p}")
        return p
    if not allow_default_lookup:
        return None
    for candidate in (
        Path.home() / ".aither" / "pack-signing.key",
        Path.home() / ".aither" / "awseal" / "signing.key",
    ):
        if candidate.is_file():
            return candidate
    return None


def export_patch_awpack(
    source: Union[None, str, Path, Dict[str, Any]] = None,
    *,
    output_dir: Union[str, Path],
    pack_id: str = "awpatch.rules",
    version: str = "0.1.0",
    author: str = "Aitherium",
    expect_key: Optional[str] = None,
    require_red_patch_green: bool = True,
    signing_key_path: Optional[Union[str, Path]] = None,
    signing_key_hex: Optional[str] = None,
    allow_default_key_lookup: bool = True,
    repo_index_path: Optional[Union[str, Path]] = None,
    repo_id: str = "aitherium-official",
    channel: str = "stable",
    artifact_url: Optional[str] = None,
    requires: Optional[Sequence[str]] = None,
    constraints: Optional[Dict[str, Any]] = None,
    extra_metadata: Optional[Dict[str, Any]] = None,
    base_url: Optional[str] = None,
    timeout: float = 15.0,
) -> Dict[str, Any]:
    """Package a verified, awseal-signed security patch bundle as a distributable ``.awpack``.

    Steps:
      1. Fetch/load and strictly verify ``awseal`` Ed25519 + ``RED->PATCH->GREEN`` receipts.
      2. Stage a PKA001-PKA009-clean toolpack tree embedding the untouched ``patches/``
         rule files and original ``patches/awseal.json`` seal.
      3. Run real ``adk.pack_author.validate`` and ``adk.pack_author.build`` (PAX+gzip
         reproducible tarball + ``.sha256``).
      4. Emit the byte-identical ``<pack_id>-<version>.awpack`` + ``.awpack.sha256`` artifact
         and Ed25519 ``.sig`` + ``.pub`` sidecars when a signing key is configured.
      5. Optionally publish into a signed ``awpack`` ``repo-index.json`` via
         ``adk.pack_manager.publish_package`` so ``awnix`` endpoints and fleet agents can
         sync, check, install, upgrade, and roll back through ``awpack``.
    """
    pid = str(pack_id or "").strip()
    ver_str = str(version or "").strip()
    if not _ID_RE.match(pid):
        raise AwpatchError(f"pack_id {pid!r} must match {_ID_RE.pattern}")
    if pid.split(".")[0].split("-")[0] in _RESERVED_PREFIXES:
        raise AwpatchError(f"pack_id {pid!r} uses a reserved namespace {_RESERVED_PREFIXES}")
    if not _SEMVER_RE.match(ver_str):
        raise AwpatchError(f"version {ver_str!r} must be semver (e.g. 0.1.0)")

    bundle_dict: Optional[Dict[str, Any]]
    if source is None:
        bundle_dict = fetch_signed_patch_bundle(base_url=base_url, timeout=timeout)
    elif isinstance(source, dict):
        bundle_dict = source
    else:
        bundle_dict = _load_bundle_dict_from_source(source, base_url=base_url, timeout=timeout)
    if bundle_dict is None:
        raise AwpatchError(f"unable to load signed patch bundle from {source!r}")

    # FAIL-CLOSED cryptographic & RED->PATCH->GREEN verification BEFORE building anything!
    ver = verify_patch_bundle(
        bundle_dict,
        expect_key=expect_key,
        require_red_patch_green=require_red_patch_green,
    )
    if not ver["ok"]:
        raise AwpatchError(
            "refusing to export unverified/tampered patch bundle: " + "; ".join(ver["errors"])
        )

    from adk import pack_author

    out_dir = Path(output_dir).expanduser().resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    advisory_ids = list((ver.get("red_patch_green") or {}).get("advisory_ids") or [])
    bundle_id = str(bundle_dict.get("bundle_id") or ver.get("tree_digest", "")[:16])

    with tempfile.TemporaryDirectory(prefix="awpatch-export-") as tmp:
        stage_dir = Path(tmp) / pid
        patches_dir = stage_dir / "patches"
        patches_dir.mkdir(parents=True, exist_ok=True)

        # Write exact verified patch files + untouched original awseal.json
        for rel, content in bundle_dict["files_raw"].items():
            dst = _safe_rel_path(patches_dir, str(rel))
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(_encode_raw_file(content))

        (patches_dir / awseal_mod.SEAL_NAME).write_text(
            json.dumps(bundle_dict["awseal"], indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
            newline="\n",
        )

        # Double-check staged patches directory passes awseal.verify before packaging!
        stage_ver = awseal_mod.verify(patches_dir, expect_key=ver["public_key"])
        if not stage_ver.get("ok"):
            raise AwpatchError(f"staged patches directory failed awseal.verify: {stage_ver}")

        desc = (
            f"Signed AitherOS security-patch bundle {bundle_id} "
            f"({len(advisory_ids)} verified RED->PATCH->GREEN rule(s), "
            f"awseal Ed25519 tree {ver['tree_digest'][:12]})."
        )
        manifest_lines = [
            f"id: {pid}",
            f"name: {json.dumps(f'awpatch Signed Rules ({bundle_id})')}",
            f"version: {ver_str}",
            f"description: {json.dumps(desc)}",
            "category: tool_packs",
            "tier: free",
            f"author: {json.dumps(str(author))}",
            "tags: [security, awpatch, awpack, microsec, signed-rules]",
            "tool_modules: []",
            "entitlements: []",
            "x_awpatch:",
            f"  bundle_id: {json.dumps(bundle_id)}",
            f"  inner_awseal_public_key: {json.dumps(ver['public_key'])}",
            f"  inner_tree_digest: {json.dumps(ver['tree_digest'])}",
            f"  rules_count: {len(advisory_ids)}",
            f"  advisory_ids: {json.dumps(advisory_ids)}",
            "  red_patch_green_verified: true",
            f"  exported_utc: {json.dumps(datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'))}",
            "",
        ]
        (stage_dir / pack_author.MANIFEST).write_text(
            "\n".join(manifest_lines), encoding="utf-8", newline="\n"
        )
        (stage_dir / "__init__.py").write_text(_EXPORTED_INIT, encoding="utf-8", newline="\n")
        (stage_dir / "tools.py").write_text(_EXPORTED_TOOLS, encoding="utf-8", newline="\n")
        (stage_dir / "README.md").write_text(
            f"# {pid} ({ver_str})\n\n"
            f"Signed AitherOS security-patch `.awpack` bundle exported by `awpatch`.\n\n"
            f"- Bundle ID: `{bundle_id}`\n"
            f"- Inner `awseal` Ed25519 public key: `{ver['public_key']}`\n"
            f"- Inner `awseal` tree digest: `{ver['tree_digest']}`\n"
            f"- Verified advisories: {', '.join(advisory_ids) or 'none'}\n",
            encoding="utf-8",
            newline="\n",
        )

        # Static PKA001-PKA009 validation via real adk.pack_author.validate
        rep = pack_author.validate(stage_dir, community=True)
        if not rep.ok:
            raise AwpatchError(
                "exported pack failed PKA001-PKA009 validation: "
                + "; ".join(map(str, rep.findings))
            )

        # Reproducible build via real adk.pack_author.build
        built = pack_author.build(stage_dir, out_dir)

    # Emit canonical .awpack file (byte-identical PAX+gzip archive) + .sha256
    awpack_path = out_dir / f"{pid}-{ver_str}.awpack"
    shutil.copy2(built.tarball, awpack_path)
    awpack_sha = hashlib.sha256(awpack_path.read_bytes()).hexdigest()
    if awpack_sha != built.sha256:
        raise AwpatchError(
            f"exported .awpack sha256 mismatch: {awpack_sha} != {built.sha256}"
        )
    awpack_sha_path = out_dir / f"{awpack_path.name}.sha256"
    awpack_sha_path.write_text(
        f"{awpack_sha}  {awpack_path.name}\n", encoding="utf-8", newline="\n"
    )

    result: Dict[str, Any] = {
        "ok": True,
        "pack_id": pid,
        "version": ver_str,
        "bundle_id": bundle_id,
        "awpack_path": str(awpack_path),
        "awpack_sha256": awpack_sha,
        "awpack_sha256_path": str(awpack_sha_path),
        "tarball_path": str(built.tarball),
        "tarball_sha256": built.sha256,
        "size_bytes": built.size,
        "files_count": built.files,
        "pka_valid": True,
        "inner_awseal_public_key": ver["public_key"],
        "inner_tree_digest": ver["tree_digest"],
        "advisory_ids": advisory_ids,
        "bundle_signed": False,
        "bundle_public_key_hex": "",
    }

    seed_hex = ""
    priv: Any = None
    pub_hex = ""
    if signing_key_hex is not None and str(signing_key_hex).strip():
        priv, seed_hex, pub_hex = _load_ed25519_signing_seed_from_text(
            signing_key_hex, label="signing_key_hex"
        )
    else:
        key_file = _resolve_signing_key(
            signing_key_path, allow_default_lookup=allow_default_key_lookup
        )
        if key_file is not None:
            priv, seed_hex, pub_hex = _load_ed25519_signing_seed(key_file)

    if priv is not None:
        blob = awpack_path.read_bytes()
        sig_hex = priv.sign(blob).hex()
        for target_archive in (awpack_path, built.tarball):
            sig_file = target_archive.with_name(target_archive.name + ".sig")
            pub_file = target_archive.with_name(target_archive.name + ".pub")
            sig_file.write_text(sig_hex + "\n", encoding="utf-8", newline="\n")
            pub_file.write_text(pub_hex + "\n", encoding="utf-8", newline="\n")
        result["bundle_signed"] = True
        result["bundle_signature_path"] = str(awpack_path.with_name(awpack_path.name + ".sig"))
        result["bundle_public_key_hex"] = pub_hex
        result["bundle_fingerprint"] = pack_author.fingerprint(pub_hex)

    # Optional publish into a real Ed25519-signed awpack repo-index.json
    if repo_index_path is not None:
        if not seed_hex:
            raise AwpatchError(
                "repo_index_path requested but no Ed25519 signing key is available; "
                "pass signing_key_hex, signing_key_path, or generate ~/.aither/pack-signing.key"
            )
        from adk.pack_manager import PackageEntry, publish_package

        idx_path = Path(repo_index_path).expanduser().resolve()
        eff_requires = list(requires) if requires is not None else ["brick:awpatch"]
        eff_constraints = dict(constraints) if constraints is not None else {}
        pkg_meta: Dict[str, Any] = {
            "awpatch_bundle_id": bundle_id,
            "inner_awseal_public_key": ver["public_key"],
            "inner_tree_digest": ver["tree_digest"],
            "advisory_ids": advisory_ids,
            "red_patch_green_verified": True,
        }
        if extra_metadata:
            pkg_meta.update(dict(extra_metadata))
        pkg = PackageEntry(
            name=pid,
            kind="toolpack",
            version=ver_str,
            channel=channel,
            artifact=artifact_url or awpack_path.as_uri(),
            sha256=awpack_sha,
            size_bytes=built.size,
            summary=f"Signed awpatch security rules ({bundle_id}, {len(advisory_ids)} verified rule(s))",
            requires=eff_requires,
            constraints=eff_constraints,
            metadata=pkg_meta,
        )
        signed_idx = publish_package(idx_path, pkg, seed_hex, repo_id=repo_id)
        result["repo_index"] = {
            "path": str(idx_path),
            "repo_id": signed_idx["repo_id"],
            "public_key": signed_idx["public_key"],
            "packages_count": len(signed_idx.get("packages") or []),
            "channel": channel,
        }

    return result


def verify_patch_awpack(
    awpack_path: Union[str, Path],
    *,
    expect_inner_key: Optional[str] = None,
    expect_bundle_key: Optional[str] = None,
    require_bundle_sig: bool = False,
    require_red_patch_green: bool = True,
) -> Dict[str, Any]:
    """Verify a ``.awpack`` security-patch bundle (outer SHA-256/.sig + inner awseal + proofs)."""
    return verify_patch_bundle(
        Path(awpack_path).expanduser(),
        expect_key=expect_inner_key,
        expect_bundle_key=expect_bundle_key,
        require_bundle_sig=require_bundle_sig,
        require_red_patch_green=require_red_patch_green,
    )
