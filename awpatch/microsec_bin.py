"""Build, verify, install, and invoke the freestanding zero-libc ``awzeal-microsec`` ELF binary."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict, Optional

DEFAULT_INSTALL_PATH = Path("/usr/local/bin/awzeal-microsec")
_PT_DYNAMIC = 2
_PT_INTERP = 3


def find_microsec_source(explicit: Optional[str] = None) -> Optional[Path]:
    """Locate canonical ``awzeal_microsec.c`` across standard checkout paths."""
    candidates = []
    if explicit:
        candidates.append(Path(explicit).expanduser())
    env_src = (os.environ.get("AWZEAL_MICROSEC_SOURCE") or "").strip()
    if env_src:
        candidates.append(Path(env_src).expanduser())

    here = Path(__file__).resolve()
    for parent in here.parents:
        candidates.append(parent / "lib" / "threat_intel_feed" / "microsec" / "awzeal_microsec.c")
    candidates.append(Path.cwd() / "awzeal_microsec.c")
    for cand in candidates:
        if cand.is_file():
            return cand.resolve()
    return None


def inspect_static_elf64(binary_path: Path) -> Dict[str, Any]:
    """Verify ELF64 little-endian static headers with >=1 PT_LOAD and ZERO PT_INTERP/PT_DYNAMIC."""
    p = Path(binary_path)
    if not p.is_file():
        return {"exists": False, "path": str(p), "elf64_static_zero_libc": False}
    raw = p.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    is_elf64 = len(raw) >= 64 and raw[:4] == b"\x7fELF" and raw[4] == 2 and raw[5] == 1
    has_interp = False
    has_dynamic = False
    has_load = False
    headers_valid = False
    if is_elf64:
        e_phoff = struct.unpack_from("<Q", raw, 32)[0]
        e_phentsize = struct.unpack_from("<H", raw, 54)[0]
        e_phnum = struct.unpack_from("<H", raw, 56)[0]
        if (
            e_phnum >= 1
            and e_phentsize >= 56
            and e_phoff >= 64
            and e_phoff + e_phnum * e_phentsize <= len(raw)
        ):
            headers_valid = True
            for idx in range(e_phnum):
                off = e_phoff + idx * e_phentsize
                p_type = struct.unpack_from("<I", raw, off)[0]
                if p_type == 1:  # PT_LOAD
                    has_load = True
                elif p_type == _PT_INTERP:
                    has_interp = True
                elif p_type == _PT_DYNAMIC:
                    has_dynamic = True
    return {
        "exists": True,
        "path": str(p),
        "bytes": len(raw),
        "sha256": sha,
        "is_elf64": is_elf64,
        "has_pt_load": has_load,
        "has_pt_interp": has_interp,
        "has_pt_dynamic": has_dynamic,
        "elf64_static_zero_libc": bool(
            is_elf64 and headers_valid and has_load and not has_interp and not has_dynamic
        ),
    }


def build_and_install_microsec_binary(
    *,
    source_path: Optional[str] = None,
    install_path: Optional[str] = None,
    clang_bin: Optional[str] = None,
) -> Dict[str, Any]:
    """Compile zero-libc ``awzeal_microsec.c`` and atomically install to ``/usr/local/bin/awzeal-microsec``."""
    src = find_microsec_source(source_path)
    if src is None:
        return {"ok": False, "error": "canonical awzeal_microsec.c source not found"}

    cc = clang_bin or shutil.which("clang")
    if not cc:
        return {"ok": False, "error": "clang not found on PATH"}

    dest = Path(install_path).expanduser() if install_path else DEFAULT_INSTALL_PATH
    dest.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="awpatch-microsec-build-") as td:
        out_bin = Path(td) / "awzeal-microsec"
        cmd = [
            cc,
            "-Os",
            "-ffreestanding",
            "-fno-builtin",
            "-nostdlib",
            "-static",
            "-ffunction-sections",
            "-fdata-sections",
            "-Wl,--gc-sections",
            "-Wl,--strip-all",
            "-Wl,--build-id=none",
            str(src),
            "-o",
            str(out_bin),
        ]
        try:
            cp = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=60,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return {"ok": False, "error": f"clang execution failed: {exc}", "source_path": str(src)}
        if cp.returncode != 0:
            return {
                "ok": False,
                "error": f"clang failed (rc={cp.returncode}): {cp.stderr.strip()[:400]}",
                "source_path": str(src),
            }
        os.chmod(out_bin, 0o755)
        info = inspect_static_elf64(out_bin)
        if not info["elf64_static_zero_libc"]:
            return {
                "ok": False,
                "error": "compiled ELF is not static zero-libc (PT_INTERP or PT_DYNAMIC present)",
                "elf": info,
            }

        # Atomic install via unique sibling temp file + os.replace
        fd, tmp_name = tempfile.mkstemp(
            prefix=f".{dest.name}.", suffix=".tmp", dir=str(dest.parent)
        )
        os.close(fd)
        tmp_dest = Path(tmp_name)
        try:
            shutil.copyfile(out_bin, tmp_dest)
            os.chmod(tmp_dest, 0o755)
            os.replace(tmp_dest, dest)
        except BaseException:
            tmp_dest.unlink(missing_ok=True)
            raise

    final_info = inspect_static_elf64(dest)
    return {
        "ok": bool(final_info["elf64_static_zero_libc"]),
        "source_path": str(src),
        "install_path": str(dest),
        "bytes": final_info["bytes"],
        "sha256": final_info["sha256"],
        "elf64_static_zero_libc": final_info["elf64_static_zero_libc"],
        "has_pt_interp": final_info["has_pt_interp"],
        "has_pt_dynamic": final_info["has_pt_dynamic"],
    }


def resolve_microsec_binary(binary_path: Optional[str] = None) -> Optional[Path]:
    """Find an executable zero-libc ``awzeal-microsec`` binary on disk/$PATH."""
    candidates = []
    if binary_path:
        candidates.append(Path(binary_path).expanduser())
    for name in ("awzeal-microsec", "awzeal_microsec"):
        found = shutil.which(name)
        if found:
            candidates.append(Path(found))
    candidates.extend([DEFAULT_INSTALL_PATH, Path("/usr/local/bin/awzeal_microsec")])
    for c in candidates:
        if c.is_file() and os.access(c, os.X_OK):
            return c
    return None


def run_microsec_scan(
    payload: str | Dict[str, Any],
    *,
    binary_path: Optional[str] = None,
    timeout: float = 10.0,
) -> Dict[str, Any]:
    """Invoke the zero-libc ``awzeal-microsec`` binary on a JSON threat payload."""
    bin_path = resolve_microsec_binary(binary_path)
    if bin_path is None:
        return {
            "ok": False,
            "error": "awzeal-microsec binary not installed; run `awpatch microsec-install`",
        }
    raw_in = json.dumps(payload) if isinstance(payload, dict) else str(payload)
    try:
        cp = subprocess.run(
            [str(bin_path)],
            input=raw_in,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return {
            "ok": False,
            "binary": str(bin_path),
            "error": f"awzeal-microsec timed out after {timeout}s",
        }
    except OSError as exc:
        return {
            "ok": False,
            "binary": str(bin_path),
            "error": f"failed to execute awzeal-microsec: {exc}",
        }
    if cp.returncode != 0:
        return {
            "ok": False,
            "binary": str(bin_path),
            "returncode": cp.returncode,
            "stderr": cp.stderr.strip()[:400],
        }
    stdout = cp.stdout.strip()
    try:
        verdict = json.loads(stdout)
    except ValueError:
        return {
            "ok": False,
            "binary": str(bin_path),
            "error": "non-JSON output from awzeal-microsec",
            "stdout": stdout[:400],
        }
    elf = inspect_static_elf64(bin_path)
    return {
        "ok": True,
        "binary": str(bin_path),
        "binary_bytes": elf.get("bytes", 0),
        "binary_sha256": elf.get("sha256", ""),
        "elf64_static_zero_libc": elf.get("elf64_static_zero_libc", False),
        "verdict": verdict,
    }
