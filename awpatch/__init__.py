"""awpatch -- cryptographically verified security patch brick and awpack bridge."""

from __future__ import annotations

from .awpack_bridge import (
    export_patch_awpack,
    verify_patch_awpack,
)
from .microsec_bin import (
    DEFAULT_INSTALL_PATH,
    build_and_install_microsec_binary,
    find_microsec_source,
    inspect_static_elf64,
    resolve_microsec_binary,
    run_microsec_scan,
)
from .core import (
    DEFAULT_POLICY_DIR,
    DEFAULT_THREAT_FEED_URL,
    DEFAULT_TRUSTED_PUBKEY_HEX,
    PROD_TARGETS,
    AwpatchError,
    apply_patch,
    check_prod_approval_guard,
    fetch_signed_patch_bundle,
    get_patch_status,
    rollback_patch,
    verify_patch_bundle,
    verify_red_patch_green_proofs,
)

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "AwpatchError",
    "DEFAULT_POLICY_DIR",
    "DEFAULT_THREAT_FEED_URL",
    "DEFAULT_TRUSTED_PUBKEY_HEX",
    "PROD_TARGETS",
    "verify_red_patch_green_proofs",
    "verify_patch_bundle",
    "fetch_signed_patch_bundle",
    "get_patch_status",
    "check_prod_approval_guard",
    "apply_patch",
    "rollback_patch",
    "export_patch_awpack",
    "verify_patch_awpack",
    "DEFAULT_INSTALL_PATH",
    "find_microsec_source",
    "inspect_static_elf64",
    "build_and_install_microsec_binary",
    "resolve_microsec_binary",
    "run_microsec_scan",
]
