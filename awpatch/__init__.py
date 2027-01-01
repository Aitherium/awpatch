"""awpatch -- universal, fail-closed patch & progressive-rollout engine and awpack bridge."""

from __future__ import annotations

from .awpack_bridge import (
    export_patch_awpack,
    verify_patch_awpack,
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
from .drivers import (
    OS_PKG_MANAGERS,
    BinaryWheelDriver,
    ConfigDropinDriver,
    ContainerOciDriver,
    MicrosecRulesDriver,
    OsPkgDriver,
    PatchDriver,
    apply_change,
    get_driver,
    list_drivers,
    plan_change,
    register_driver,
    rollback_change,
)
from .microsec_bin import (
    DEFAULT_INSTALL_PATH,
    build_and_install_microsec_binary,
    find_microsec_source,
    inspect_static_elf64,
    resolve_microsec_binary,
    run_microsec_scan,
)
from .preflight import (
    DEFAULT_MIN_FREE_BYTES,
    DEFAULT_MIN_FREE_INODES,
    DEFAULT_MIN_FREE_PERCENT,
    DiskHeadroomPolicy,
    check_disk_headroom,
    create_preflight_snapshot,
    restore_preflight_snapshot,
    run_preflight,
)
from .receipts import (
    CYCLONEDX_SPEC_VERSION,
    build_cyclonedx_vex_receipt,
    emit_receipt,
    verify_vex_receipt,
)
from .rollout import (
    ROLLOUT_STAGES,
    RolloutConfig,
    RolloutEngine,
    StageRecord,
    execute_rollout,
    make_error_rate_oracle,
    make_http_health_oracle,
)

__version__ = "0.2.0"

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
    # v0.2.0: Pluggable Patch Drivers
    "OS_PKG_MANAGERS",
    "PatchDriver",
    "MicrosecRulesDriver",
    "ConfigDropinDriver",
    "OsPkgDriver",
    "ContainerOciDriver",
    "BinaryWheelDriver",
    "register_driver",
    "get_driver",
    "list_drivers",
    "plan_change",
    "apply_change",
    "rollback_change",
    # v0.2.0: Pre-flight Headroom & Snapshot Coupling
    "DEFAULT_MIN_FREE_BYTES",
    "DEFAULT_MIN_FREE_PERCENT",
    "DEFAULT_MIN_FREE_INODES",
    "DiskHeadroomPolicy",
    "check_disk_headroom",
    "create_preflight_snapshot",
    "restore_preflight_snapshot",
    "run_preflight",
    # v0.2.0: Progressive Rollout State Machine
    "ROLLOUT_STAGES",
    "RolloutConfig",
    "StageRecord",
    "RolloutEngine",
    "execute_rollout",
    "make_error_rate_oracle",
    "make_http_health_oracle",
    # v0.2.0: Compliance / VEX & awdit Receipts
    "CYCLONEDX_SPEC_VERSION",
    "build_cyclonedx_vex_receipt",
    "verify_vex_receipt",
    "emit_receipt",
]
