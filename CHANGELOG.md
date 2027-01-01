# Changelog

## [0.2.0] - 2027-01-01

### Added

- **Pluggable Patch Driver Architecture** (`awpatch.drivers`): typed `PatchDriver` protocol (`plan`, `preflight`, `apply`, `verify`, `rollback`) and driver registry (`register_driver`, `get_driver`, `list_drivers`, `plan_change`, `apply_change`, `rollback_change`) shipping five built-in drivers:
  - `microsec-rules`: 100% backward-compatible Ed25519-signed MicroSec rulepack driver.
  - `config-dropin`: atomic drop-in and config deployment (systemd, sysctl, sshd, nginx, caddy, cloudflared) with pre-`os.replace` syntax-check command (`verify_cmd`), automatic backup snapshot, reload-failure rollback, and verified SHA-256 restore.
  - `os-pkg`: cross-platform OS package planner/executor (`apt`, `dnf`, `rpm-ostree`, `bootc`, `winget`, `brew`) with dry-run planning, CVE target filtering, and rollback metadata.
  - `container-oci`: pinned `sha256:` OCI digest updates for Podman Quadlets and Compose manifests with healthcheck oracle and automatic previous-digest rollback.
  - `binary-wheel`: static ELF64 (reusing zero-libc `inspect_static_elf64`), WASM v1, and Python wheel deployment with mandatory SHA-256 verification and atomic swap/rollback.
- **Pre-Flight Disk Headroom & Snapshot Coupling** (`awpatch.preflight`): `check_disk_headroom` (integrating optional `awstorage` volume floors with stdlib `shutil.disk_usage` + `os.statvfs` inode checks), `create_preflight_snapshot` / `restore_preflight_snapshot` (integrating optional `awrecover` with built-in SHA-256 / `awseal`-verified fallback), and `run_preflight`.
- **Progressive Rollout State Machine** (`awpatch.rollout`): deterministic `canary -> bake -> ring -> prod` `RolloutEngine` and `execute_rollout` with pluggable `awlog`-compatible error-rate delta and HTTP health oracles (`make_error_rate_oracle`, `make_http_health_oracle`), automatic LIFO rollback on regression, and strict `prod` approval guard (`include_prod + prod_approved + approval_card_id`).
- **Signed CycloneDX VEX Compliance & `awdit` Receipt Emitter** (`awpatch.receipts`): `build_cyclonedx_vex_receipt`, `verify_vex_receipt`, and `emit_receipt` emitting deterministic CycloneDX 1.5 delta + VEX JSON attestations with optional Ed25519 signatures and `awdit` hash-chained ledger logging (plus stdlib hash-chained JSONL fallback).
- **CLI Subcommands** (`awpatch.cli`): added `drivers`, `plan`, `preflight`, and `rollout` subcommands plus optional `--driver`, `--spec`, `--receipt-out`, and `--awdit-log` flags on `apply`/`rollback`, while keeping all v0.1.0 CLI flags and subcommands 100% compatible.

## 0.1.0

- Initial public release of `awpatch`.
- Fail-closed `awseal` Ed25519 signature, SHA-256 `tree_digest`, and `RED->PATCH->GREEN` exploit proof receipt verification (`awpatch verify`).
- Live `:8240` AitherThreatFeed and local policy status inspection (`awpatch status`).
- Approval-gated `prod` rollout guard and atomic local/fleet policy apply (`awpatch apply`) with Ed25519-verified rollback snapshots (`awpatch rollback`).
- Reproducible `.awpack` bundle export and signed `awpack` repo-index bridge (`awpatch export-awpack`).
- Zero-libc static ELF64 `awzeal-microsec` builder, verifier, and scanner CLI (`awpatch microsec-install`, `awpatch microsec-scan`).
