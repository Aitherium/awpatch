# awpatch

Universal, fail-closed patch & progressive-rollout engine for autonomous sysadmin agents — pluggable change drivers, pre-flight disk headroom & snapshot coupling, `canary -> bake -> ring -> prod` rollouts, CycloneDX VEX compliance receipts, and `.awpack` supply-chain packaging.

## Install

```bash
pip install awpatch
# Optional: enable .awpack bundle export and repo-index publishing
pip install "awpatch[awpack]"
```

Optional sibling integrations (automatically detected when installed, with clean stdlib/built-in fallbacks when absent):
- `awstorage`: volume free-space floor enforcement in `preflight.check_disk_headroom`.
- `awrecover`: labelled directory snapshots & atomic restore in `preflight.create_preflight_snapshot`.
- `awdit`: tamper-evident hash-chained audit trail appending in `receipts.emit_receipt`.

## What it does

### Pluggable Patch Drivers (`awpatch.drivers`)
- **`microsec-rules`**: Ed25519-signed MicroSec rulepack verification (`awseal` + `RED->PATCH->GREEN` proofs), local/remote apply, and verified rollback.
- **`config-dropin`**: Atomic drop-in & config deployment (systemd drop-ins, sysctl, sshd, nginx, caddy, cloudflared) running an optional syntax-check command (`verify_cmd`) on the staged file BEFORE `os.replace`, with automatic snapshot & rollback on reload failure.
- **`os-pkg`**: Cross-platform OS package update planner/executor (`apt`, `dnf`, `rpm-ostree`, `bootc`, `winget`, `brew`) with dry-run plan, CVE target filtering, and rollback metadata.
- **`container-oci`**: Pinned `sha256:` OCI digest updates for Podman Quadlets and Compose manifests with healthcheck oracle and automatic previous-digest rollback.
- **`binary-wheel`**: Static ELF64 (reusing zero-libc `inspect_static_elf64`), WASM v1, and Python `.whl` deployment with mandatory SHA-256 verification and atomic swap/rollback.

### Pre-Flight Headroom & Snapshot Coupling (`awpatch.preflight`)
- Refuses mutation if free bytes, free percent, POSIX free inodes, or `awstorage` volume floors would be breached.
- Creates a labelled pre-apply snapshot (`awrecover` or built-in SHA-256/`awseal` store) whose `snapshot_id` pins into receipts for verified atomic rollback.

### Progressive Rollout State Machine (`awpatch.rollout`)
- Pure, deterministic `canary -> bake -> ring -> prod` engine with pluggable health oracles (`make_error_rate_oracle` for `awlog` error-rate deltas, `make_http_health_oracle` for HTTP probes).
- Automatically rolls back previously promoted stages in LIFO order on any apply failure or health regression.
- Enforces `approval_required: true` on `prod` unless explicit `include_prod=True`, `prod_approved=True`, AND non-empty `approval_card_id` are supplied.

### CycloneDX VEX & `awdit` Receipts (`awpatch.receipts`)
- Emits deterministic CycloneDX 1.5 delta + VEX JSON attestations linking `awseal` digest, `RED->PATCH->GREEN` proof status, and `snapshot_id`, with optional Ed25519 signing and `awdit` ledger appending.

### Verification, `.awpack`, and `awzeal-microsec`
- **`awpatch verify` / `status` / `apply` / `rollback`**: Full v0.1.0 compatibility for Ed25519-signed rule bundles and `:8240` threat-feed workflows.
- **`awpatch export-awpack`**: Packages verified patches into reproducible `.awpack` archives + `.sha256` + Ed25519 `.sig` + signed `repo-index.json`.
- **`awpatch microsec-install` / `microsec-scan`**: Builds, verifies static ELF64 zero-libc headers, installs, and invokes `awzeal-microsec`.

## CLI quick start

```bash
awpatch drivers
awpatch preflight /etc/systemd/system/app.service.d/override.conf --min-free-mb 512 --snapshot
awpatch plan --driver config-dropin --spec ./dropin-spec.json
awpatch rollout --driver config-dropin --spec ./dropin-spec.json --canary canary-01 --ring ring-01 --bake-seconds 5 --receipt-out ./vex.json --awdit-log ./audit.log
awpatch verify http://127.0.0.1:8240/agents/microsec-soc-sweep/patches/signed
awpatch status
awpatch apply --mode audit --targets local,edge-node-1
awpatch rollback
awpatch export-awpack --out ./dist --pack-id awpatch.rules --version 0.2.0
```
