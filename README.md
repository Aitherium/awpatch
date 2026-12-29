# awpatch

Cryptographically verified security-patch delivery, approval-gated endpoint rollout, atomic rollback, and `.awpack` supply-chain packaging.

## Install

```bash
pip install awpatch
# Optional: enable .awpack bundle export and repo-index publishing
pip install "awpatch[awpack]"
```

## What it does

- **`awpatch verify`**: Fail-closed `awseal` Ed25519 + SHA-256 `tree_digest` + `RED->PATCH->GREEN` proof receipt verification on live `:8240` AitherThreatFeed bundles, sealed directories, inline JSON payloads, and `.awpack`/`.tar.gz` archives. Any 1-byte tamper, unknown signer key, or failed proof check fails closed.
- **`awpatch status`**: Inspects live `:8240` enforcement state (`audit` vs `enforce`), active rule count, signer pubkey, rollback snapshots, and per-host convergence state, plus local `/etc/aither/microsec-rules` policy state.
- **`awpatch apply`**: Verifies Ed25519 and `RED->PATCH->GREEN` proofs before mutation, enforces `approval_required: true` on `prod` targets (`prod`, `prod-node-01`) unless explicit `prod_approved` + `approval_card_id` are supplied, and invokes `:8240` `/agents/microsec-soc-sweep/deploy` (or atomic local policy application with rollback snapshot).
- **`awpatch rollback`**: Re-verifies snapshot Ed25519 integrity and restores the previous verified rule snapshot atomically with receipt.
- **`awpatch export-awpack`**: Packages verified, `awseal`-signed security patches as a reproducible `.awpack` bundle (real `adk pack` PAX+gzip + `.sha256` + Ed25519 `.sig` + embedded `awseal.json`) and optionally publishes into a signed `awpack` `repo-index.json` so endpoints and fleet agents pull, upgrade, and roll back patches natively through `awpack`.
- **`awpatch microsec-install` / `awpatch microsec-scan`**: Builds, verifies zero-libc static ELF64 headers (`PT_INTERP`/`PT_DYNAMIC` absent), installs, and invokes `awzeal-microsec`.

## CLI quick start

```bash
awpatch verify http://127.0.0.1:8240/agents/microsec-soc-sweep/patches/signed
awpatch status
awpatch apply --mode audit --targets local,edge-node-1
awpatch rollback
awpatch export-awpack --out ./dist --pack-id awpatch.rules --version 0.1.0
```
