# Changelog

## 0.1.0

- Initial public release of `awpatch`.
- Fail-closed `awseal` Ed25519 signature, SHA-256 `tree_digest`, and `RED->PATCH->GREEN` exploit proof receipt verification (`awpatch verify`).
- Live `:8240` AitherThreatFeed and local policy status inspection (`awpatch status`).
- Approval-gated `prod` rollout guard and atomic local/fleet policy apply (`awpatch apply`) with Ed25519-verified rollback snapshots (`awpatch rollback`).
- Reproducible `.awpack` bundle export and signed `awpack` repo-index bridge (`awpatch export-awpack`).
- Zero-libc static ELF64 `awzeal-microsec` builder, verifier, and scanner CLI (`awpatch microsec-install`, `awpatch microsec-scan`).
