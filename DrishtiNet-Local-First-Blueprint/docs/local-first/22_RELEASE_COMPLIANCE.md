# 22 / Commercial release, privacy and IP readiness

This is an engineering/legal-review checklist, not legal advice or a certification claim. Requirements depend on target jurisdictions, customers, distribution and data processing; have qualified counsel review before commercial launch. Local-first reduces central data collection but does not remove privacy, software security, contract or licensing obligations.

## Ownership and redistribution

- Confirm contributor/founder rights and any hackathon/program terms affecting commercial use. Public GitHub availability is not evidence of permission to redistribute every dependency or artifact. Inventory existing repository license; secure rights where missing.
- Audit Python/Rust/npm dependencies, native capture libraries/drivers, UI assets, brand icons, datasets, model weights, generated scenarios, intel snapshots and bundled runtimes. Record source URL, exact version, license, attribution, redistribution/commercial permissions, notices and restrictions. Dataset rights may differ from trained artifact rights. Unknown rights block bundling, not a reason to invent a license.
- Create SBOM and notices per released artifact; compare with actual installer contents. Verify product name/trademark separately before branding investment. Do not imply endorsement by Google, NTRO or any program unless authorized; selection is distinct from endorsement.

## Customer-facing trust materials

Provide privacy notice with exact local data fields, collection purpose, permission scope, retention, backup/export, optional online operations, support contact and deletion caveats. Document operating-system visibility limits and residual risks. Terms/acceptable use should limit use to authorized devices and networks; no guarantees that every attack is detected or prevented. Document model validation status and false-positive/false-negative limitations. If handling customer diagnostics voluntarily provided to support, obtain consent, minimize/redact data, define access and retention/deletion and do not request raw captures by default.

Provide installation guide, minimum verified OS/hardware, signature/checksum verification, offline operation, permissions, capture pause/revoke, data locations, recovery, uninstall and how to report issues. Include security contact and coordinated disclosure policy, triage severity, patch/release process and supported version policy. Track dependencies/advisories and sign security fixes; users must have manual offline update option. Never claim compliance certification, absolute privacy, zero leakage or guaranteed protection without independent evidence and precise scope.

## Pre-launch gate

| Item | Evidence required |
|---|---|
| IP and license review | Signed-off inventory, notices, model/data redistribution proof |
| Product privacy | Actual collection/egress inventory, default-off network policy tests, user-facing notice |
| Security | Threat model, local IPC/permission tests, high/critical findings resolved, independent assessment before higher-risk deployments |
| Release | Signed per-target installer, manifest/hash, SBOM, rollback instructions |
| Claims | Reproduced actual served-model metrics, supported OS/capability matrix, measured capacity |
| Support | Documented recovery, security contact, incident and patch process |
| Pilot | Authorized scope, design-partner consent, known limitations, feedback/data agreement |

Founder must approve release after technical gates. Start with controlled read-only pilots, collect feedback without automatic remote telemetry, and update roadmap based on measured use. No representation of official certification or compliance alignment merely because the application runs offline.
