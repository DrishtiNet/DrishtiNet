# 20 / Dependency-ordered implementation roadmap

The ticket order is a proposed execution plan, not a time promise. Codex implements exactly one ticket per task unless the maintainer explicitly selects a batch. Dependencies are verified before dependent work; parallel research spikes may not change production behavior. Every ticket must include scope, source paths, tests, rollback and status evidence. Gates from 19 are release criteria, not calendar milestones.

## Phase 0 — Stabilize existing code (G0, G1)

| Ticket | Dependencies | Scope / outputs | Acceptance and rollback |
|---|---|---|---|
| L00 | none | Inspect branch and dirty status, repo tree, dependencies, existing instructions, baseline commit diff, target OS. Reproduce safe legacy tests and document F01-F15/LF01-LF06 findings in status. Confirm desktop target. | Exact commands and observed results; no unrelated code changes or network scanning; if runtime unavailable mark blocked. |
| L01 | L00 | Fix backend test failure status; establish isolated fixture DB, frontend checks and local regression harness. | A deliberate failing check exits nonzero; clean fixture runs documented; revert harness independently. |
| L02 | L01 | Correct F01/F02/F03/F06: auth/role checks, machine ingest type, real body limits, remove release demo credentials, explicit sample sandbox, bounded temporary files. | Denied unauthorized/foreign/oversize/invalid requests; no orphan files; sample never clears live data; additive fixes. |
| L03 | L01 | F04/F05/F09: separate attack probability and confidence, exact scoped asset correlation, no invented fallback, benign safety, unknown scenario handling, GET read-only, attribution naming/error state. | Normal/unknown/ambiguous/missing model fixtures; no automatic or wrong-target action; tests prove old bug. Preserve old validated model until replacement. |
| L04 | L02,L03 | Establish desktop-specific config/egress policy, disable external providers and unsafe legacy operations in release, route inventory and capability flags. | All direct outbound paths audited, strict default deny; dev profile retains explicitly allowed behavior. No production bypass. |

## Phase 1 — Native local application (G2)

| Ticket | Dependencies | Scope / outputs | Acceptance and rollback |
|---|---|---|---|
| L05 | L04 | Local workspace bootstrap, DB migrations, canonical data path and local principal; versioned schema. | Fresh and legacy fixture migration; fail readiness on mismatch; backup and rollback; explicit desktop profile permits SQLite safely without weakening legacy production checks. |
| L06 | L05 | Tauri shell and Rust supervisor spike, package feasibility including native Torch/PyG; decide private channel mechanism and app ID. | Real primary-target build; packaged shell starts verified local process; document rejected options and unresolved prerequisites. Dev web stays usable. |
| L07 | L06 | Implement secure sidecar handshake, loopback auth, typed IPC, single-instance lock and lifecycle. | Foreign request denied; stale generation rejected; no public bind or secret in renderer/argv; stop/restart tests; rollback to previous native build. |
| L08 | L07 | Migrate frontend transport and local onboarding; inventory, graph and forecast behind verified commands, truthful degraded UX. | Offline workspace creation, dev/desktop fixture parity, no mandatory account or demo login in release; no arbitrary invoke. |
| L09 | L08 | Package clean-machine primary OS internal build, native dialogs, import and report, tray/quit. | No separately installed developer tools; no Internet dependency; actual installer smoke and lifecycle evidence. Do not publicly distribute unsigned build. |

## Phase 2 — Reliable local monitoring (G3)

| Ticket | Dependencies | Scope / outputs | Acceptance and rollback |
|---|---|---|---|
| L10 | L09 | Capability-based native monitor for primary OS, metadata-only, consent preview and revoke, stable identity. | Owned lab fixture; denied/unsupported/pause states; no hidden or unrelated collection; disable feature if platform unsupported. |
| L11 | L10 | Durable ingestion, bounded queue, spool/ACK dedup, persisted sessions, flow windows and coverage. | Replay, overflow, restart, commit/ACK and gap tests; previous data preserved. |
| L12 | L11 | Local storage retention/quota, keychain, at-rest policy, migration, encrypted backup and recovery. | Bounded growth, wrong key, disk full, restore, path traversal and deletion tests. Do not claim application DB encryption until verified. |
| L13 | L12 | Native UX completion: live coverage, permission changes, diagnostics, query pagination, crash recovery. | Reference device journey complete, no fake live data; no orphan processes; accessibility and error tests. |

## Phase 3 — Predictive intelligence (G4)

| Ticket | Dependencies | Scope / outputs | Acceptance and rollback |
|---|---|---|---|
| L14 | L03,L11 | Versioned feature/graph/model contracts, single production adapter, actual topology input or explicit fallback. | Golden schemas; graph-aware vs missing graph; no unvalidated full-ensemble claim; artifact integrity. |
| L15 | L14 | Reproducible offline evaluation, calibration, baseline/ablation, horizon labels, local inference resource caps. | Dataset rights/provenance; held-out evaluation and actual served artifact model card; block promotion if unmet. Optional ONNX requires separate parity. |
| L16 | L12 | Offline CVE/intel pack normalization, signed local import, freshness and uncertain match UX. | No Internet required; tampered, stale and unknown-version tests; prior pack rollback. |
| L17 | L13,L14,L16 | Versioned evidence graph, deterministic bounded paths, financial risk assumptions and dedup. | Same snapshot deterministic, coverage truthful, no false asset matches or double-counted target losses. |
| L18 | L17 | Read-only counterfactual simulation and evidence-linked recommendations. | Immutable baseline, invalid/foreign/stale target rejection, no live action or network change; cancel and resource bounds. |

## Phase 4 — Commercial-quality release (G5, G6)

| Ticket | Dependencies | Scope / outputs | Acceptance and rollback |
|---|---|---|---|
| L19 | L13,L15,L18 | Performance profiling, offline proof, security review, recovery and full native E2E. | Reference hardware measured, fixture A stable, B/C degrade visibly; no unresolved high/critical issues; redact evidence. |
| L20 | L19 and applicable keyed L16 evidence | Signed installer and artifact manifest, SBOM, legal/IP review, manual offline updates, uninstall. | Bind qualification to the final signed digest. Verify rollback, supported recovered-workspace opening, and release notes. For a separately approved unkeyed scope, verify pack features report unavailable. Signing identity and redistribution rights are mandatory. |
| L21 | L20 | Controlled private beta with explicit authorized devices, support guide, validated claims and feedback workflow. | Design-partner consent and agreed capacity/limitations; no automatic upload; founder approval before public launch. |

## L22 — Production engineering alignment

L22 records desktop feature parity, reconciles the optional provider and remediation contracts, and rechecks the fixture baseline. It depends on the existing source and recorded L00–L21 evidence. L20 and L21 release gates remain separate. [Parity matrix](../../../docs/FEATURE_PARITY_MATRIX.md) · [Implementation status](../../../docs/IMPLEMENTATION_STATUS.md)

Use the [production plan](../../../docs/PRODUCTION_PLAN.md) for the directive's Phase 0–5 order and current remaining work. The existing L-ticket numbers and historical phase records retain their meaning.

| Follow-on | Dependency and scope | Acceptance |
|---|---|---|
| Scoped evidence and deterministic summary | The local summary is wired. The scoped projector and result validator have fixture coverage. Integrate them into the review workflow after versioned native admission. | Synthetic evidence stays scoped. Output validates and shows evidence gaps. Core operation makes no provider requests. |
| Native provider boundary | Extend the wired disabled Settings status and use L07 broker patterns for profiles, approval, deadline and cancellation. The approval, Keychain and Ollama primitives currently have fixture coverage. | No network traffic on launch, profile save, or settings entry. Stale requests are rejected. Platform secret-store use requires qualification. |
| Optional local Ollama | Requires the native provider boundary and an exact qualified local runtime and model. Keep model acquisition separate. | Observe daemon off-host denial, explicit model selection, measured model fit, bounded output, and cancellation. |
| Evidence-scoped proposals and local action review | Requires scoped evidence and a qualified local provider. Keep the monitor pause broker separate from proposal review. | Deterministic L18 previews, manual review and bounded audit. The pause broker requires independent worker completion and audit evidence. |
| Optional external BYOK | Requires separate release authorization, qualified transport and secret store, and exact native approval. | Only reviewed generic task input reaches an approved destination. Validate each advertised provider. Keep scoped workspace evidence local. |

## Optional post-MVP tracks

`X01` Windows x64 port after L09 and primary lifecycle proof; repeat platform gates through L20. `X02` Linux x64 after X01 or separate maintainer decision; distro/permissions matrix required. `X03` is the historical local assistant track. Use the L22 follow-on for provider work and retain separate resource, security and rights proof. `X04` authorized paired LAN helper after L11/L12 with independently reviewed protocol and explicit opt-in. `X05` DuckDB/Parquet after measured query bottleneck; single writer, encryption/retention parity and rebuild. `X06` ONNX optimization after L15; parity and hardware tests. `X07` persistent native service after L13, separate consent, uninstall and permission review. `X08` optional signed static artifact update check after L20 and egress tests. No optional track is required for first local release unless maintainer promotes it with updated acceptance criteria.

### Execution policy

Use the recorded L00 baseline and recheck the inputs affected by the selected ticket. Do not enable an advanced feature before its required evidence. If a dependency is blocked, record it and preserve the available core workflows. Split broad implementation into reviewable tickets with dependencies, acceptance and rollback. Keep `IMPLEMENTATION_STATUS.md` current. Multi-device operation, cross-platform claims and model accuracy require their own evidence.
