# docs/

> L2 | Parent: [Project map](../GEMINI.md)

[`MASTER.md`](MASTER.md) introduces the desktop architecture, platform evidence, Windows build procedure and tester acceptance record.

[`IMPLEMENTATION_STATUS.md`](IMPLEMENTATION_STATUS.md) records ticket decisions, observed verification, the Phase 2 desktop workstream, Phase 3 qualification and release gates.

[`PRODUCTION_PLAN.md`](PRODUCTION_PLAN.md) orders remaining work by directive phase and records the evidence and external inputs required for completion.

[`PAIRED_ROLLBACK.md`](PAIRED_ROLLBACK.md) specifies authenticated backup-point and spool pairing, owned capture, fail-closed preflight, and replay through the exact earlier bundle.

[`FEATURE_PARITY_MATRIX.md`](FEATURE_PARITY_MATRIX.md) maps legacy and desktop workflows to source, platform limits, and expected fixture outcomes.

## AI and remediation

[`AI_PROVIDER_ARCHITECTURE.md`](AI_PROVIDER_ARCHITECTURE.md) defines the planned native provider broker, independent readiness, typed advisory output, and provider qualification.

[`BYOK_SECURITY.md`](BYOK_SECURITY.md) defines native BYOK credential ownership, per-request approval, outbound transport policy and qualification for future providers.

[`OLLAMA_INTEGRATION.md`](OLLAMA_INTEGRATION.md) defines planned explicit loopback checks, daemon containment, installed-model selection, and resource limits.

[`AI_REMEDIATION_ENGINE.md`](AI_REMEDIATION_ENGINE.md) defines local evidence projection, deterministic validation, read-only simulation, and manual proposal review.

[`SAFE_ACTION_EXECUTION.md`](SAFE_ACTION_EXECUTION.md) defines a separately approved monitor pause action, verification, and audit recovery.

## Desktop runtime and packaging

[`L04_RUNTIME_INVENTORY.md`](L04_RUNTIME_INVENTORY.md) records desktop and legacy routes, outbound integrations, and runtime policy.

[`L06_NATIVE_SPIKE.md`](L06_NATIVE_SPIKE.md) records the Apple Silicon bundle and model-smoke procedures, historical L06 readiness, and packaging tradeoffs.

[`L07_BROKER_BOUNDARY.md`](L07_BROKER_BOUNDARY.md) records the inherited bootstrap, authenticated readiness, renderer status command, native lifecycle, and app rollback.

[`L08_DESKTOP_WORKSPACE.md`](L08_DESKTOP_WORKSPACE.md) describes account-free onboarding, the read-only views, and their command and storage boundaries.

[`L09_INTERNAL_INSTALLER.md`](L09_INTERNAL_INSTALLER.md) documents the internal ARM64 DMG, native import and report export, offline qualification, and rollback.

[`L10_NATIVE_MONITOR.md`](L10_NATIVE_MONITOR.md) describes native interface consent, session scope, and owned loopback qualification.

[`L11_DURABLE_TELEMETRY.md`](L11_DURABLE_TELEMETRY.md) describes the bounded spool, commit acknowledgements, interval coverage, and rollback across schema revisions.

[`L12_STORAGE_RECOVERY.md`](L12_STORAGE_RECOVERY.md) records storage policy, Keychain-backed archive operations, legacy SQLite export import, and staged recovery qualification.

[`L13_NATIVE_WORKSPACE.md`](L13_NATIVE_WORKSPACE.md) records the team checklist for history, permission changes, diagnostics, and native crash recovery.

## Forecasting and evidence

[`L14_FORECAST_CONTRACT.md`](L14_FORECAST_CONTRACT.md) records the verified checkpoint path, temporal contract, and forecast qualification checklist.

[`L15_MODEL_CARD.md`](L15_MODEL_CARD.md) identifies the served CPU model, input contract, resource caps, and evidence required for promotion.

[`L15_OFFLINE_EVALUATION.md`](L15_OFFLINE_EVALUATION.md) documents the packaged evaluator and qualification procedure for approved local data and held-out evidence.

[`L16_OFFLINE_INTEL_PACK.md`](L16_OFFLINE_INTEL_PACK.md) documents signed advisory packs, release-controlled trust roots, and rollback.

[`L17_EVIDENCE_GRAPH.md`](L17_EVIDENCE_GRAPH.md) documents scoped topology, coverage, and conditional financial exposure.

[`L18_COUNTERFACTUAL_SIMULATION.md`](L18_COUNTERFACTUAL_SIMULATION.md) documents bounded defensive previews, cancellation, and manual recommendations.

## Qualification and release

[`L19_QUALIFICATION.md`](L19_QUALIFICATION.md) defines reference fixtures, performance budgets, and release evidence requirements.

[`L19_NATIVE_E2E.md`](L19_NATIVE_E2E.md) guides the clean-machine native journey for the exact candidate.

[`L19_OFFLINE_PROOF.md`](L19_OFFLINE_PROOF.md) defines clean-target offline observation and redaction.

[`L19_RECOVERY.md`](L19_RECOVERY.md) records interruption, storage pressure, and separate-copy restore procedures.

[`L20_DISTRIBUTION.md`](L20_DISTRIBUTION.md) defines signed-release preparation and evidence for the Apple Silicon distribution gate.

[`L20_OFFLINE_UPDATE.md`](L20_OFFLINE_UPDATE.md) explains local release authentication, complete-bundle updates, and compatible rollback.

[`L20_REDISTRIBUTION_INVENTORY.md`](L20_REDISTRIBUTION_INVENTORY.md) records provenance and unresolved redistribution rights for shipped artifacts.

[`L20_RELEASE_NOTES.md`](L20_RELEASE_NOTES.md) records the candidate's workflows, known limitations, and pending qualification.

[`L20_UNINSTALL.md`](L20_UNINSTALL.md) defines bundle removal, retained data, and separate owner-approved cleanup.

## Private pilot

[`L21_BETA_GATE.md`](L21_BETA_GATE.md) records private beta approval, pilot closeout, and the founder's separate launch decision.

[`L21_CAPACITY_AGREEMENT.md`](L21_CAPACITY_AGREEMENT.md) records measured workloads, agreed device and workflow limits, and stop thresholds for a candidate.

[`L21_DESIGN_PARTNER_CONSENT.md`](L21_DESIGN_PARTNER_CONSENT.md) specifies written device authorization, separate native monitoring consent, and withdrawal.

[`L21_FEEDBACK_WORKFLOW.md`](L21_FEEDBACK_WORKFLOW.md) defines local redaction, scoped feedback validation, and manual support transfer.

[`L21_PARTNER_FIRST_USE.md`](L21_PARTNER_FIRST_USE.md) guides the partner through signed installer acceptance, offline first use, and consent.

[`L21_PARTNER_HANDOFF.md`](L21_PARTNER_HANDOFF.md) states the candidate, scope, limitations, and support arrangement for a design partner.

[`L21_PILOT_EVIDENCE_WORKSHEET.md`](L21_PILOT_EVIDENCE_WORKSHEET.md) records five candidate-specific pilot exercise outcomes.

[`L21_PILOT_RUNBOOK.md`](L21_PILOT_RUNBOOK.md) guides the operator through approvals, enrollment, support, rollback, and closure.

[`L21_RELEASE_HANDOFF.md`](L21_RELEASE_HANDOFF.md) binds L20 release approval and verification evidence to the final installer digest.

[`L21_SUPPORT_GUIDE.md`](L21_SUPPORT_GUIDE.md) describes safe use, scoped diagnostics, incident escalation, and recovery limits.

[`L21_VALIDATED_CLAIMS.md`](L21_VALIDATED_CLAIMS.md) identifies which product claims require candidate-specific evidence.

[`danie/RESEARCH_AND_CLAIMS.md`](danie/RESEARCH_AND_CLAIMS.md) separates DANIE fixture checks from unevaluated detection performance and unsupported product claims.

[`DANIE_BACKEND_API.md`](DANIE_BACKEND_API.md) records the private broker routes, monitoring states, graph status, and notification receipts for the DANIE runtime. Laboratory scores are not a qualified intrusion detector.

[`danie/UX_AND_PLATFORMS.md`](danie/UX_AND_PLATFORMS.md) records the production desktop routes, earlier injected-client fixtures and platform limits. The [V10 visual record](danie/renderer-v10/AGENTS.md) links screenshots and the repeatable renderer check.

[PROTOCOL]: Update this header on change, then check AGENTS.md
