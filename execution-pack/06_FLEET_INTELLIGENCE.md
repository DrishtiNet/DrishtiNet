# 06 | Per-device telemetry and fleet intelligence

**IDs:** F01–F05. **Depends on:** identity and ingestion contracts in 03–05. Work with verified inputs and labeled coverage; do not invent fleet state when no endpoints are enrolled.

## Execute

- **F01 Attribution:** map observations to stable enrolled identities or explicitly unresolved local evidence. Avoid merging by IP, MAC or hostname alone. Track provenance, ambiguity, source scope, freshness and time alignment.
- **F02 History:** implement bounded per-device flow/counter history with durable idempotent ingestion, pagination, indexing, retention and explicit gaps. Preserve raw payload exclusion and existing recovery guarantees across schema changes.
- **F03 Aggregation:** build scoped fleet summaries with last-observed/last-seen semantics, availability uncertainty, deduplicated counts and coverage. Do not count an unknown endpoint as inactive, nor infer network-wide totals from partial observation.
- **F04 Product UX:** Devices/Fleet views support filter, device details, local history, evidence provenance and permitted enrollment/revocation actions. Empty, offline, stale and unpaired states are meaningful. Real data only.
- **F05 Verification:** test multi-device isolation, duplicate submissions, conflicting identity, offline endpoint, stale generation, late telemetry, migration, retention and crash recovery. Measure bounded history/aggregate queries against documented budgets.

## Acceptance

- Distinct authorized devices can be represented with attributable, durable evidence and accurate scope.
- Fleet counts are traceable to scoped observations and do not overstate coverage.
- Query, storage and renderer limits are enforced; revocation and recovery behavior remain correct.
- Fixture and native multi-device qualification are separately tracked.

**Handoff:** 07_ANALYST_FEATURE_PARITY.md; pass stable device/flow evidence contracts to ML in file 08.
