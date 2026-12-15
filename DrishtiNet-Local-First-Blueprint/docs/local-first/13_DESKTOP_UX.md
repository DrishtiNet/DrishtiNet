# 13 / Desktop product UX and existing feature migration

Keep DrishtiNet's visual identity and existing React components; prioritize actual native workflows rather than redesigning landing graphics. Use current dashboard, assets, graph, forecast, findings, report and live features where verified. Desktop first launch goes to onboarding, not marketing page or mandatory login. Web landing may remain separate static marketing artifact, not runtime dependency. Split large `LiveWatchPage.tsx` and `LiveTrafficPanel.tsx` only alongside behavior-preserving tests.

## Screens

| Screen | Required experience |
|---|---|
| Startup | Actual engine state, migration progress, retry/diagnostics, no fake spinner completion |
| Welcome | Create/open local workspace; privacy notice and no account requirement |
| Monitoring setup | Select import-only or local monitoring; capability preview, permission requests, scope and retention; explicit opt-in |
| Overview | Current coverage, last update, findings, engine/model/intel status; label inferred vs observed; no fake zero risk |
| Inventory | Filter/paginate actual assets, software evidence, stale/unknown fields, approved discovery controls |
| Live | Capture status, pause, data quality, rates/gaps and supported sources; no packet claim from socket-only observations |
| Graph | Versioned topology, evidence drawer, edge type, paths and bounded navigation; unknown visibility explicit |
| Forecast | File import or actual evidence selection, job progress/cancel, horizon units, confidence and model card; no generic high-confidence attack claim |
| Findings | Local CVE snapshot freshness, exact vs uncertain match, safe advisory recommendations |
| Simulate | Select verified snapshot, choose allowed defensive change, compare before/after assumptions; clearly hypothetical |
| Reports | User-selected local export, evidence/model version, limitations and redaction preview |
| Settings | Privacy and egress, permissions, storage quota/retention, backups, model/intel packs, local diagnostics and quit/tray options |
| AI Settings | The disabled status view is wired independently of core readiness. Implement connection, exact model, capabilities, selection and health. Use explicit checks and refresh, native entry and approval, cancel and disconnect. Keep scoped evidence on-device. [Provider settings](../../../docs/AI_PROVIDER_ARCHITECTURE.md#typed-broker-and-adapter-contracts) |

## State and usability rules

No-data, paused, permission-denied, unsupported, stale, model-unavailable, partial coverage, loading and error states must be semantically distinct. Sample data only in explicit sandbox with persistent demo banner, never mixed with customer data. No automatic demo fallback or one-click known credentials. Any feature retained in navigation but unimplemented is visibly unavailable, not simulated success. Replace legacy AI/URL/report claims only with actual local behavior. Treat "recommended action" as reviewable advice; don't offer execution in initial release. Financial exposure is a model estimate with assumptions, not a guaranteed loss.

Desktop transport is centralized. Query caching scoped by workspace and generation, cancel on navigation, clear on switch. Graph layout off main render path where measured; table virtualization for large inventory; throttled charts; keyboard navigation, visible focus, contrast, reduced motion and screen-reader labels. Tray monitoring icon and local notifications respect user settings; don't show sensitive IPs/domains in lock-screen notification by default. Confirm deleting workspace, restoring backup and starting active discovery via native confirmation. Error copy explains safe remediation and does not expose raw exception. Diagnostics export preview redacts paths, names, tokens and telemetry.

## Acceptance

Clean offline install -> workspace -> import fixture or consented capture -> real inventory -> graph/forecast -> export -> backup -> quit/reopen. Verify actual state after crash/restart, unsupported feature, revoked permission, disk full and no model. Automated component/transport tests and native end-to-end smoke on supported platform. Record screenshots of actual build after implementation; this document does not prescribe a new brand aesthetic or claim UI tested.
