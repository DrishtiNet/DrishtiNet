# frontend/src/desktop/danie-alerts/

> L2 | Parent: [Desktop module](../AGENTS.md)

`incidentClient.ts` validates exact field sets, scopes and page order for legacy reads and version-2 snapshots. It binds evidence and native review receipts to the selected incident and validates notification navigation against the ready generation.

`incidentClient.test.ts` exercises malformed receipts, selector mismatches, partial pages, cursor continuity and delivery consistency.

`IncidentWorkspace.tsx` pairs the production inbox with a responsive inspector. The selected view uses the existing native incident and Twin reads. Device navigation forwards the saved endpoint selector. Closing the inspector restores the matching visible row or the investigation region.

`IncidentInbox.tsx` filters loaded incident IDs, device IDs, types, reasons and saved review states in producer order. It displays at most 50 matching items at once. Native continuation binds each read to the existing version-2 snapshot and cursor. The owning workspace exposes a keyboard-adjustable inbox width on wide layouts.

`IncidentInbox.test.tsx` covers keyboard selection, opening times, loaded filters, page bounds, cursor preservation, retry and workspace replacement.

`IncidentDetails.tsx` displays saved provenance and the recorded notification outcome. The timeline uses the matching inbox opening and explicitly read retained observation and availability times. The flow inspector uses the matched counter cutoff. Device navigation uses the saved endpoint ID.

`IncidentDetails.test.tsx` covers exact evidence references, scoped chronological events, outbox states, selected flow scope, coverage and retirement.

`IncidentReview.tsx` exposes confirmation only to callers that supply a submission and a persisted read. The production shell exposes review availability.

`IncidentReview.test.tsx` covers explicit confirmation, duplicate submissions, uncertain writes and exact incident and action matching.

`explain.ts` projects a committed fixture into ordered contributions, baseline, coverage, source kind, and a classification. Counts are copied from the fixture.

`fixtures.ts` holds the empty, warming, normal, anomaly, abstain, gap, revoked, error, and stale fixtures, plus verified-indicator and confirmed-incident variants.

`DanieAlertsPanel.tsx` renders those states with named review buttons. A mismatched generation is a stale reply. The panel does not draw a chart and does not label a sample as current device traffic.

`DanieAlertsPanel.test.tsx` checks the fixture states, keyboard focus, stale replies, and counts.

[PROTOCOL]: Update this header on change, then check AGENTS.md
