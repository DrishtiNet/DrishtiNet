# 03 | Authorized durable device observations

**IDs:** D01–D05. **Depends on:** 01 and storage contract from 02. Baseline has separately consented transient passive IPv4 neighbor cache snapshots. Do not mistake cache entries for live device presence or complete LAN inventory.

## Execute

- **D01 Evidence contract:** define bounded versioned observations with workspace, authorized source/interface, observed time (or explicitly unknown), acquisition/save time, identity confidence, source and coverage. Distinguish passive cache, direct observation, imported asset and enrolled endpoint; do not merge identities solely on mutable IP addresses.
- **D02 Native admission:** reuse native monitoring epoch, consent, generation binding and permission states. Provide explicitly authorized bounded passive observation. Pause, revoke, source loss, engine retirement or stale grant invalidate pending results. No covert background discovery or active probing.
- **D03 Durable persistence:** add explicit save or separately approved collection policy, schema revision if necessary, idempotent bounded storage, retention, provenance, safe migration and separate workspace isolation. Do not silently persist the existing transient snapshot contrary to its scope.
- **D04 Product workflow:** Inventory/Monitoring shows observed devices, source, freshness, partial/truncated/unknown coverage and clear distinction from stored assets. Provide local filters and details; no generated placeholder devices.
- **D05 Regression:** verify scope mismatch rejection, duplicate and conflicting identity behavior, stale/revoked results, empty vs unavailable observations, malformed records, storage pressure and migration recovery.

## Acceptance

- A consented observation can reach a truthful, scoped, durable user-facing record via typed native and engine boundaries.
- Identity/provenance and coverage survive reopen; duplicate saves do not inflate counts.
- Denied/revoked scope creates no records; no discovery beyond authorized sources.
- Source timestamps and save timestamps cannot be conflated; unknown timestamps remain unknown.
- Fixture tests and actual native evidence are recorded separately.

**Handoff:** 04_LIVE_FLOW_MONITORING.md; identity contract also enables file 05 independently.
