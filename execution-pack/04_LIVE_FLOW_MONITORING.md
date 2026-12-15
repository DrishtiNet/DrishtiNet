# 04 | Real consented live flow metadata

**IDs:** M01–M06. **Depends on:** 03 observation/provenance contract. Baseline has interface counters and offline directional flow preview; these are not live per-device flow telemetry.

## Execute

- **M01 Source contract:** identify supported least-privilege OS metadata sources, permitted visibility and resource limits. Define typed flow identity, direction, timestamps, counters, source, generation and coverage. Explicitly reject unsupported permissions rather than silently escalating.
- **M02 Native lifecycle:** implement an authorized bounded source for local endpoint/flow metadata on supported macOS hardware. Reuse native consent, tray, start/pause/revoke, source-loss and generation fences. Separate privileged operations if required; never expose the privileged broker or implement covert interception. No raw payload collection by default.
- **M03 Durable delivery:** reuse commit-before-ACK spool patterns; introduce versioned metadata batches only with schema and recovery compatibility verified. Enforce backpressure, rate limits, bounded queues, source gaps, retention, disk-pressure handling and idempotent replay.
- **M04 Monitoring UI:** display actual live flow records, directional counters, time window, source scope, freshness, partial coverage and permission errors. Distinguish interface totals, transient import data and live flows. No synthetic data in production views.
- **M05 Safety:** verify no new collection after revoke, no late results from stale generation, no unauthorized interface data, no payload persistence, and clean worker shutdown. Test malformed input, overload, interrupted delivery, lost ACK and duplicate replay.
- **M06 Native acceptance:** use controlled authorized test traffic and disposable fixtures on supported targets. Measure CPU, memory, throughput and UI freshness. Do not inspect unrelated traffic or bypass native permissions. Mark live qualification blocked if native source or permission is unavailable.

## Acceptance

- At least one qualified native path can provide real bounded live metadata when authorized, with core functionality unaffected when absent.
- Observations have traceable identity and scope; visibility claims accurately reflect source limitations.
- Pause/revoke/quit stop collection and stale publication, durable records do not duplicate, and gaps are explicit.
- No unauthorized network access or unbounded resource usage; exact native and fixture evidence recorded.

**Handoff:** 05_ENDPOINT_PAIRING.md. If native permissions are unavailable, implement the metadata contracts and UI/ingestion fixtures, mark the native gate blocked, and continue.
