# 07 / Local telemetry, ingestion and processing

## Pipeline

`collector -> bounded queue -> normalize/validate -> durable SQLite batch -> window aggregation -> feature extraction -> risk/forecast jobs -> UI snapshots`. Prefer simple in-process bounded channels and a persistent work/outbox table. No separate queue service. Preserve flow aggregation, time window and session logic in `app/services/traffic/`; remove authoritative process-only dictionaries in `endpoint_telemetry.py` and `session_manager.py` incrementally. Caches may be rebuilt, not source of truth.

Events carry `schema_version`, `workspace_id` (derived/verified), `producer_id`, `generation`, `sequence`, `observed_at_utc`, `received_at_utc`, `source`, `policy_revision`, `kind`, `payload` (validated metadata), `quality_flags`. Batch maximum proposed 500 events or 1 MiB uncompressed, whichever is first; tune from measurement. Use UUID/sequence composite unique keys, transaction commit before durable ACK, idempotent replay. Reject malformed, oversized, wrong producer/workspace, future/invalid timestamp, expired policy and unknown schema with bounded error. Do not include arbitrary strings from inputs in logs. Separate deduplication from aggregation; avoid count inflation on retries. Maintain gap and drop counters explicitly.

## Backpressure

Initial budget: 10,000 events or 32 MiB queue, whichever first; disk spool bounded 128 MiB within workspace quota, subject to privacy settings. Batch flush every 1s or size threshold; ACK after commit. If queue full, prefer compact aggregation or pause with explicit gap; never silently promise complete capture. Define retry backoff with jitter and max age, no busy loop. Spool writes atomic and private; replay ordered per producer, dedup and remove after commit. Pause at disk low-water threshold and surface data retention controls; never delete user evidence unexpectedly to free space. Stop admission on workspace switch, revocation, shutdown or migration.

## Windows and analytics

Use event-time windows with documented late-event tolerance (initial proposal 10s), track coverage and incomplete windows. Timezone only for UI, UTC in store; duration monotonic when available. Out-of-order input must not leak future features into forecasts. Aggregate packets into metadata flow summaries only if capture source supports them; connection observations have separate schema and cannot masquerade as packet counts. Graph updates coalesced by version and affected assets; recompute bounded jobs rather than on every event. Prioritize UI/health over ML and historical query. Snapshot/delta streams to renderer capped at 2 Hz by default, plus immediate critical status changes; bounded pagination and resync cursor on gaps.

## Durability and observability

Record local health counters: events accepted/rejected/dropped/duplicated, queue depth, batch commit latency, oldest unprocessed timestamp, window coverage, last model success, DB size. Metrics local only and no identifying payload. Rehydrate tracking state on restart from durable session rows; mark interruptions, do not represent missed time as monitored. Reconcile committed but not processed batches with idempotent jobs and checkpoint. Purge data per retention document, including derived windows and spools. Analytics store optional, built from committed source with watermark; if corrupted, rebuild from retained evidence, not authoritative truth.

## Acceptance

Fixture burst at baseline and overload, duplicate replay, out-of-order events, invalid schema, expired authorization, disk-full, crash before/after ACK, restart, and workspace switch. Verify committed counts, no duplicates, visible gaps and bounded memory. Measure throughput and p95 lag on reference hardware; no invented performance. Do not introduce Redis, NATS or a local database server to solve an unmeasured bottleneck.
