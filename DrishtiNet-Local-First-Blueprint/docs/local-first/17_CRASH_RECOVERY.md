# 17 / Reliability, backup and crash recovery

## Failure and recovery policy

The app must remain truthful and preserve data after sudden process exit, OS sleep, disk full, power loss and interrupted upgrade. Do not start with a destructive recovery. Keep one writer owner, durable committed ingestion, schema version and explicit job state. Acknowledged batches are committed under documented SQLite durability settings; unacknowledged data may be replayed or lost with explicit gaps. No guarantee beyond measured filesystem/OS behavior.

| Failure | Recovery contract |
|---|---|
| Sidecar crash | Broker invalidates generation and secret, closes pending requests, stops/pauses collector or spools within policy; bounded restart with new handshake |
| UI crash/reload | Reconnect to broker, request snapshot, no new collector or duplicate job |
| Collector crash | Show unavailable/stale, mark last known timestamp and gap; restart only under valid consent and retry policy |
| Interrupted job | Mark interrupted or replay idempotent job; no duplicate forecasts, findings or destructive side effects |
| DB corruption/migration failure | Stop writes, preserve original, offer read-only diagnostics or explicit restore from verified backup |
| Disk full | Stop admission, show storage usage; do not delete unapproved evidence; recover on free space and explicit resume |
| System suspend | Record monitoring gap and re-probe on resume; handle clock skew and IP/interface changes |
| Update interrupted | Verify package and schema compatibility; preserve data, restore paired pre-upgrade snapshot with user confirmation |

## Backup and restore

Use SQLite online backup API or quiesced consistent snapshot, include required schema/version metadata, artifact references, optional evidence and derived-store watermark. If optional analytics is rebuildable, do not require copying it to recover. Never copy only DB main file while WAL active. Stage archive in private directory, validate manifest, checksums, sizes, version and paths; encrypt user-data backup using reviewed authenticated encryption and documented KDF/recovery. Keep secrets/keychain material separate; backup format must specify portability, password recovery limits and whether original key is required. Never export credentials automatically. Save to user-chosen path; show contents and size before export. No remote sync or background upload.

Restore flow: stop capture/jobs, validate archive authenticity/integrity and limits without writing current workspace; check schema compatibility and free space; restore into new staging workspace, run integrity and logical checks, then atomically switch registry reference. Preserve current workspace as rollback until user explicitly deletes. Rotate local session/producer credentials on restore; verify authorization scope before resuming. Do not auto-enroll remote devices from backup. If restored data has old IDs, resolve collisions without silently merging identities. Test corrupted archive, wrong password, path traversal, missing artifact, incompatible schema, insufficient disk, interrupt at each stage. Record actual restore duration and verify counts/hash of expected fixtures.

## Diagnostics and lifecycle

Local rotated redacted logs; crash bundle only explicit export with preview, never auto-upload. Store safe error codes, app/engine/model versions, bounded stack details without secrets, workspace size, health counters. Native supervisor uses capped restart and no infinite crash loop; after repeated failure show repair options. Startup reconciles spool and orphan staging; only delete known transient paths under app root. Shutdown stops admission, flushes committed state, checkpoints, closes DB and reaps children. Verify no orphan after quit or uninstall unless explicit tray/persistent mode requested.

## Recovery release gate

Run fault injection before/after durable commit and ACK, during import/model load, graph update, migration and backup restore. Kill sidecar and parent in controlled test; reboot reference machine. Assert integrity check, expected committed counts, no duplicate batch, no unsafe resumed capture and visible gap. Verify restored workspace usable offline. Report data loss bounds, recovery time and unresolved limitations; do not claim zero data loss without evidence.
