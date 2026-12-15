# T03 — Connect the reference engine to trustworthy local evidence

Reuse v10 live-flow history, v11 endpoint counters and existing SQLite lease/recovery. Separate detection from acquisition: committed observation IDs and exact source mask enter the engine, not UI-generated features. Implement bounded, replay-safe worker and persistence with no second database.

## Requirements and acceptance criteria

### DN-D01 — Committed evidence adapters
**Depends on:** DN-B03, DN-E01.

Map existing counter intervals and local flow history to `danie-evidence-v1`. Inspect actual DB and route semantics for sequence, measured duration, capture loss, source ID, available time. Preserve evidence ID/digest; unknown timestamps must remain unknown. Distinguish local source, enrolled peer, imported evidence, unresolved neighbor and authorized gateway.

**Acceptance:** Golden mapping from current persisted v10/v11 fixtures, correct fields/units, no fake flow info for counters, correct cutoff, no duplicate or foreign scope, gaps not zeros. Source limitations visible in output.

### DN-D02 — Durable detector cursor and decision records
**Depends on:** DN-D01, DN-E03.

Add only necessary additive schema and migrations, local lease, model/profile revision, immutable decision identity and bounded per-device cursors. Atomic cursor/decision/reference-state update or replay-safe prepared snapshot; inference outside long writer lock, recheck before commit. Retain provenance on retention/deletion; separate security replay state from expirable evidence.

**Acceptance:** Crash before/after commit, exact retry, duplicate, lease retirement, stale model, revoked policy and storage full tests; no double detection/learning. Historical recovery revisions readable, paired recovery exact, primary schema readiness and backup updated if needed.

### DN-D03 — Bounded live decision worker
**Depends on:** DN-D02, DN-E04.

Implement fair per-device scheduling from committed evidence with cancellation and deadlines. Use pure engine over bounded snapshot, revalidate active workspace/generation/policy/model/evidence at publication. No model calls for unauthorized or foreign records. Use backpressure and explicit delayed/omitted coverage. Keep capture pipeline independent of inference failure.

**Acceptance:** Synthetic committed source produces durable decisions without manual import; duplicates and worker restart are idempotent. Concurrent devices cannot starve or exhaust memory; source loss reports unknown. Engine stop/retire cancels work and prevents late writes.

### DN-D04 — Retention, privacy and history reads
**Depends on:** DN-D02.

Reuse workspace policy and caps. Bound model reference data, decision history, alert retention and cursor state. Add paginated read-only scoped device/coverage/decision endpoints via named IPC; exact counter values/cursor strings and stale response suppression. Deletion/export redact and respect model reference dependencies.

**Acceptance:** Migration/retention/full disk/deletion fixtures pass; scope and permission denial tested; no raw packet payload or private keys in database/export/log. Older recovery lacks new features explicitly without mutating state.

## Verification and evidence

Run current device observation, flow history, endpoint store/admission, workspace, storage, migration, paired rollback and new detector tests. Use disposable temporary DBs. Inject interruption at transactional boundaries. Run frozen engine smoke with new schema when builder available; no package qualification claim before native click-through.

## Handoff

T04 and T05 implement real onboarding/transport; the worker can consume test committed inputs already. T07 alerts can be implemented on this foundation before remote capture qualification.

Update the canonical checkpoint and immediately continue all independent work. Mark unavailable native prerequisites precisely; never convert fixture results into native qualification.
