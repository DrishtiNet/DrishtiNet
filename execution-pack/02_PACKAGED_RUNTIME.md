# 02 | Fresh packaged runtime, storage and recovery

**IDs:** R01–R05. **Depends on:** 01. Inspect current `scripts/sidecar/`, `scripts/installer/`, `packaging/engine/`, native supervisor and `backend/app/local_runtime/migrations.py`. Reuse existing paired recovery and staging implementations.

## Execute

- **R01 Build inputs:** verify staging inventories, frozen-engine entry points, pinned checkpoint/runtime resources, launcher and renderer. Exclude `.agents`, local test material, credentials and unrelated development assets. Preserve the existing atomic publication and caught-failure rollback semantics. Do not execute untrusted tooling or obtain new signing credentials.
- **R02 Storage compatibility:** verify current schema (v7 at baseline; honor newer revisions), transactional upgrades, retained pre-migration backup, writer exclusivity, identity validation, failure fallback and supported older recovered-copy behavior. Test migration failure and interruption with disposable workspaces. No silent schema downgrade or overwrite of only data copy.
- **R03 Build and smoke:** use documented macOS internal builder with authorized local tools and disposable outputs. Identify exact artifact SHA, resource inventory and environment. Smoke account-free startup, private loopback, inventory/graph, experimental CPU model, import, capture history, advisory decisions and topology checkpoints with the fresh frozen engine. Distinguish helper/fixture verification from native UI acceptance.
- **R04 Lifecycle:** test engine retirement/restart/quit, stale generations, owned listeners, single writer, repeated launch, recovery selection/fallback and retained source/spool data. Fix confirmed regressions instead of rewriting recovery architecture.
- **R05 Boundary qualification:** where permitted, exercise native file picker and local UI journey with synthetic evidence and offline isolation. If signing, clean machine or native automation permissions are missing, record exact qualification blocker; no bypass.

## Acceptance

- Fresh source/runtime artifacts have traceable identities, or packaging is explicitly blocked.
- New schema and supported legacy copies pass verified migration/recovery fixtures; original data retained.
- Packaged smoke checks cover new schema and workflows, not only an older build. Offline core does not require AI, account or separate server.
- Failure, quit and recovery paths preserve authorization, generation isolation and writer lease.
- Candidate-bound clean-machine and signing checks remain open unless actually qualified.

**Handoff:** 03_DEVICE_OBSERVATIONS.md. Do not stay indefinitely in recovery/staging work; record unavailable native prerequisites and proceed.
