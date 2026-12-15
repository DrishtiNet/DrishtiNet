# L12 local storage and recovery

L12 adds workspace schema v4. The local engine owns SQLite writes. Live SQLite, the spool, and pre-upgrade copies rely on OS-private application storage. Keep active databases on supported local filesystems outside network or sync folders. Authenticated encryption protects user-exported `.dnbackup` archives. [L05 workspace and identity](IMPLEMENTATION_STATUS.md#l05-implementation-on-2026-11-28), [L12 build-host implementation](IMPLEMENTATION_STATUS.md#l12-build-host-implementation-on-2026-11-28).

## Retention and storage pressure

After replay and durable acknowledgement, the broker requests retention while sampling is stopped. Each pass removes up to 100 closed sessions with an end time more than 30 days old, along with their receipts and intervals. A transaction records the scoped deletion count and cutoff without retaining deleted content. Active sessions and other workspace evidence remain available. If replay is incomplete, pending records stay queued and retention waits. [L11 durable telemetry](L11_DURABLE_TELEMETRY.md).

Apply a 512 MiB SQLite cap and preserve a 64 MiB free-space reserve on the workspace volume. If admitting more telemetry would breach either limit, stop admission and sampling, show storage pressure and record the resulting coverage gap. Preserve queued records and committed data under the normal acknowledgement and retention rules. Once pressure clears, finish replay and recovery before enabling an explicit resume with fresh consent and a new baseline. [L19 interruption, restart and storage cases](L19_RECOVERY.md#interruption-restart-and-storage).

## Backup and recovery

Pause monitoring, open **Files and backups**, and choose **Save encrypted backup**. The backup contains committed SQLite data at the snapshot point. Unacknowledged spool records stay in the app's private spool. The native file picker grants a single new destination and publishes the AES-256-GCM `.dnbackup` archive without replacement. The existing macOS Keychain item supplies the original key, and a first export creates it only after a confirmed missing lookup. A wrong key or modified archive fails authentication. Loss of the key prevents recovery.

Choose **Recover workspace copy**, select the archive, and confirm the native dialog. The helper authenticates a single bounded SQLite snapshot and checks schema history, integrity, principal, and free space in private staging. It publishes the complete copy under `workspace-data/recoveries/<recovery-id>`. The open workspace remains in place. Recovery also works when the live workspace is corrupt and the engine reports unavailable. A later backup action cleans any abandoned private stages. The archive format contains no internal paths. [L19 encrypted recovery cases](L19_RECOVERY.md#encrypted-recovery-and-rollback).

Open **Recovery**, then refresh the list. Match the recovery ID to the archive recovery receipt. Choose **Use on next launch** for that copy and confirm **Use on Next Launch** in the native dialog. Quit the app completely and reopen it. The engine requires an existing workspace with its exact schema, an intact SQLite database with no pending SQLite companion files, and a valid local principal. The current launch selection stays in effect through an engine restart.

The recovered workspace contains committed data through the backup point. Its own telemetry spool starts empty. A spool copied in the primary format stays outside replay, and signed packs require their own verified recovery process. Monitoring starts only after fresh consent. Save a new backup while this workspace is open to capture its committed SQLite data. To return, schedule **Primary workspace** in **Recovery**, then quit and reopen. The recovery database remains available for later selection. On an invalid private selection record, use the same explicit primary choice. An unsafe selection file requires owner review before it can be replaced.

## Migration and rollback

Before upgrading a supported workspace to schema v4, stop sampling, quiesce writes, check the schema and available space, and take a verified pre-upgrade backup with matching spool state. Use the SQLite backup API or a validated consistent snapshot so the backup includes any committed changes in the WAL. Record the app and schema versions. Run the versioned migration, then verify integrity, foreign keys and expected pre-upgrade records before resuming use.

If migration fails, stop writes and preserve the original workspace. To roll back, stop the upgraded app and retain its workspace and spool. Recover the verified pre-upgrade backup and its matching spool into a separate root, verify the restored schema and data, and open that root with the compatible previous build. The restored data reflects the backup point. Keep the upgraded root available for recovery of later records. [Offline rollback procedure](L20_OFFLINE_UPDATE.md#roll-back), [paired rollback verification and replay](PAIRED_ROLLBACK.md#verify-and-replay).

## Qualification

Use disposable workspaces and synthetic data. Record app and schema versions, the failure point, and the observed workspace, spool and recovery state. Clean-target and hardware evidence remains pending, including physical disk-full and power-loss behavior.

| Case | Expected result | Evidence |
| --- | --- | --- |
| Migration and rollback | Upgrade a populated v3 workspace and open a separate verified rollback copy with L11. | Packaged v4 retained the principal and the v3 backup. L11 rejected v4 and opened the v3 copy. |
| Retention and deletion | Replay and acknowledge records before expiry. Verify isolated cascades, retained rows, and the audit count. | Packaged maintenance deleted one expired session and kept the current session. Fixtures covered rollback and foreign scope. |
| Disk pressure and bounded growth | Enforce the page cap and free-space reserve and preserve previously committed data. | SQLite page-cap and mocked low-space fixtures passed. The runtime returned 507 without admitting the write, and the coverage read remained available. |
| Denied Keychain access and wrong key | Deny access or use the wrong key. Verify that the operation publishes nothing. | The packaged helper rejected a wrong fixture key. A renderer fixture displayed denied access. Real Keychain consent and denied-access checks remain pending. |
| Archive tampering | Modify authenticated bytes or select a source symlink. Verify rejection and preservation of the live workspace. | The bundled codec rejected tampering. Native fixtures rejected a source symlink and refused destination replacement. |
| Staged recovery | Restore a valid archive to a separate root and verify the live database is preserved. | The bundled helper recovered scoped telemetry and preserved the live database bytes, including when the live engine rejected a corrupt workspace. |

## Blueprint requirements beyond this design

*Local persistence, encryption and retention* proposed a 2 GiB workspace quota, a warning at 80%, and a pause at 95% or the OS free-space floor. It proposed 7 days for detailed metadata, 30 days for flow summaries, 90 days for findings, graph snapshots and forecasts with explicit pinning, and 7 days with a 20 MiB cap for redacted logs. Temporary imports would be deleted on completion, failure or cancellation, with abandoned files cleaned at startup. Backups would remain under user-selected retention. Deletion would leave a durable audit without the deleted contents and would remove or invalidate dependent summaries. These are historical proposals. The v4 limits and scoped telemetry deletion audit are recorded in [Retention and storage pressure](#retention-and-storage-pressure). Any application-level database encryption policy still needs qualification of migration, WAL, temporary files and key rotation on each supported target.

*Reliability, backup and crash recovery* calls for an export preview of contents and size, artifact references in the archive, and an atomic registry switch that preserves the old workspace. A restore would rotate local session and producer credentials, recheck authorization before resuming, avoid re-enrolling remote devices, and resolve identity collisions explicitly. Credentials stay outside exported archives. The format must document recovery limits, including whether it requires the original key or supports portable password recovery. Those requirements need their own design or evidence. Qualification still covers restore duration, missing artifacts, insufficient space, incompatible schemas, and interruption at each restore stage. [L19 encrypted recovery cases](L19_RECOVERY.md#encrypted-recovery-and-rollback), [next-launch workspace selection](L19_RECOVERY.md#next-launch-workspace-selection).

## Import a workspace export

On macOS, pause monitoring and open **Recovery → Import workspace export**. Select a closed, standalone legacy DrishtiNet SQLite export of up to 512 MiB from one non-demo organization. Confirm **Import copy** in the native dialog. DrishtiNet validates the selected file and saves a private workspace copy that retains owned assets and links and removes legacy account and producer credentials. The source and current workspace are preserved. The import works while the engine is unavailable.

Refresh the Recovery list, select **Use on next launch** for the imported copy, then quit and reopen DrishtiNet. **Inventory** and **Graph** read the selected copy. A flow CSV belongs in the forecast import, and a `.dnbackup` archive belongs in encrypted recovery.

Broader legacy migration still requires explicit ID mapping, precedence for conflicting or duplicate evidence, and review before switching. PostgreSQL migration requires its own offline transfer format. [L05 migrations and legacy adoption](IMPLEMENTATION_STATUS.md#l05-implementation-on-2026-11-28).
