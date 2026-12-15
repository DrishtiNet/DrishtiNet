# L20 uninstall and local data ownership

## Uninstall on macOS and keep your data

1. If monitoring is active, use **Revoke consent** in the workspace to end the grant. Finish any backup, recovery, or export you want to keep before quitting. [Monitoring controls](L10_NATIVE_MONITOR.md)
2. Choose **Quit DrishtiNet** from the menu bar icon. Quit stops sampling and shuts down the bundled engine and any backup helper. In Activity Monitor, confirm DrishtiNet and its `drishtinet-engine` process have exited before removing the app. [Shutdown source](../frontend/src-tauri/src/main.rs) · [Packaged process names](L09_INTERNAL_INSTALLER.md)
3. In Finder, locate the installed `DrishtiNet.app` in Applications or the folder where you installed it. Move only that bundle to Trash. The bundle contains the app and its engine. [Bundle configuration](../frontend/src-tauri/tauri.conf.json)

## Data that survives bundle removal

The app resolves the current user's application data directory through Tauri and passes its `workspace-data` subdirectory to the engine. For the configured bundle identifier `dev.drishtinet.desktop.spike`, the macOS app data directory is normally `~/Library/Application Support/dev.drishtinet.desktop.spike`. Paths below are relative to the resolved app data directory. [Bundle configuration](../frontend/src-tauri/tauri.conf.json) · [Runtime directory resolution](../frontend/src-tauri/src/main.rs) · [Workspace paths](../backend/app/local_runtime/paths.py)

| Data | Where it remains |
| --- | --- |
| Workspace and committed history | `workspace-data/workspace/state.sqlite3` and any SQLite companion files present alongside it. |
| Pending telemetry | `workspace-data/telemetry-spool-<installation-id>/`. Records still queued after quit remain available for replay with the matching workspace and installation identity. |
| Offline advisory packs | `workspace-data/workspace/intel-packs/` holds the installed pack state, including any rollback pack. Original signed files remain where you stored them. |
| Reports and diagnostics | HTML reports and JSON diagnostics stay at the locations you selected when exporting them. |
| Backups and recovered copies | Automatic pre-upgrade snapshots remain in `workspace-data/workspace/backups/`. Recovered copies remain in `workspace-data/recoveries/<recovery-id>/`. Encrypted `.dnbackup` archives stay at the destinations you selected. |
| Backup key | The macOS user's Keychain retains the generic password item with service `dev.drishtinet.desktop.backup` and account `backup-key`, if created. |

[Telemetry journal](../frontend/src-tauri/src/telemetry_journal.rs) · [Spool storage](../frontend/src-tauri/src/telemetry_spool.rs) · [Pack storage](../backend/app/local_runtime/intel_pack_store.py) · [Export destinations](../frontend/src-tauri/src/native_files.rs) · [Backup and recovery](L12_STORAGE_RECOVERY.md#backup-and-recovery) · [Keychain identity](../frontend/src-tauri/src/backup_keychain.rs)

## Optional cleanup with your explicit approval

1. Decide which data you want to keep and confirm the exact items you want removed. Before uninstalling, pause monitoring, use **Save encrypted backup**, and choose a destination outside the app data directory. Use **Recover workspace copy** with the original Keychain key to verify that the archive restores the expected committed history to a separate copy. Keep any recovered copy you need outside the directory selected for cleanup. If recovery fails, keep the workspace and key while you resolve the failure. [Backup and recovery](L12_STORAGE_RECOVERY.md#backup-and-recovery)
2. The archive contains committed SQLite data at the snapshot point. To retain queued telemetry or records committed after that point, preserve a private copy of the complete `workspace-data` directory while DrishtiNet and the engine are stopped. Keep the spool with its matching workspace. Keep any signed pack envelopes, reports, and diagnostics you need separately. [Recovery and rollback](L19_RECOVERY.md) · [Offline pack recovery](L16_OFFLINE_INTEL_PACK.md)
3. After quitting, open the resolved app data directory in Finder. If you explicitly approved removal of all local DrishtiNet data, move that app data directory to Trash. If you approved a smaller cleanup, move only the selected items. Removing the app data directory removes the active workspace, pending spool, installed pack state, automatic snapshots, and recovered copies stored there. To remove exported files or archives at other locations, select and approve those copies separately. Finder cleanup leaves other copies on external media, in sync locations, or in system backups subject to their own retention. Data can remain recoverable from storage media after Finder cleanup. [Data locations](#data-that-survives-bundle-removal)
4. Keep the original Keychain item as long as any retained `.dnbackup` archive still needs it. If you explicitly approve permanent loss of access to every archive encrypted with that key, open **Keychain Access** in the same macOS account and remove only the generic password item matching both the service and account above. Recovery requires the original key. Reinstalling the app or creating a new backup cannot recover an archive after that key is lost. [Keychain lookup](../frontend/src-tauri/src/backup_keychain.rs) · [Archive recovery](L12_STORAGE_RECOVERY.md#backup-and-recovery)

## Qualification

**Pending.** On each supported clean macOS target, record the exact installer SHA-256 and macOS build. Establish that quit stops the app and engine, Finder removes the installed bundle while preserving local data, a compatible reinstall can use the retained workspace, and an archived backup remains recoverable with its retained Keychain key. Use disposable data for the explicitly approved cleanup case. [L20 distribution qualification](L20_DISTRIBUTION.md#qualification-prerequisites-and-outcomes)
