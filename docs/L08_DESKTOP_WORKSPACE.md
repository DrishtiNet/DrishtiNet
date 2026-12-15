# L08 desktop workspace

L09 adds native flow CSV import, redacted HTML reports, and tray controls. [Internal installer](L09_INTERNAL_INSTALLER.md).

Open the Apple Silicon `DrishtiNet.app` bundle. Its engine creates the private SQLite workspace on first launch. When the status reads **Local workspace ready**, select **Open local workspace**. The app works offline without an account. The renderer stores the welcome flag and local appearance and sidebar preferences. [Native build procedure](L06_NATIVE_SPIKE.md#local-build-procedure).

- **Overview** opens first on macOS. It shows enrollment records, local counter status, recent committed byte deltas and workspace activity. **Add device** opens the invitation chooser after a successful empty registry read. Windows opens **Inventory**.
- **DANIE Intelligence** shows the served artifact, peer-scoped prediction and governed training. **Diagnostics** shows workspace retention and engine egress. **AI settings** configures optional providers. The notification shortcut opens the persisted incident inbox. **Evidence** opens stored findings for investigation. **Security Copilot** uses an explicit evidence read for local explanations.
- **Inventory** shows up to 200 stored assets with their name, kind, and zone. An empty database produces an empty inventory. The view reports when the engine limits the result.
- **Graph** diagrams stored nodes and directed connections and lets you search or select the returned records. The engine lists connected assets first, followed by isolated assets regardless of online status. It returns up to 200 nodes and 1,000 connections with both endpoints present. A fresh workspace reports no stored topology. On macOS, bring stored topology into Graph with **Recovery → Import workspace export**, or recover an encrypted backup that contains it. [Import a workspace export](L12_STORAGE_RECOVERY.md#import-a-workspace-export)
- **Devices** opens native invitation-file pairing and shows when the invitation expires. After host confirmation it opens the committed peer. Search by endpoint ID or fingerprint and expand a peer to read its recorded approvals, source and counter status. **Monitor this Mac** opens the separate local interface consent workflow. **Monitoring** includes saved interval history and the window-scoped flow explorer.
- **Files and backups** opens flow CSV import, redacted HTML export and encrypted backups. After import, return to this view to review the forecast in the same engine session. [Native import and export](L09_INTERNAL_INSTALLER.md)

The local window can call `runtime_status`, `desktop_inventory`, `desktop_graph`, and `desktop_forecast` without arguments. Rust owns the port, credential, and engine generation. It allows one in-flight request per feature and rejects replies from a replaced engine. FastAPI checks the broker before routing. Inventory and graph take a read-only snapshot of the leased database and derive organization scope from the local principal. The forecast route validates against the same prediction schema as the browser preview. The WebView uses local assets and Tauri IPC. [Native commands](../frontend/src-tauri/src/desktop_features.rs), [engine routes](../backend/app/local_runtime/desktop_routes.py).

A model failure leaves the workspace available and reports the failed capture forecast. The developer browser uses its existing transport and account flow.

## Rollback

Quit L08 before relaunching the complete L07 application bundle. Keep the workspace data directory. L08 uses schema version 2 without a new migration. [Broker rollback procedure](L07_BROKER_BOUNDARY.md#rollback).
