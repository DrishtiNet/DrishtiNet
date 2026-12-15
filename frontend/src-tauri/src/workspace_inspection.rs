//! [INPUT]: Uses the current engine and bounded workspace reads. Native file grants are macOS-only.
//! [OUTPUT]: Exposes sanitized workspace diagnostics. Saved monitoring history and diagnostics export are macOS-only.
//! [POS]: Checks engine generation and projects only the fields allowed out of the workspace broker.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::sync::Arc;

use serde::{de::DeserializeOwned, Deserialize, Serialize};
#[cfg(target_os = "macos")]
use tauri::WebviewWindow;
use tauri::{async_runtime, State};
#[cfg(target_os = "macos")]
use tauri_plugin_dialog::MessageDialogResult;

use crate::{
    desktop_features::ensure_current,
    runtime_status::EngineStatus,
    sidecar_supervisor::ReadyEngine,
};
#[cfg(target_os = "macos")]
use crate::{
    desktop_features::{ExportOutcome, NativeFileActions},
    native_files::{pick_diagnostics_destination, write_report_atomic},
};

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum SavedSessionStatus {
    Active,
    Paused,
    Revoked,
    Unavailable,
    Quit,
    Interrupted,
}

#[cfg(target_os = "macos")]
#[derive(Deserialize, Serialize)]
pub(crate) struct TelemetryHistoryPage {
    source: HistorySource,
    windows: Vec<HistoryInterval>,
    next_cursor: Option<String>,
}

#[cfg(target_os = "macos")]
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum HistorySource {
    InterfaceCounters,
}

#[cfg(target_os = "macos")]
#[derive(Deserialize, Serialize)]
struct HistoryInterval {
    session_id: String,
    seq: String,
    observed_at_ms: u64,
    rx_bytes: String,
    tx_bytes: String,
    rx_packets: String,
    tx_packets: String,
    session_status: SavedSessionStatus,
}

#[derive(Deserialize, Serialize)]
pub(crate) struct WorkspaceDiagnostics {
    profile: DiagnosticsProfile,
    egress: DiagnosticsEgress,
    schema_version: u32,
    database_bytes: u64,
    workspace_limit_bytes: u64,
    retention_days: u32,
    last_committed_interval_at_ms: Option<u64>,
    latest_session_status: Option<SavedSessionStatus>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
enum DiagnosticsProfile {
    DesktopRelease,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum DiagnosticsEgress {
    Offline,
}

pub(crate) async fn read_current<T: DeserializeOwned>(
    state: &EngineStatus,
    engine: &Arc<ReadyEngine>,
    request: impl FnOnce(&ReadyEngine) -> Result<serde_json::Value, String> + Send + 'static,
) -> Result<T, String> {
    ensure_current(state, engine)?;
    let active = Arc::clone(engine);
    let reply = async_runtime::spawn_blocking(move || request(&active))
        .await
        .map_err(|_| "Local engine read failed")??;
    ensure_current(state, engine)?;
    serde_json::from_value(reply).map_err(|_| "Local engine response is invalid".into())
}

#[cfg(target_os = "macos")]
#[tauri::command]
pub(crate) async fn desktop_telemetry_history(
    state: State<'_, EngineStatus>,
    limit: u32,
    after: Option<String>,
) -> Result<TelemetryHistoryPage, String> {
    let engine = state.connection().ok_or("Local engine is unavailable")?;
    read_current(&state, &engine, move |engine| {
        engine.telemetry_history(limit, after.as_deref())
    })
    .await
}

#[tauri::command]
pub(crate) async fn desktop_workspace_diagnostics(
    state: State<'_, EngineStatus>,
) -> Result<WorkspaceDiagnostics, String> {
    let engine = state.connection().ok_or("Local engine is unavailable")?;
    read_current(&state, &engine, ReadyEngine::workspace_diagnostics).await
}

#[cfg(target_os = "macos")]
#[tauri::command]
pub(crate) async fn desktop_export_diagnostics(
    window: WebviewWindow,
    state: State<'_, EngineStatus>,
    actions: State<'_, NativeFileActions>,
) -> Result<ExportOutcome, String> {
    const SAVE: &str = "Choose Destination";
    let _selection = actions
        .0
        .try_lock()
        .map_err(|_| "Another native file action is active")?;
    let engine = state.connection().ok_or("Local engine is unavailable")?;
    let snapshot: WorkspaceDiagnostics =
        read_current(&state, &engine, ReadyEngine::workspace_diagnostics).await?;
    let document =
        serde_json::to_string_pretty(&snapshot).map_err(|_| "Diagnostics could not be prepared")?;
    let (sender, mut receiver) = async_runtime::channel(1);
    crate::native_confirmation::show(&window, "Preview local diagnostics", document.as_str(), SAVE, move |result| {
            let _ = sender
                .try_send(matches!(result, MessageDialogResult::Custom(label) if label == SAVE));
        });
    match receiver.recv().await {
        Some(false) => return Ok(ExportOutcome::Cancelled),
        None => return Err("Diagnostics preview closed unexpectedly".into()),
        Some(true) => {}
    }
    ensure_current(&state, &engine)?;
    let Some(destination) = pick_diagnostics_destination(&window).await? else {
        return Ok(ExportOutcome::Cancelled);
    };
    ensure_current(&state, &engine)?;
    write_report_atomic(destination, document.into_bytes()).await?;
    Ok(ExportOutcome::Saved)
}
