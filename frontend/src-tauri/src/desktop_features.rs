//! [INPUT]: Uses the authenticated engine and fixed operations. Native file grants are macOS-only.
//! [OUTPUT]: Exposes typed inventory and graph reads. Forecast, CSV import, and HTML export are macOS-only.
//! [POS]: Checks engine ownership across each read and serializes only the fields used by the renderer.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::sync::Arc;

use serde::{de::DeserializeOwned, Deserialize, Serialize};
use tauri::State;
#[cfg(target_os = "macos")]
use tauri::{async_runtime::Mutex, WebviewWindow};

#[cfg(target_os = "macos")]
use crate::native_files::{pick_forecast_csv, pick_report_destination, write_report_atomic};
use crate::{
    runtime_status::EngineStatus,
    sidecar_protocol::DesktopOperation,
    sidecar_supervisor::ReadyEngine,
};

#[cfg(target_os = "macos")]
#[derive(Default)]
pub(crate) struct NativeFileActions(pub(crate) Mutex<()>);

#[derive(Deserialize, Serialize)]
pub(crate) struct Inventory {
    assets: Vec<Asset>,
    truncated: bool,
}

#[derive(Deserialize, Serialize)]
struct Asset {
    id: String,
    name: String,
    kind: String,
    zone: Option<String>,
}

#[derive(Deserialize, Serialize)]
pub(crate) struct Graph {
    nodes: Vec<Node>,
    edges: Vec<Edge>,
    truncated: bool,
}

#[derive(Deserialize, Serialize)]
struct Node {
    id: String,
    label: String,
    kind: String,
}

#[derive(Deserialize, Serialize)]
struct Edge {
    source: String,
    target: String,
}

#[cfg(target_os = "macos")]
#[derive(Deserialize, Serialize)]
pub(crate) struct ForecastPreview {
    source: ForecastSource,
    forecast: Forecast,
}

#[cfg(target_os = "macos")]
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum ForecastSource {
    BundledSample,
}

#[cfg(target_os = "macos")]
#[derive(Deserialize, Serialize)]
struct Forecast {
    rollout_steps: Vec<ForecastStep>,
    #[serde(skip_serializing_if = "Option::is_none")]
    model_contract: Option<ForecastModelContract>,
    #[serde(skip_serializing_if = "Option::is_none")]
    input_coverage: Option<ForecastInputCoverage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    evidence_status: Option<ForecastEvidence>,
}

#[cfg(target_os = "macos")]
#[derive(Deserialize, Serialize)]
struct ForecastModelContract {
    schema_version: u32,
    model_id: String,
    artifact_sha256: String,
    feature_schema: String,
    graph_schema: (),
    graph_mode: String,
    graph_reason: String,
    score_semantics: String,
}

#[cfg(target_os = "macos")]
#[derive(Deserialize, Serialize)]
struct ForecastInputCoverage {
    observed_flows: u64,
    flow_windows: u64,
}

#[cfg(target_os = "macos")]
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum ForecastEvidence {
    InsufficientEvidence,
}

#[cfg(target_os = "macos")]
#[derive(Deserialize, Serialize)]
struct ForecastStep {
    step: u32,
    predicted_class: String,
    prediction_confidence: f64,
    threat_score: f64,
}

#[cfg(target_os = "macos")]
#[derive(Deserialize, Serialize)]
pub(crate) struct ImportedForecast {
    source: ImportSource,
    forecast: SavedForecast,
}

#[cfg(target_os = "macos")]
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum ImportSource {
    ImportedCapture,
}

#[cfg(target_os = "macos")]
#[derive(Deserialize, Serialize)]
struct SavedForecast {
    job_id: String,
    #[serde(flatten)]
    forecast: Forecast,
}

#[cfg(target_os = "macos")]
#[derive(Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub(crate) enum ImportOutcome {
    Cancelled,
    Imported(ImportedForecast),
}

#[cfg(target_os = "macos")]
#[derive(Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub(crate) enum ExportOutcome {
    Cancelled,
    Saved,
}

#[cfg(target_os = "macos")]
#[derive(Deserialize)]
struct Report {
    html: String,
}

async fn read<T: DeserializeOwned>(
    state: &EngineStatus,
    operation: DesktopOperation,
) -> Result<T, String> {
    let engine = state.connection().ok_or("Local engine is unavailable")?;
    read_from(state, &engine, operation).await
}

pub(crate) async fn read_from<T: DeserializeOwned>(
    state: &EngineStatus,
    engine: &Arc<ReadyEngine>,
    operation: DesktopOperation,
) -> Result<T, String> {
    ensure_current(state, engine)?;
    let permit = engine.reserve(operation).ok_or("Local engine is busy")?;
    let data = tauri::async_runtime::spawn_blocking(move || permit.request())
        .await
        .map_err(|_| "Local engine read failed")??;
    let data = serde_json::from_value(data).map_err(|_| "Local engine response is invalid")?;
    ensure_current(state, engine)?;
    Ok(data)
}

pub(crate) fn ensure_current(
    state: &EngineStatus,
    engine: &Arc<ReadyEngine>,
) -> Result<(), String> {
    if !state
        .connection()
        .is_some_and(|current| Arc::ptr_eq(&current, engine))
    {
        return Err("Local engine generation changed".into());
    }
    Ok(())
}

#[tauri::command]
pub(crate) async fn desktop_inventory(state: State<'_, EngineStatus>) -> Result<Inventory, String> {
    read(&state, DesktopOperation::Inventory).await
}

#[tauri::command]
pub(crate) async fn desktop_graph(state: State<'_, EngineStatus>) -> Result<Graph, String> {
    read(&state, DesktopOperation::Graph).await
}

#[cfg(target_os = "macos")]
#[tauri::command]
pub(crate) async fn desktop_forecast(
    state: State<'_, EngineStatus>,
) -> Result<ForecastPreview, String> {
    read(&state, DesktopOperation::Forecast).await
}

#[cfg(target_os = "macos")]
#[tauri::command]
pub(crate) async fn desktop_import_forecast(
    window: WebviewWindow,
    state: State<'_, EngineStatus>,
    actions: State<'_, NativeFileActions>,
) -> Result<ImportOutcome, String> {
    let _selection = actions
        .0
        .try_lock()
        .map_err(|_| "Another native file action is active")?;
    let engine = state.connection().ok_or("Local engine is unavailable")?;
    let Some((file, length)) = pick_forecast_csv(&window).await? else {
        return Ok(ImportOutcome::Cancelled);
    };
    ensure_current(&state, &engine)?;
    let active_engine = Arc::clone(&engine);
    let result =
        tauri::async_runtime::spawn_blocking(move || active_engine.import_csv(file, length))
            .await
            .map_err(|_| "Could not import the selected capture")??;
    ensure_current(&state, &engine)?;
    let result =
        serde_json::from_value(result).map_err(|_| "Local forecast response is invalid")?;
    Ok(ImportOutcome::Imported(result))
}

#[cfg(target_os = "macos")]
#[tauri::command]
pub(crate) async fn desktop_export_report(
    window: WebviewWindow,
    state: State<'_, EngineStatus>,
    actions: State<'_, NativeFileActions>,
) -> Result<ExportOutcome, String> {
    let _selection = actions
        .0
        .try_lock()
        .map_err(|_| "Another native file action is active")?;
    let engine = state.connection().ok_or("Local engine is unavailable")?;
    let Some(destination) = pick_report_destination(&window).await? else {
        return Ok(ExportOutcome::Cancelled);
    };
    let report: Report = read_from(&state, &engine, DesktopOperation::Report).await?;
    write_report_atomic(destination, report.html.into_bytes()).await?;
    Ok(ExportOutcome::Saved)
}
