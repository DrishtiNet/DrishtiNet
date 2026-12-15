//! [INPUT]: Receives explicit text input from the macOS desktop and uses the ready engine.
//! [OUTPUT]: Returns redacted URL observations and declared configuration findings through fixed commands.
//! [POS]: Applies native admission and discards replies from a retired workspace generation.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use serde::{Deserialize, Serialize};
use tauri::State;

use crate::{
    runtime_status::EngineStatus, sidecar_protocol::IntelligencePost,
    workspace_inspection::read_current,
};

#[derive(Deserialize, Serialize)]
pub(crate) struct UrlAnalysis {
    scheme: String,
    canonical_host: String,
    port: Option<u16>,
    ip_version: Option<u8>,
    has_unicode_labels: bool,
    has_punycode_labels: bool,
    has_userinfo: bool,
    reputation: Unavailable,
    destination_reachability: Unavailable,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Unavailable {
    Unavailable,
}

#[derive(Deserialize, Serialize)]
pub(crate) struct ConfigurationAnalysis {
    findings: [ConfigurationFinding; 3],
}

#[derive(Deserialize, Serialize)]
struct ConfigurationFinding {
    code: String,
    status: FindingStatus,
    evidence: String,
    remediation_hint: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum FindingStatus {
    Passed,
    Finding,
    Unknown,
}

#[tauri::command]
pub(crate) async fn desktop_analyze_url(
    state: State<'_, EngineStatus>,
    generation: u64,
    url: String,
) -> Result<UrlAnalysis, String> {
    if url.len() > 4 * 2048 || !matches!(url.chars().count(), 1..=2048) {
        return Err("invalid_analysis_input".into());
    }
    let frame = serde_json::to_vec(&serde_json::json!({ "url": url }))
        .map_err(|_| "invalid_analysis_input")?;
    let engine = state
        .connection()
        .filter(|engine| engine.generation() == generation)
        .ok_or("Local engine is unavailable")?;
    read_current(&state, &engine, move |engine| {
        engine.intelligence_post(IntelligencePost::AnalyzeUrl, &frame)
    })
    .await
}

#[tauri::command]
pub(crate) async fn desktop_analyze_configuration(
    state: State<'_, EngineStatus>,
    generation: u64,
    snapshot: String,
) -> Result<ConfigurationAnalysis, String> {
    if !matches!(snapshot.len(), 1..=4096) {
        return Err("invalid_analysis_input".into());
    }
    let engine = state
        .connection()
        .filter(|engine| engine.generation() == generation)
        .ok_or("Local engine is unavailable")?;
    read_current(&state, &engine, move |engine| {
        engine.intelligence_post(IntelligencePost::AnalyzeConfiguration, snapshot.as_bytes())
    })
    .await
}
