//! [INPUT]: Uses the ready engine, fixed intelligence requests, and native pack grants.
//! [OUTPUT]: Exposes typed pack, asset evidence, DANIE prediction, reviews, observations, and topology replay.
//! [POS]: Keeps native grants and approved statements bound to the active workspace.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tauri::{async_runtime, State, WebviewWindow};
use tauri_plugin_dialog::MessageDialogResult;

use crate::{
    counterfactual_state::CounterfactualState,
    counterfactual_types::{
        is_lower_hex_id, AdvisoryReviewPage, AdvisoryReviewPreparation, AdvisoryReviewRecord,
        AdvisoryReviewRequest, CounterfactualBrokerRequest, CounterfactualCancelRequest,
        CounterfactualPreviewResponse, CounterfactualRequest,
    },
    desktop_features::{ensure_current, read_from, NativeFileActions},
    evidence_graph_types::{
        AssetDetail, EvidenceGraphResponse, TopologyCheckpoint, TopologyCheckpointList,
        TopologyCheckpointMetadata,
    },
    intel_pack_files::pick_intel_pack_source,
    runtime_status::EngineStatus,
    sidecar_protocol::{DesktopOperation, IntelligencePost},
    workspace_inspection::read_current,
};

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum PackFreshness {
    Missing,
    Fresh,
    Stale,
    Unavailable,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct IntelStatus {
    status: PackFreshness,
    pack_id: Option<String>,
    revision: Option<String>,
    created_at: Option<String>,
    expires_at: Option<String>,
    signing_key_id: Option<String>,
    advisory_count: Option<u32>,
    rollback_available: bool,
    trust_configured: bool,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct PackAction {
    status: PackActionStatus,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum PackActionStatus {
    Cancelled,
    Imported,
    RolledBack,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub(crate) enum CatalogResult {
    VersionUnknown {
        advisories: Vec<Advisory>,
        truncated: bool,
    },
    NoExactMatch,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct Advisory {
    cve_id: String,
    summary: String,
}

#[tauri::command]
pub(crate) async fn desktop_intel_status(
    state: State<'_, EngineStatus>,
) -> Result<IntelStatus, String> {
    let engine = state.connection().ok_or("Local engine is unavailable")?;
    read_from(&state, &engine, DesktopOperation::IntelStatus).await
}

#[derive(Deserialize, Serialize)]
pub(crate) struct PredictionStatus {
    schema: String,
    active_profile: String,
    runtime_profile: String,
    graph_mode: String,
    laboratory: bool,
    gnn_active: bool,
    checkpoint_loaded: bool,
}

#[tauri::command]
pub(crate) async fn desktop_prediction_status(
    state: State<'_, EngineStatus>,
    generation: u64,
) -> Result<PredictionStatus, String> {
    let engine = state.connection()
        .filter(|engine| engine.generation() == generation && engine.allows_pairing())
        .ok_or("prediction_workspace_unavailable")?;
    let result: PredictionStatus = read_current(&state, &engine, |active| {
        active.intelligence_post(IntelligencePost::PredictionStatus, b"{}")
    }).await?;
    if result.schema != "danie-prediction-status-v1"
        || [&result.active_profile, &result.runtime_profile, &result.graph_mode].iter().any(|name|
            name.is_empty() || name.len() > 64 || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'))
    {
        return Err("invalid_prediction_status".into());
    }
    Ok(result)
}

#[derive(Deserialize, Serialize)]
pub(crate) struct CounterShadow {
    schema: String,
    profile: String,
    endpoint_id: String,
    calibration_claim: String,
    confirmed_attack: bool,
    records: Vec<CounterShadowRecord>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum CounterShadowState {
    PendingTarget,
    EligibleShadow,
    Expired,
    Abstain,
}

#[derive(Deserialize, Serialize)]
struct CounterShadowRecord {
    forecast_id: String,
    target_id: Option<String>,
    state: CounterShadowState,
    forecast: CounterForecast,
    evaluation: Option<CounterEvaluation>,
}

#[derive(Deserialize, Serialize)]
struct CounterForecast {
    model_digest: String,
    prior_id: String,
    target_start_ms: u64,
    target_end_ms: u64,
}

#[derive(Deserialize, Serialize)]
struct CounterEvaluation {
    score: f64,
}

#[tauri::command]
pub(crate) async fn desktop_counter_shadow(
    state: State<'_, EngineStatus>, generation: u64, endpoint_id: String,
) -> Result<CounterShadow, String> {
    if !crate::telemetry_delivery::is_uuid(&endpoint_id) {
        return Err("invalid_prediction_endpoint".into());
    }
    let engine = state.connection()
        .filter(|engine| engine.generation() == generation && engine.allows_pairing())
        .ok_or("prediction_workspace_unavailable")?;
    let frame = serde_json::to_vec(&serde_json::json!({
        "operation": "counter_shadow", "endpoint_id": endpoint_id,
    })).map_err(|_| "invalid_prediction_endpoint")?;
    let result: CounterShadow = read_current(&state, &engine, move |active| {
        active.intelligence_post(IntelligencePost::PredictionStatus, &frame)
    }).await?;
    if result.schema != "danie-prediction-shadow-v1" || result.profile != "P"
        || result.endpoint_id != endpoint_id || result.calibration_claim != "uncalibrated_shadow"
        || result.confirmed_attack || result.records.len() > 4
        || result.records.iter().any(|record| {
            let matched = matches!(record.state, CounterShadowState::EligibleShadow);
            let forecast = &record.forecast;
            !is_lower_hex_id(&record.forecast_id, 64) || !is_lower_hex_id(&forecast.model_digest, 64)
                || !is_lower_hex_id(&forecast.prior_id, 64)
                || forecast.target_end_ms > 253_402_300_799_999
                || forecast.target_end_ms.checked_sub(forecast.target_start_ms) != Some(2000)
                || record.target_id.as_ref().is_some_and(|id| !is_lower_hex_id(id, 64) || *id == forecast.prior_id)
                || matched != record.target_id.is_some() || matched != record.evaluation.is_some()
                || record.evaluation.as_ref().is_some_and(|e| !(0.0..=1.0).contains(&e.score))
        })
    {
        return Err("invalid_counter_shadow".into());
    }
    Ok(result)
}

#[tauri::command]
pub(crate) async fn desktop_intel_catalog(
    state: State<'_, EngineStatus>,
    product: String,
) -> Result<CatalogResult, String> {
    let engine = state.connection().ok_or("Local engine is unavailable")?;
    let active = Arc::clone(&engine);
    let result = async_runtime::spawn_blocking(move || active.intel_catalog(&product))
        .await
        .map_err(|_| "Advisory lookup failed")??;
    ensure_current(&state, &engine)?;
    serde_json::from_value(result).map_err(|_| "Advisory response is invalid".into())
}

#[tauri::command]
pub(crate) async fn desktop_intel_import(
    window: WebviewWindow,
    state: State<'_, EngineStatus>,
    actions: State<'_, NativeFileActions>,
) -> Result<PackAction, String> {
    let _selection = actions
        .0
        .try_lock()
        .map_err(|_| "Another native file action is active")?;
    let engine = state.connection().ok_or("Local engine is unavailable")?;
    let status: IntelStatus = read_from(&state, &engine, DesktopOperation::IntelStatus).await?;
    if !status.trust_configured {
        return Err("Advisory pack trust is unconfigured".into());
    }
    let Some(source) = pick_intel_pack_source(&window).await? else {
        return Ok(PackAction {
            status: PackActionStatus::Cancelled,
        });
    };
    ensure_current(&state, &engine)?;
    let active = Arc::clone(&engine);
    let result = async_runtime::spawn_blocking(move || {
        let (reader, length) = source.into_parts();
        active.import_intel_pack(reader, length)
    })
    .await
    .map_err(|_| "Advisory pack import failed")??;
    ensure_current(&state, &engine)?;
    serde_json::from_value(result).map_err(|_| "Advisory pack response is invalid".into())
}

#[tauri::command]
pub(crate) async fn desktop_intel_rollback(
    window: WebviewWindow,
    state: State<'_, EngineStatus>,
    actions: State<'_, NativeFileActions>,
) -> Result<PackAction, String> {
    let _selection = actions
        .0
        .try_lock()
        .map_err(|_| "Another native file action is active")?;
    let engine = state.connection().ok_or("Local engine is unavailable")?;
    let status: IntelStatus = read_from(&state, &engine, DesktopOperation::IntelStatus).await?;
    if !status.rollback_available {
        return Err("No prior advisory pack is available".into());
    }
    let (sender, mut receiver) = async_runtime::channel(1);
    crate::native_confirmation::show(
        &window,
        "Restore advisory pack",
        "Restore the previous verified advisory pack for this workspace?",
        "Restore pack",
        move |result| {
            let approved =
                matches!(result, MessageDialogResult::Custom(label) if label == "Restore pack");
            let _ = sender.try_send(approved);
        },
    );
    if receiver.recv().await != Some(true) {
        return Ok(PackAction {
            status: PackActionStatus::Cancelled,
        });
    }
    ensure_current(&state, &engine)?;
    let active = Arc::clone(&engine);
    let result = async_runtime::spawn_blocking(move || {
        active.intelligence_post(IntelligencePost::RollbackPack, &[])
    })
    .await
    .map_err(|_| "Advisory pack rollback failed")??;
    ensure_current(&state, &engine)?;
    serde_json::from_value(result).map_err(|_| "Advisory pack response is invalid".into())
}

#[tauri::command]
pub(crate) async fn desktop_evidence_graph(
    state: State<'_, EngineStatus>,
) -> Result<EvidenceGraphResponse, String> {
    let engine = state.connection().ok_or("Local engine is unavailable")?;
    read_from(&state, &engine, DesktopOperation::EvidenceGraph).await
}

#[tauri::command]
pub(crate) async fn desktop_asset_detail(
    state: State<'_, EngineStatus>,
    generation: u64,
    asset_id: String,
    snapshot_id: String,
) -> Result<AssetDetail, String> {
    if !is_lower_hex_id(&snapshot_id, 64) || !matches!(asset_id.chars().count(), 1..=128) {
        return Err("invalid_asset_detail_request".into());
    }
    let engine = state
        .connection()
        .filter(|engine| engine.generation() == generation)
        .ok_or("Local engine is unavailable")?;
    let frame = serde_json::to_vec(&serde_json::json!({
        "asset_id": asset_id,
        "snapshot_id": snapshot_id,
    }))
    .map_err(|_| "invalid_asset_detail_request")?;
    let detail: AssetDetail = read_current(&state, &engine, move |engine| {
        engine.intelligence_post(IntelligencePost::ReadAssetDetail, &frame)
    })
    .await?;
    if !detail.matches_selection(&asset_id, &snapshot_id) {
        return Err("Local engine response is invalid".into());
    }
    Ok(detail)
}

#[path = "desktop_intelligence_package.rs"]
pub(crate) mod asset_package;

#[path = "desktop_intelligence_asset_observations.rs"]
pub(crate) mod asset_observations;

#[tauri::command]
pub(crate) async fn desktop_counterfactual_preview(
    state: State<'_, EngineStatus>,
    simulations: State<'_, CounterfactualState>,
    request: CounterfactualRequest,
) -> Result<CounterfactualPreviewResponse, String> {
    let engine = state.connection().ok_or("Local engine is unavailable")?;
    let run = simulations.admit(engine.generation())?;
    let frame = CounterfactualBrokerRequest {
        schema_version: request.schema_version,
        run_id: run.id().into(),
        snapshot_id: request.snapshot_id,
        operation: request.operation,
        target_id: request.target_id,
    };
    let active = Arc::clone(&engine);
    let token = Arc::clone(&run);
    let expected = (
        frame.snapshot_id.clone(),
        frame.operation,
        frame.target_id.clone(),
    );
    let result = async_runtime::spawn_blocking(move || {
        if token.is_cancelled() {
            return Err("simulation_cancelled".into());
        }
        let payload = serde_json::to_vec(&frame).map_err(|_| "Simulation request is invalid")?;
        active.intelligence_post(IntelligencePost::Preview, &payload)
    })
    .await;
    if !simulations.finalize(&run) {
        return Err("simulation_cancelled".into());
    }
    ensure_current(&state, &engine)?;
    let response: CounterfactualPreviewResponse =
        serde_json::from_value(result.map_err(|_| "Simulation request failed")??)
            .map_err(|_| "Simulation response is invalid")?;
    if (
        response.snapshot_id.as_str(),
        response.operation,
        response.target_id.as_str(),
    ) != (expected.0.as_str(), expected.1, expected.2.as_str())
        || !response.valid_manual_scope()
    {
        return Err("Simulation response is invalid".into());
    }
    Ok(response)
}

#[tauri::command]
pub(crate) async fn desktop_counterfactual_cancel(
    state: State<'_, EngineStatus>,
    simulations: State<'_, CounterfactualState>,
) -> Result<(), String> {
    let engine = state.connection().ok_or("Local engine is unavailable")?;
    let Some(run_id) = simulations.cancel(engine.generation()) else {
        return Ok(());
    };
    let payload = serde_json::to_vec(&CounterfactualCancelRequest { run_id })
        .map_err(|_| "Simulation cancel request is invalid")?;
    async_runtime::spawn_blocking(move || {
        engine.intelligence_post(IntelligencePost::Cancel, &payload)
    })
    .await
    .map_err(|_| "Simulation cancellation request failed")??;
    Ok(())
}

#[tauri::command]
pub(crate) async fn desktop_save_advisory_review(
    window: WebviewWindow,
    state: State<'_, EngineStatus>,
    actions: State<'_, NativeFileActions>,
    generation: u64,
    request: AdvisoryReviewRequest,
    receipt_only: Option<bool>,
) -> Result<AdvisoryReviewRecord, String> {
    let engine = state
        .connection()
        .filter(|engine| engine.generation() == generation)
        .ok_or("stale_generation")?;
    if receipt_only == Some(true) {
        let frame = serde_json::to_vec(&request).map_err(|_| "Review request is invalid")?;
        let record: AdvisoryReviewRecord = read_current(&state, &engine, move |engine| {
            engine.intelligence_post(IntelligencePost::SaveAdvisoryReview, &frame)
        })
        .await?;
        if !record.matches_request(&request) {
            return Err("Review response is invalid".into());
        }
        return Ok(record);
    }
    let frame = serde_json::to_vec(&serde_json::json!({
        "operation": "prepare", "proposal_id": request.proposal_id, "decision": request.decision,
    }))
    .map_err(|_| "Review request is invalid")?;
    let prepared: AdvisoryReviewPreparation = read_current(&state, &engine, move |engine| {
        engine.intelligence_post(IntelligencePost::SaveAdvisoryReview, &frame)
    })
    .await?;
    let binding = match prepared {
        AdvisoryReviewPreparation::Committed { record } if record.matches_request(&request) => {
            return Ok(record)
        }
        AdvisoryReviewPreparation::Pending { binding } if binding.matches_request(&request) => {
            binding
        }
        AdvisoryReviewPreparation::Conflict => return Err("conflicting_review".into()),
        _ => return Err("Review response is invalid".into()),
    };

    let _reservation = actions
        .0
        .try_lock()
        .map_err(|_| "review_confirmation_busy")?;
    let action = request.decision.label();
    let (sender, mut receiver) = async_runtime::channel(1);
    crate::native_confirmation::show(
        &window,
        "Record advisory decision",
        binding.confirmation(),
        action,
        move |result| {
            let approved = matches!(result, MessageDialogResult::Custom(label) if label == action);
            let _ = sender.try_send(approved);
        },
    );
    if receiver.recv().await != Some(true) {
        return Err("review_cancelled".into());
    }
    let frame = serde_json::to_vec(&serde_json::json!({
        "proposal_id": request.proposal_id, "decision": request.decision,
        "evidence_digest": binding.evidence_digest,
    }))
    .map_err(|_| "Review request is invalid")?;
    let saved: AdvisoryReviewRecord = read_current(&state, &engine, move |engine| {
        engine.intelligence_post(IntelligencePost::SaveAdvisoryReview, &frame)
    })
    .await?;
    if !saved.matches_binding(&binding) {
        return Err("Review response is invalid".into());
    }
    Ok(saved)
}

#[tauri::command]
pub(crate) async fn desktop_advisory_review_history(
    state: State<'_, EngineStatus>,
    generation: u64,
    after: Option<String>,
) -> Result<AdvisoryReviewPage, String> {
    if after
        .as_ref()
        .is_some_and(|cursor| !is_lower_hex_id(cursor, 32))
    {
        return Err("Review history cursor is invalid".into());
    }
    let frame = serde_json::to_vec(&serde_json::json!({"after": after}))
        .map_err(|_| "Review history request is invalid")?;
    request_intelligence(
        &state,
        generation,
        IntelligencePost::AdvisoryReviewHistory,
        frame,
    )
    .await
}

#[tauri::command]
pub(crate) async fn desktop_save_topology_checkpoint(
    state: State<'_, EngineStatus>,
    generation: u64,
    snapshot_id: String,
) -> Result<TopologyCheckpointMetadata, String> {
    let saved: TopologyCheckpointMetadata = request_intelligence(
        &state,
        generation,
        IntelligencePost::SaveTopologyCheckpoint,
        checkpoint_frame(&snapshot_id, false)?,
    )
    .await?;
    if saved.snapshot_id != snapshot_id {
        return Err("checkpoint_unavailable".into());
    }
    Ok(saved)
}

#[tauri::command]
pub(crate) async fn desktop_list_topology_checkpoints(
    state: State<'_, EngineStatus>,
    generation: u64,
) -> Result<TopologyCheckpointList, String> {
    let history: TopologyCheckpointList = request_intelligence(
        &state,
        generation,
        IntelligencePost::ListTopologyCheckpoints,
        b"{}".to_vec(),
    )
    .await?;
    if history.records.len() > 32
        || history
            .records
            .iter()
            .any(|record| !is_lower_hex_id(&record.snapshot_id, 64))
    {
        return Err("checkpoint_unavailable".into());
    }
    Ok(history)
}

#[tauri::command]
pub(crate) async fn desktop_read_topology_checkpoint(
    state: State<'_, EngineStatus>,
    generation: u64,
    snapshot_id: String,
    replay: Option<bool>,
) -> Result<CheckpointRead, String> {
    let replay = replay.unwrap_or(false);
    let frame = checkpoint_frame(&snapshot_id, replay)?;
    if replay {
        let result: CheckpointReplay = request_intelligence(
            &state,
            generation,
            IntelligencePost::ReadTopologyCheckpoint,
            frame,
        )
        .await?;
        if !result.matches_checkpoint(&snapshot_id) {
            return Err("checkpoint_unavailable".into());
        }
        return Ok(CheckpointRead::Replay(result));
    }
    let saved: TopologyCheckpoint = request_intelligence(
        &state,
        generation,
        IntelligencePost::ReadTopologyCheckpoint,
        frame,
    )
    .await?;
    if saved.metadata.snapshot_id != snapshot_id || saved.graph.snapshot_id != snapshot_id {
        return Err("checkpoint_unavailable".into());
    }
    Ok(CheckpointRead::Saved(saved))
}

#[derive(Serialize)]
#[serde(untagged)]
pub(crate) enum CheckpointRead {
    Saved(TopologyCheckpoint),
    Replay(CheckpointReplay),
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CheckpointReplay {
    metadata: TopologyCheckpointMetadata,
    reachability: CheckpointReachability,
    financial: CheckpointFinancial,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CheckpointReachability {
    paths: Vec<CheckpointPath>,
    truncated: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CheckpointPath {
    source_id: String,
    target_id: String,
    asset_ids: Vec<String>,
}

impl CheckpointPath {
    fn valid(&self) -> bool {
        (2..=7).contains(&self.asset_ids.len())
            && self.asset_ids.first() == Some(&self.source_id)
            && self.asset_ids.last() == Some(&self.target_id)
            && self.asset_ids.iter().enumerate().all(|(index, asset_id)| {
                (1..=128).contains(&asset_id.chars().count())
                    && !asset_id.chars().any(char::is_control)
                    && !self.asset_ids[..index].contains(asset_id)
            })
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CheckpointFinancial {
    currency: String,
    loss_fraction_bps: u16,
    quantified_targets: usize,
    unvalued_targets: usize,
    exposure_cents: Option<String>,
}

impl CheckpointReplay {
    fn matches_checkpoint(&self, snapshot_id: &str) -> bool {
        let paths = &self.reachability.paths;
        let financial = &self.financial;
        if self.metadata.snapshot_id != snapshot_id
            || self.metadata.saved_at_ms > 8_640_000_000_000_000
            || paths.len() > 50
            || !paths.iter().all(CheckpointPath::valid)
            || !paths.windows(2).all(|pair| {
                (&pair[0].source_id, &pair[0].target_id) < (&pair[1].source_id, &pair[1].target_id)
            })
            || financial.currency != "USD"
            || financial.loss_fraction_bps != 10_000
        {
            return false;
        }
        let targets: std::collections::HashSet<_> =
            paths.iter().map(|path| &path.target_id).collect();
        financial
            .quantified_targets
            .checked_add(financial.unvalued_targets)
            == Some(targets.len())
            && match (financial.quantified_targets, &financial.exposure_cents) {
                (0, None) => true,
                (0, Some(_)) | (_, None) => false,
                (_, Some(cents)) => {
                    cents.len() <= 22
                        && cents
                            .parse::<u128>()
                            .is_ok_and(|value| value.to_string() == *cents)
                }
            }
    }
}

fn checkpoint_frame(snapshot_id: &str, replay: bool) -> Result<Vec<u8>, String> {
    if !is_lower_hex_id(snapshot_id, 64) {
        return Err("invalid_snapshot_id".into());
    }
    let frame = if replay {
        serde_json::json!({"snapshot_id": snapshot_id, "replay": true})
    } else {
        serde_json::json!({"snapshot_id": snapshot_id})
    };
    serde_json::to_vec(&frame).map_err(|_| "invalid_snapshot_id".into())
}

async fn request_intelligence<T: serde::de::DeserializeOwned>(
    state: &EngineStatus,
    generation: u64,
    operation: IntelligencePost,
    frame: Vec<u8>,
) -> Result<T, String> {
    let engine = state.connection().ok_or("Local engine is unavailable")?;
    if engine.generation() != generation {
        return Err("stale_generation".into());
    }
    let active = Arc::clone(&engine);
    let value = async_runtime::spawn_blocking(move || active.intelligence_post(operation, &frame))
        .await
        .map_err(|_| "Local intelligence request failed")??;
    ensure_current(state, &engine)?;
    serde_json::from_value(value).map_err(|_| "Local intelligence response is invalid".into())
}

#[cfg(test)]
#[path = "desktop_intelligence_checkpoint_tests.rs"]
mod checkpoint_tests;
