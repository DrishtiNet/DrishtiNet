//! [INPUT]: Uses the active primary broker, one owned asset snapshot, npm selectors, and native confirmation.
//! [OUTPUT]: Records one explicitly approved statement, reads its exact receipt, or lists bounded local history.
//! [POS]: Binds operator attestations to the primary session and keeps advisory comparison separate.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{collections::HashSet, sync::Arc, time::Instant};

use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use tauri::{async_runtime, Manager, State, WebviewWindow};
use tauri_plugin_dialog::MessageDialogResult;

use super::{
    asset_package::{canonical_npm_package, canonical_npm_release},
    is_lower_hex_id, read_current, EngineStatus, IntelligencePost, NativeFileActions,
};
use crate::sidecar_supervisor::ReadyEngine;

const INVALID_REQUEST: &str = "invalid_package_observation";
const INVALID_REPLY: &str = "invalid_asset_package_observation_response";
const WORKSPACE_REQUIRED: &str = "package_observation_reauthorization_required";
const STALE_APPROVAL: &str = "stale_package_observation_approval";
const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;
const MAX_TIME_MS: u64 = 8_640_000_000_000_000;
const OFFER_MS: u64 = 120_000;
const PAGE_SIZE: usize = 25;
const CONFIRM_ACTION: &str = "Record Observation";
const ROUTE: IntelligencePost = IntelligencePost::AssetPackageObservations;

struct Selection {
    asset_id: String,
    snapshot_id: String,
    package_name: String,
    version: Option<String>,
    observed_at_ms: Option<u64>,
}

impl Selection {
    fn valid(&self) -> bool {
        valid_asset(&self.asset_id)
            && is_lower_hex_id(&self.snapshot_id, 64)
            && canonical_npm_package(&self.package_name)
            && self.version.as_deref().is_none_or(canonical_npm_release)
            && self.observed_at_ms.is_none_or(|time| time <= MAX_TIME_MS)
    }
}

struct Ticket {
    approval_id: String,
    proposal_digest: String,
}

impl Ticket {
    fn valid(&self) -> bool {
        is_lower_hex_id(&self.approval_id, 32) && is_lower_hex_id(&self.proposal_digest, 64)
    }

    fn fields(&self, operation: &str) -> Value {
        json!({
            "operation": operation,
            "approval_id": self.approval_id,
            "proposal_digest": self.proposal_digest,
        })
    }
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Source {
    OperatorAttested,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Ecosystem {
    Npm,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Offer {
    approval_id: String,
    proposal_digest: String,
    asset_id: String,
    snapshot_id: String,
    #[serde(rename = "source")]
    _source: Source,
    #[serde(rename = "ecosystem")]
    _ecosystem: Ecosystem,
    package_name: String,
    #[serde(deserialize_with = "required_nullable")]
    version: Option<String>,
    #[serde(deserialize_with = "required_nullable")]
    observed_at_ms: Option<u64>,
    reviewed_at_ms: u64,
    expires_at_ms: u64,
    runtime_generation: u64,
}

impl Offer {
    fn ticket(&self) -> Ticket {
        Ticket {
            approval_id: self.approval_id.clone(),
            proposal_digest: self.proposal_digest.clone(),
        }
    }

    fn matches(&self, selection: &Selection, generation: u64) -> bool {
        self.runtime_generation == generation
            && self.asset_id == selection.asset_id
            && self.snapshot_id == selection.snapshot_id
            && self.package_name == selection.package_name
            && self.version == selection.version
            && self.observed_at_ms == selection.observed_at_ms
            && self.ticket().valid()
            && self.expires_at_ms <= MAX_TIME_MS
            && self.reviewed_at_ms.checked_add(OFFER_MS) == Some(self.expires_at_ms)
            && self
                .observed_at_ms
                .is_none_or(|time| time <= self.reviewed_at_ms)
    }

    fn current(&self, started: Instant, now_ms: u64) -> bool {
        self.reviewed_at_ms <= now_ms
            && now_ms < self.expires_at_ms
            && started.elapsed().as_millis() < u128::from(OFFER_MS)
    }

    fn confirmation(&self) -> String {
        let version = self.version.as_deref().unwrap_or("Unknown");
        let observed = self
            .observed_at_ms
            .map_or_else(|| "Unknown".into(), utc_label);
        format!(
            "Save this operator-attested package observation to the local primary workspace.\n\n\
             Asset: {}\nSnapshot: {}\nnpm package: {}\nVersion: {}\nObserved at: {}",
            self.asset_id, self.snapshot_id, self.package_name, version, observed
        )
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AssetPackageObservation {
    approval_id: String,
    proposal_digest: String,
    asset_id: String,
    snapshot_id: String,
    source: Source,
    ecosystem: Ecosystem,
    package_name: String,
    #[serde(deserialize_with = "required_nullable")]
    version: Option<String>,
    #[serde(deserialize_with = "required_nullable")]
    observed_at_ms: Option<u64>,
    reviewed_at_ms: u64,
    saved_at_ms: u64,
    committed_runtime_generation: u64,
}

impl AssetPackageObservation {
    fn valid(&self) -> bool {
        is_lower_hex_id(&self.approval_id, 32)
            && is_lower_hex_id(&self.proposal_digest, 64)
            && valid_asset(&self.asset_id)
            && is_lower_hex_id(&self.snapshot_id, 64)
            && canonical_npm_package(&self.package_name)
            && self.version.as_deref().is_none_or(canonical_npm_release)
            && self
                .observed_at_ms
                .is_none_or(|time| time <= self.reviewed_at_ms)
            && valid_generation(self.committed_runtime_generation)
            && self.reviewed_at_ms <= MAX_TIME_MS - OFFER_MS
            && (self.reviewed_at_ms..self.reviewed_at_ms + OFFER_MS).contains(&self.saved_at_ms)
    }

    fn matches_ticket(&self, ticket: &Ticket) -> bool {
        self.approval_id == ticket.approval_id && self.proposal_digest == ticket.proposal_digest
    }

    fn matches_offer(&self, offer: &Offer, ticket: &Ticket) -> bool {
        self.valid()
            && self.matches_ticket(ticket)
            && self.committed_runtime_generation == offer.runtime_generation
            && self.asset_id == offer.asset_id
            && self.snapshot_id == offer.snapshot_id
            && self.package_name == offer.package_name
            && self.version == offer.version
            && self.observed_at_ms == offer.observed_at_ms
            && self.reviewed_at_ms == offer.reviewed_at_ms
    }
}

#[derive(Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub(crate) enum RecordOutcome {
    Recorded {
        record: AssetPackageObservation,
    },
    Cancelled,
    Uncertain {
        approval_id: String,
        proposal_digest: String,
    },
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Receipt {
    runtime_generation: u64,
    #[serde(deserialize_with = "required_nullable")]
    record: Option<AssetPackageObservation>,
}

impl Receipt {
    fn matches(&self, generation: u64, ticket: &Ticket) -> bool {
        self.runtime_generation == generation
            && self
                .record
                .as_ref()
                .is_none_or(|row| row.valid() && row.matches_ticket(ticket))
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct History {
    runtime_generation: u64,
    asset_id: String,
    cutoff_ms: (),
    items: Vec<AssetPackageObservation>,
    #[serde(deserialize_with = "required_nullable")]
    next: Option<String>,
}

impl History {
    fn matches(&self, generation: u64, asset_id: &str, before: Option<i64>) -> bool {
        let mut ids = HashSet::with_capacity(self.items.len().min(PAGE_SIZE));
        self.runtime_generation == generation
            && self.asset_id == asset_id
            && self.items.len() <= PAGE_SIZE
            && self.next.as_deref().is_none_or(|next| {
                self.items.len() == PAGE_SIZE
                    && cursor(next).is_some_and(|value| before.is_none_or(|before| value < before))
            })
            && self.items.iter().all(|row| {
                row.asset_id == asset_id && row.valid() && ids.insert(row.approval_id.as_str())
            })
    }
}

fn required_nullable<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    value: D,
) -> Result<Option<T>, D::Error> {
    Option::<T>::deserialize(value)
}

fn valid_asset(asset_id: &str) -> bool {
    matches!(asset_id.chars().count(), 1..=128) && !asset_id.chars().any(char::is_control)
}

fn valid_generation(generation: u64) -> bool {
    (1..=MAX_SAFE_INTEGER).contains(&generation)
}

fn cursor(value: &str) -> Option<i64> {
    value
        .parse::<i64>()
        .ok()
        .filter(|number| *number > 0 && number.to_string() == value)
}

fn utc_label(ms: u64) -> String {
    time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(ms) * 1_000_000)
        .ok()
        .and_then(|stamp| {
            stamp
                .format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .map_or_else(|| format!("{ms} UTC epoch milliseconds"), |stamp| stamp)
}

fn utc_now_ms() -> u64 {
    u64::try_from(time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000)
        .unwrap_or(u64::MAX)
}

fn primary(
    window: &WebviewWindow,
    state: &EngineStatus,
    generation: u64,
) -> Result<Arc<ReadyEngine>, String> {
    if !valid_generation(generation) {
        return Err(INVALID_REQUEST.into());
    }
    state
        .connection()
        .filter(|engine| {
            window.label() == "main" && engine.generation() == generation && engine.allows_pairing()
        })
        .ok_or_else(|| WORKSPACE_REQUIRED.into())
}

fn still_primary(state: &EngineStatus, engine: &Arc<ReadyEngine>) -> Result<(), String> {
    super::ensure_current(state, engine).map_err(|_| WORKSPACE_REQUIRED.into())
}

fn frame(fields: Value) -> Result<Vec<u8>, String> {
    serde_json::to_vec(&fields).map_err(|_| INVALID_REQUEST.into())
}

async fn read<T: DeserializeOwned>(
    state: &EngineStatus,
    engine: &Arc<ReadyEngine>,
    fields: Value,
) -> Result<T, String> {
    let frame = frame(fields)?;
    let result = read_current(state, engine, move |engine| {
        engine.intelligence_post(ROUTE, &frame)
    })
    .await;
    still_primary(state, engine)?;
    result.map_err(|error| {
        if error == "Local engine response is invalid" {
            INVALID_REPLY.into()
        } else {
            error
        }
    })
}

#[tauri::command]
pub(crate) async fn desktop_record_asset_package_observation(
    window: WebviewWindow,
    generation: u64,
    asset_id: String,
    snapshot_id: String,
    package_name: String,
    version: Option<String>,
    observed_at_ms: Option<u64>,
) -> Result<RecordOutcome, String> {
    let selection = Selection {
        asset_id,
        snapshot_id,
        package_name,
        version,
        observed_at_ms,
    };
    if !selection.valid() {
        return Err(INVALID_REQUEST.into());
    }
    // Keep dialog ownership with the native callback if the renderer stops awaiting the command.
    async_runtime::spawn(async move { record(&window, generation, selection).await })
        .await
        .map_err(|_| WORKSPACE_REQUIRED)?
}

async fn record(
    window: &WebviewWindow,
    generation: u64,
    selection: Selection,
) -> Result<RecordOutcome, String> {
    let state = window.state::<EngineStatus>();
    let engine = primary(window, &state, generation)?;
    let actions = window.state::<NativeFileActions>();
    let _reservation = actions
        .0
        .try_lock()
        .map_err(|_| "package_observation_confirmation_busy")?;
    let started = Instant::now();
    let offer: Offer = read(
        &state,
        &engine,
        json!({
            "operation": "prepare",
            "asset_id": selection.asset_id,
            "snapshot_id": selection.snapshot_id,
            "package_name": selection.package_name,
            "version": selection.version,
            "observed_at_ms": selection.observed_at_ms,
        }),
    )
    .await?;
    if !offer.matches(&selection, generation) {
        return Err(INVALID_REPLY.into());
    }
    if !offer.current(started, utc_now_ms()) {
        return Err(STALE_APPROVAL.into());
    }
    still_primary(&state, &engine)?;
    let (sender, mut receiver) = async_runtime::channel(1);
    crate::native_confirmation::show(
        window,
        "Record package observation?",
        offer.confirmation(),
        CONFIRM_ACTION,
        move |result| {
            let approved =
                matches!(result, MessageDialogResult::Custom(label) if label == CONFIRM_ACTION);
            let _ = sender.try_send(approved);
        },
    );
    if receiver.recv().await != Some(true) {
        return Ok(RecordOutcome::Cancelled);
    }

    still_primary(&state, &engine)?;
    let app = window.app_handle().clone();
    let active = Arc::clone(&engine);
    let ticket = offer.ticket();
    let frame = frame(ticket.fields("commit"))?;
    let expires_at_ms = offer.expires_at_ms;
    let reply = async_runtime::spawn_blocking(move || {
        app.state::<EngineStatus>().while_current(&active, || {
            if utc_now_ms() >= expires_at_ms
                || started.elapsed().as_millis() >= u128::from(OFFER_MS)
            {
                return Err(STALE_APPROVAL.into());
            }
            active.intelligence_post(ROUTE, &frame)
        })
    })
    .await;
    still_primary(&state, &engine)?;
    match reply {
        Ok(Some(result)) => commit_outcome(result, &offer, ticket),
        Ok(None) => Err(WORKSPACE_REQUIRED.into()),
        Err(_) => Ok(uncertain(ticket)),
    }
}

fn commit_outcome(
    response: Result<Value, String>,
    offer: &Offer,
    ticket: Ticket,
) -> Result<RecordOutcome, String> {
    match response {
        Ok(value) => {
            if let Ok(record) = serde_json::from_value::<AssetPackageObservation>(value) {
                if record.matches_offer(offer, &ticket) {
                    return Ok(RecordOutcome::Recorded { record });
                }
            }
            Ok(uncertain(ticket))
        }
        Err(code)
            if matches!(
                code.as_str(),
                INVALID_REQUEST
                    | WORKSPACE_REQUIRED
                    | STALE_APPROVAL
                    | "asset_not_in_snapshot"
                    | "stale_snapshot"
                    | "package_observation_pending_limit"
                    | "package_observation_limit"
            ) =>
        {
            Err(code)
        }
        Err(_) => Ok(uncertain(ticket)),
    }
}

fn uncertain(ticket: Ticket) -> RecordOutcome {
    RecordOutcome::Uncertain {
        approval_id: ticket.approval_id,
        proposal_digest: ticket.proposal_digest,
    }
}

#[tauri::command]
pub(crate) async fn desktop_list_asset_package_observations(
    window: WebviewWindow,
    state: State<'_, EngineStatus>,
    generation: u64,
    asset_id: String,
    before: Option<String>,
) -> Result<History, String> {
    let bound = before
        .as_deref()
        .map(|value| cursor(value).ok_or(INVALID_REQUEST))
        .transpose()?;
    if !valid_asset(&asset_id) {
        return Err(INVALID_REQUEST.into());
    }
    let engine = primary(&window, &state, generation)?;
    let reply: History = read(
        &state,
        &engine,
        json!({"operation": "list", "asset_id": asset_id, "cutoff_ms": null, "before": before}),
    )
    .await?;
    if !reply.matches(generation, &asset_id, bound) {
        return Err(INVALID_REPLY.into());
    }
    Ok(reply)
}

#[tauri::command]
pub(crate) async fn desktop_check_asset_package_observation(
    window: WebviewWindow,
    state: State<'_, EngineStatus>,
    generation: u64,
    approval_id: String,
    proposal_digest: String,
) -> Result<Receipt, String> {
    let ticket = Ticket {
        approval_id,
        proposal_digest,
    };
    if !ticket.valid() {
        return Err(INVALID_REQUEST.into());
    }
    let engine = primary(&window, &state, generation)?;
    let reply: Receipt = read(&state, &engine, ticket.fields("receipt")).await?;
    if !reply.matches(generation, &ticket) {
        return Err(INVALID_REPLY.into());
    }
    Ok(reply)
}

#[cfg(test)]
#[path = "desktop_intelligence_asset_observations_tests.rs"]
mod tests;
