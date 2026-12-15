//! [INPUT]: Reads the incident, evidence and review routes through the authenticated primary engine.
//! [OUTPUT]: Provides two incident page versions, incident detail, scoped evidence and native review receipts.
//! [POS]: Validates producer fields and binds each accepted operation to the ready macOS engine.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::sync::Arc;

use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use tauri::{async_runtime, State, WebviewWindow};
use tauri_plugin_dialog::MessageDialogResult;

use crate::{
    runtime_status::EngineStatus, sidecar_protocol::IncidentRead, sidecar_supervisor::ReadyEngine,
    telemetry_delivery::is_uuid,
};

const MAX_ROWS: u32 = 100;
const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;
const MAX_JS_DATE: u64 = 8_640_000_000_000_000;
const INVALID_REPLY: &str = "invalid_incident_reply";
const INVALID_SELECTOR: &str = "invalid_incident_selector";

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Status {
    Open,
    Acknowledged,
    Dismissed,
    Legitimate,
    Resolved,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Calibration {
    LabOnly,
    NotClaimed,
}

#[derive(Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Outbox {
    Pending,
    Attempted,
    Delivered,
    Denied,
    Unavailable,
    Suppressed,
    Unknown,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Kind {
    SecurityAnomaly,
    CoverageWarning,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct IncidentSummary {
    incident_id: String,
    device_id: String,
    kind: Kind,
    reason: String,
    status: Status,
    calibration_claim: Calibration,
    confirmed_attack: bool,
    opened_at_ms: u64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct BrokerPage {
    incidents: Vec<IncidentSummary>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    next: Option<String>,
}

#[derive(Serialize)]
pub(crate) struct LegacyIncidentPage {
    runtime_generation: u64,
    incidents: Vec<IncidentSummary>,
    has_more: bool,
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct IncidentCursor {
    after: String,
    snapshot_rowid: u64,
    runtime_generation: u64,
}

impl IncidentCursor {
    fn valid_for(&self, generation: u64) -> bool {
        canonical_id(&self.after, b'5')
            && (1..=MAX_SAFE_INTEGER).contains(&self.snapshot_rowid)
            && self.runtime_generation == generation
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PageCount {
    value: u64,
    complete: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SnapshotIncidentPage {
    version: u8,
    runtime_generation: u64,
    incidents: Vec<IncidentSummary>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    next: Option<IncidentCursor>,
    count: PageCount,
}

#[derive(Serialize)]
#[serde(untagged)]
pub(crate) enum IncidentPage {
    Legacy(LegacyIncidentPage),
    Snapshot(SnapshotIncidentPage),
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Detail {
    incident_id: String,
    device_id: String,
    status: Status,
    calibration_claim: Calibration,
    evidence_ref: String,
    policy_revision: String,
    model_profile: String,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    notification_state: Option<Outbox>,
    delivered: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Evidence {
    incident_id: String,
    evidence_ref: String,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    observation: Option<Observation>,
}

#[derive(Serialize)]
pub(crate) struct IncidentEvidence {
    runtime_generation: u64,
    #[serde(flatten)]
    evidence: Evidence,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Observation {
    source_kind: String,
    coverage: String,
    start_ms: u64,
    end_ms: u64,
    available_at_ms: u64,
}

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ReviewAction {
    Acknowledge,
    Dismiss,
    Legitimate,
    Resolve,
}

impl ReviewAction {
    fn label(self) -> &'static str {
        match self {
            Self::Acknowledge => "Acknowledge",
            Self::Dismiss => "Dismiss",
            Self::Legitimate => "Mark legitimate",
            Self::Resolve => "Resolve",
        }
    }

    fn status(self) -> &'static str {
        match self {
            Self::Acknowledge => "acknowledged",
            Self::Dismiss => "dismissed",
            Self::Legitimate => "legitimate",
            Self::Resolve => "resolved",
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReviewReceipt {
    incident_id: String,
    action: ReviewAction,
    status: String,
    feedback_id: String,
    applied_to_model: bool,
}

#[derive(Serialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub(crate) enum ReviewResult {
    Committed {
        runtime_generation: u64,
        receipt: ReviewReceipt,
    },
    Uncertain {
        runtime_generation: u64,
        feedback_id: String,
    },
    Cancelled {
        runtime_generation: u64,
    },
}

#[derive(Serialize)]
pub(crate) struct IncidentDetail {
    runtime_generation: u64,
    #[serde(flatten)]
    detail: Detail,
}

fn canonical_id(value: &str, version: u8) -> bool {
    is_uuid(value)
        && !value.bytes().any(|byte| byte.is_ascii_uppercase())
        && value.as_bytes()[14] == version
        && matches!(value.as_bytes()[19], b'8' | b'9' | b'a' | b'b')
}

fn identifier(value: &str, max: usize, punctuation: &[u8]) -> bool {
    (1..=max).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || punctuation.contains(&byte))
}

fn decode<T: DeserializeOwned + Serialize>(body: &[u8]) -> Result<T, String> {
    // Serde also accepts positional structs and object-form enums. Only the producer's JSON shape is valid.
    let receipt: T = serde_json::from_slice(body).map_err(|_| INVALID_REPLY)?;
    let wire: Value = serde_json::from_slice(body).map_err(|_| INVALID_REPLY)?;
    if serde_json::to_value(&receipt).map_err(|_| INVALID_REPLY)? != wire {
        return Err(INVALID_REPLY.into());
    }
    Ok(receipt)
}

fn validate_page_rows(
    rows: &[IncidentSummary],
    limit: u32,
    after: Option<&str>,
) -> Result<(), String> {
    if rows.len() > limit as usize {
        return Err(INVALID_REPLY.into());
    }
    for row in rows {
        let reason_valid = match row.kind {
            Kind::SecurityAnomaly => {
                matches!(row.reason.as_str(), "lab_k_of_n" | "repeated_candidate")
            }
            Kind::CoverageWarning => matches!(row.reason.as_str(), "gap" | "insufficient_evidence"),
        };
        if !canonical_id(&row.incident_id, b'5')
            || !canonical_id(&row.device_id, b'4')
            || after.is_some_and(|cursor| row.incident_id.as_str() <= cursor)
            || !reason_valid
            || row.confirmed_attack
            || row.opened_at_ms > MAX_JS_DATE
        {
            return Err(INVALID_REPLY.into());
        }
    }
    if rows
        .windows(2)
        .any(|rows| rows[0].incident_id >= rows[1].incident_id)
    {
        return Err(INVALID_REPLY.into());
    }
    Ok(())
}

fn page_receipt(
    body: &[u8],
    generation: u64,
    limit: u32,
    after: Option<&str>,
) -> Result<LegacyIncidentPage, String> {
    let page: BrokerPage = decode(body)?;
    validate_page_rows(&page.incidents, limit, after)?;
    if let Some(next) = &page.next {
        if !canonical_id(next, b'5')
            || page.incidents.len() != limit as usize
            || !page
                .incidents
                .last()
                .is_some_and(|row| &row.incident_id == next)
        {
            return Err(INVALID_REPLY.into());
        }
    }
    Ok(LegacyIncidentPage {
        runtime_generation: generation,
        incidents: page.incidents,
        has_more: page.next.is_some(),
    })
}

fn snapshot_page_receipt(
    body: &[u8],
    generation: u64,
    limit: u32,
    cursor: Option<&IncidentCursor>,
) -> Result<SnapshotIncidentPage, String> {
    let page: SnapshotIncidentPage = decode(body)?;
    validate_page_rows(
        &page.incidents,
        limit,
        cursor.map(|cursor| cursor.after.as_str()),
    )?;
    if page.version != 2
        || page.runtime_generation != generation
        || !page.count.complete
        || page.count.value < page.incidents.len() as u64
        || page.count.value > MAX_SAFE_INTEGER
    {
        return Err(INVALID_REPLY.into());
    }
    if let Some(next) = &page.next {
        if !next.valid_for(generation)
            || page.incidents.len() != limit as usize
            || page.count.value <= u64::from(limit)
            || !page
                .incidents
                .last()
                .is_some_and(|row| row.incident_id == next.after)
            || cursor.is_some_and(|previous| previous.snapshot_rowid != next.snapshot_rowid)
        {
            return Err(INVALID_REPLY.into());
        }
    }
    Ok(page)
}

fn detail_receipt(body: &[u8], generation: u64, selected: &str) -> Result<IncidentDetail, String> {
    let detail: Detail = decode(body)?;
    if detail.incident_id != selected
        || !canonical_id(&detail.device_id, b'4')
        || !identifier(&detail.evidence_ref, 200, b"._:|=+-")
        || !identifier(&detail.policy_revision, 64, b"._:-")
        || !matches!(
            detail.model_profile.as_str(),
            "d_only_lab_fixture" | "d_only_shadow" | "d_only_calibrated"
        )
        || detail.delivered != (detail.notification_state == Some(Outbox::Delivered))
    {
        return Err(INVALID_REPLY.into());
    }
    Ok(IncidentDetail {
        runtime_generation: generation,
        detail,
    })
}

async fn read_current<T: Send + 'static>(
    state: State<'_, EngineStatus>,
    generation: u64,
    read: impl FnOnce(&ReadyEngine) -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    if !(1..=MAX_SAFE_INTEGER).contains(&generation) {
        return Err(INVALID_SELECTOR.into());
    }
    let engine = state
        .connection()
        .filter(|engine| engine.allows_pairing())
        .ok_or("incident_workspace_unavailable")?;
    if engine.generation() != generation {
        return Err("stale_generation".into());
    }
    let active = Arc::clone(&engine);
    let reply = async_runtime::spawn_blocking(move || read(&active))
        .await
        .map_err(|_| "incident_read_failed")?;
    state
        .while_current(&engine, || reply)
        .ok_or("stale_generation")?
}

#[tauri::command]
pub(crate) async fn danie_list_incidents(
    state: State<'_, EngineStatus>,
    generation: u64,
    limit: u32,
    before: Option<String>,
    version: Option<u8>,
    cursor: Option<IncidentCursor>,
) -> Result<IncidentPage, String> {
    if !(1..=MAX_ROWS).contains(&limit) {
        return Err(INVALID_SELECTOR.into());
    }
    match version {
        None if cursor.is_none() && before.as_deref().is_none_or(|id| canonical_id(id, b'5')) => {
            read_current(state, generation, move |engine| {
                let selector = json!({ "limit": limit, "before": before }).to_string();
                let body = engine.read_incidents(IncidentRead::List, selector.as_bytes())?;
                page_receipt(&body, generation, limit, before.as_deref()).map(IncidentPage::Legacy)
            })
            .await
        }
        Some(2)
            if before.is_none()
                && cursor
                    .as_ref()
                    .is_none_or(|cursor| cursor.valid_for(generation)) =>
        {
            read_current(state, generation, move |engine| {
                let selector =
                    json!({ "version": 2, "limit": limit, "cursor": cursor }).to_string();
                let body = engine.read_incidents(IncidentRead::List, selector.as_bytes())?;
                snapshot_page_receipt(&body, generation, limit, cursor.as_ref())
                    .map(IncidentPage::Snapshot)
            })
            .await
        }
        _ => Err(INVALID_SELECTOR.into()),
    }
}

#[tauri::command]
pub(crate) async fn danie_incident_detail(
    state: State<'_, EngineStatus>,
    generation: u64,
    incident_id: String,
) -> Result<IncidentDetail, String> {
    if !canonical_id(&incident_id, b'5') {
        return Err(INVALID_SELECTOR.into());
    }
    read_current(state, generation, move |engine| {
        let selector = serde_json::to_vec(&json!({ "incident_id": incident_id }))
            .map_err(|_| INVALID_SELECTOR)?;
        let body = engine.read_incidents(IncidentRead::Detail, &selector)?;
        detail_receipt(&body, engine.generation(), &incident_id)
    })
    .await
}

#[tauri::command]
pub(crate) async fn danie_incident_evidence(
    state: State<'_, EngineStatus>,
    generation: u64,
    incident_id: String,
    evidence_ref: String,
) -> Result<IncidentEvidence, String> {
    if !canonical_id(&incident_id, b'5') || !identifier(&evidence_ref, 200, b"._:|=+-") {
        return Err(INVALID_SELECTOR.into());
    }
    read_current(state, generation, move |engine| {
        let payload =
            json!({ "incident_id": incident_id, "evidence_ref": evidence_ref }).to_string();
        let body = engine.read_incidents(IncidentRead::Detail, payload.as_bytes())?;
        let receipt: Evidence = decode(&body)?;
        if receipt.incident_id != incident_id
            || receipt.evidence_ref != evidence_ref
            || receipt.observation.as_ref().is_some_and(|row| {
                row.source_kind != "endpoint_counter_v1"
                    || row.coverage != "observed_complete"
                    || row.start_ms >= row.end_ms
                    || row.end_ms > row.available_at_ms
                    || row.available_at_ms > MAX_SAFE_INTEGER
            })
        {
            return Err(INVALID_REPLY.into());
        }
        Ok(IncidentEvidence {
            runtime_generation: generation,
            evidence: receipt,
        })
    })
    .await
}

fn review_request(
    engine: &ReadyEngine,
    operation: &str,
    incident_id: &str,
    action: ReviewAction,
    feedback_id: &str,
) -> Result<ReviewReceipt, String> {
    let payload = json!({
        "operation": operation, "incident_id": incident_id, "action": action, "feedback_id": feedback_id,
    }).to_string();
    let body = engine.read_incidents(IncidentRead::Review, payload.as_bytes())?;
    review_receipt(&body, incident_id, action, feedback_id)
}

fn review_receipt(
    body: &[u8],
    incident_id: &str,
    action: ReviewAction,
    feedback_id: &str,
) -> Result<ReviewReceipt, String> {
    let receipt: ReviewReceipt = decode(body)?;
    if receipt.incident_id != incident_id
        || receipt.feedback_id != feedback_id
        || receipt.action != action
        || receipt.status != action.status()
        || receipt.applied_to_model
    {
        return Err(INVALID_REPLY.into());
    }
    Ok(receipt)
}

#[tauri::command]
pub(crate) async fn danie_incident_review(
    window: WebviewWindow,
    state: State<'_, EngineStatus>,
    generation: u64,
    incident_id: String,
    action: ReviewAction,
    feedback_id: Option<String>,
) -> Result<ReviewResult, String> {
    if !(1..=MAX_SAFE_INTEGER).contains(&generation)
        || !canonical_id(&incident_id, b'5')
        || feedback_id
            .as_deref()
            .is_some_and(|id| !canonical_id(id, b'4'))
    {
        return Err(INVALID_SELECTOR.into());
    }
    if let Some(feedback_id) = feedback_id {
        return read_current(state, generation, move |engine| {
            review_request(engine, "receipt", &incident_id, action, &feedback_id).map(|receipt| {
                ReviewResult::Committed {
                    runtime_generation: generation,
                    receipt,
                }
            })
        })
        .await;
    }
    let selected = incident_id.clone();
    let engine = state
        .connection()
        .filter(|engine| engine.generation() == generation && engine.allows_pairing())
        .ok_or("incident_workspace_unavailable")?;
    let active = Arc::clone(&engine);
    let detail = async_runtime::spawn_blocking(move || {
        let request = json!({ "incident_id": selected }).to_string();
        let value = active.read_incidents(IncidentRead::Detail, request.as_bytes())?;
        detail_receipt(&value, active.generation(), &selected)
    })
    .await
    .map_err(|_| "incident_read_failed")??;
    if state.while_current(&engine, || ()).is_none() {
        return Err("stale_generation".into());
    }
    let feedback_id =
        crate::telemetry_journal::random_uuid().map_err(|_| "review_identity_unavailable")?;
    let label = action.label();
    let (send, mut receive) = async_runtime::channel(1);
    crate::native_confirmation::show(
        &window,
        "Review recorded incident",
        format!(
            "{label} incident {} for device {}?",
            detail.detail.incident_id, detail.detail.device_id
        ),
        label,
        move |result| {
            let approved = matches!(result, MessageDialogResult::Custom(value) if value == label);
            let _ = send.try_send(approved);
        },
    );
    if receive.recv().await != Some(true) {
        return Ok(ReviewResult::Cancelled {
            runtime_generation: generation,
        });
    }
    if state.while_current(&engine, || ()).is_none() {
        return Err("stale_generation".into());
    }
    let token = feedback_id.clone();
    let active = Arc::clone(&engine);
    let result = async_runtime::spawn_blocking(move || {
        review_request(&active, "commit", &incident_id, action, &token)
            .or_else(|_| review_request(&active, "receipt", &incident_id, action, &token))
    })
    .await;
    match result {
        Ok(Ok(receipt)) if state.while_current(&engine, || ()).is_some() => {
            Ok(ReviewResult::Committed {
                runtime_generation: generation,
                receipt,
            })
        }
        _ => Ok(ReviewResult::Uncertain {
            runtime_generation: generation,
            feedback_id,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const INCIDENT: &str = "92d85051-c7cf-55f9-92ec-8f08a88d63fb";
    const OTHER: &str = "92d85051-c7cf-55f9-92ec-8f08a88d63fc";
    const DEVICE: &str = "553d8ba6-10d8-45a1-9bc9-50b78c52abe1";

    fn summary() -> Value {
        json!({
            "incident_id": INCIDENT, "device_id": DEVICE, "kind": "security_anomaly",
            "reason": "lab_k_of_n", "status": "open", "calibration_claim": "lab_only",
            "confirmed_attack": false, "opened_at_ms": 6
        })
    }

    #[test]
    fn full_page_uses_the_extra_row_signal() {
        for (next, has_more) in [(Some(INCIDENT), true), (None, false)] {
            let raw = json!({"incidents": [summary()], "next": next}).to_string();
            let page = page_receipt(raw.as_bytes(), 7, 1, None).unwrap();
            assert_eq!(
                serde_json::to_value(page).unwrap(),
                json!({
                    "runtime_generation": 7, "incidents": [summary()], "has_more": has_more
                })
            );
        }
    }

    #[test]
    fn legacy_order_matches_the_strict_renderer_parser() {
        let mut second = summary();
        second["incident_id"] = json!(OTHER);
        let raw = json!({"incidents": [summary(), second], "next": null}).to_string();
        assert!(page_receipt(raw.as_bytes(), 7, 2, None).is_ok());
        assert!(page_receipt(raw.as_bytes(), 7, 2, Some(INCIDENT)).is_err());
    }

    #[test]
    fn versioned_page_carries_the_original_snapshot_and_complete_count() {
        const PREVIOUS: &str = "92d85051-c7cf-55f9-92ec-8f08a88d63fa";
        let cursor = IncidentCursor {
            after: PREVIOUS.into(),
            snapshot_rowid: 25,
            runtime_generation: 7,
        };
        let mut wire = json!({
            "version": 2, "runtime_generation": 7, "incidents": [summary()],
            "next": {"after": INCIDENT, "snapshot_rowid": 25, "runtime_generation": 7},
            "count": {"value": 3, "complete": true}
        });
        assert!(snapshot_page_receipt(wire.to_string().as_bytes(), 7, 1, Some(&cursor)).is_ok());
        wire["next"]["snapshot_rowid"] = json!(26);
        assert!(snapshot_page_receipt(wire.to_string().as_bytes(), 7, 1, Some(&cursor)).is_err());
        wire["next"]["snapshot_rowid"] = json!(25);
        wire["count"]["complete"] = json!(false);
        assert!(snapshot_page_receipt(wire.to_string().as_bytes(), 7, 1, Some(&cursor)).is_err());
        wire["count"]["complete"] = json!(true);
        wire["next"]["runtime_generation"] = json!(8);
        assert!(snapshot_page_receipt(wire.to_string().as_bytes(), 7, 1, Some(&cursor)).is_err());
    }

    #[test]
    fn review_receipt_is_bound_to_incident_action_and_native_feedback_id() {
        let mut wire = json!({
            "incident_id": INCIDENT, "action": "dismiss", "status": "dismissed",
            "feedback_id": DEVICE, "applied_to_model": false
        });
        let correct = wire.to_string();
        assert!(
            review_receipt(correct.as_bytes(), INCIDENT, ReviewAction::Dismiss, DEVICE).is_ok()
        );
        assert!(review_receipt(correct.as_bytes(), OTHER, ReviewAction::Dismiss, DEVICE).is_err());
        assert!(
            review_receipt(correct.as_bytes(), INCIDENT, ReviewAction::Resolve, DEVICE).is_err()
        );
        assert!(
            review_receipt(correct.as_bytes(), INCIDENT, ReviewAction::Dismiss, OTHER).is_err()
        );
        wire["applied_to_model"] = json!(true);
        assert!(review_receipt(
            wire.to_string().as_bytes(),
            INCIDENT,
            ReviewAction::Dismiss,
            DEVICE
        )
        .is_err());
    }

    #[test]
    fn invalid_broker_pages_do_not_reach_the_renderer() {
        let mut wrong_shape = summary();
        wrong_shape["status"] = json!({"open": null});
        let mut extra = summary();
        extra["raw_evidence"] = json!("unexpected");
        for (wire, limit) in [
            (json!({"incidents": []}), 1),
            (json!({"incidents": [summary()], "next": OTHER}), 1),
            (json!({"incidents": [summary()], "next": OTHER}), 2),
            (
                json!({"incidents": [summary(), summary()], "next": null}),
                2,
            ),
            (json!({"incidents": [wrong_shape], "next": null}), 1),
            (json!({"incidents": [extra], "next": null}), 1),
            (json!([[], null]), 1),
        ] {
            assert!(page_receipt(wire.to_string().as_bytes(), 7, limit, None).is_err());
        }
    }

    #[test]
    fn detail_requires_the_selected_incident_and_an_explicit_outbox_result() {
        let mut wire = json!({
            "incident_id": INCIDENT, "device_id": DEVICE, "status": "resolved",
            "calibration_claim": "lab_only", "evidence_ref": "committed:6",
            "policy_revision": "fixture-k-of-n-v1", "model_profile": "d_only_lab_fixture",
            "notification_state": null, "delivered": false
        });
        let raw = serde_json::to_vec(&wire).unwrap();
        assert!(detail_receipt(&raw, 7, OTHER).is_err());
        let detail = serde_json::to_value(detail_receipt(&raw, 7, INCIDENT).unwrap()).unwrap();
        assert_eq!(detail["runtime_generation"], 7);
        assert_eq!(detail["notification_state"], Value::Null);
        wire["delivered"] = json!(true);
        assert!(detail_receipt(wire.to_string().as_bytes(), 7, INCIDENT).is_err());
        wire["notification_state"] = json!("delivered");
        assert!(detail_receipt(wire.to_string().as_bytes(), 7, INCIDENT).is_ok());
        wire.as_object_mut().unwrap().remove("notification_state");
        wire["delivered"] = json!(false);
        assert!(detail_receipt(wire.to_string().as_bytes(), 7, INCIDENT).is_err());
    }
}
