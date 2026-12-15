//! [INPUT]: Reads the primary engine peer registry, monitoring and reference routes.
//! [OUTPUT]: Returns versioned peer status and receipts for confirmed counter and reference approvals.
//! [POS]: Binds counter consent to the credential and reference consent to the exact active period and sequence.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{sync::Arc, time::Duration};

use serde::{Deserialize, Serialize};
use tauri::{async_runtime, State, WebviewWindow};
use tauri_plugin_dialog::MessageDialogResult;

use crate::{
    runtime_status::EngineStatus,
    sidecar_protocol::{request_endpoint_peer_post, EndpointPeerPost, EngineSession},
    sidecar_supervisor::ReadyEngine,
    telemetry_delivery::is_uuid,
};

const INVALID: &str = "invalid_peer_monitoring_reply";
const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;
static REFERENCE_APPROVAL: async_runtime::Mutex<()> = async_runtime::Mutex::const_new(());

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PeerMonitoring {
    endpoint_id: String,
    runtime_generation: u64,
    grant_recorded: bool,
    state: GrantState,
    host_authorized: bool,
    endpoint_authorized: bool,
    os_permission: Permission,
    source_state: Source,
    interval_state: IntervalState,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    first_interval: Option<FirstInterval>,
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    authorization_id: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct FirstInterval {
    sequence: u64,
    start_ms: u64,
    end_ms: u64,
    available_at_ms: u64,
    evidence_id: String,
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum GrantState {
    Unenrolled,
    EnrollmentPending,
    EnrolledNotAuthorized,
    AuthorizationPending,
    Authorized,
    Starting,
    Monitoring,
    Warming,
    Paused,
    Disconnected,
    SourceUnavailable,
    PermissionRevoked,
    DeviceRevoked,
    RuntimeRetired,
    Error,
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Permission {
    Unknown,
    Granted,
    Denied,
    Unavailable,
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Source {
    Unknown,
    Available,
    Unavailable,
    CounterOnly,
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum IntervalState {
    Empty,
    Unlinked,
    Linked,
}

#[derive(Serialize)]
struct ReferenceSelection {
    endpoint_id: String,
    authorization_id: String,
    through_sequence: u64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReferenceReceipt {
    runtime_generation: u64,
    endpoint_id: String,
    authorization_id: String,
    through_sequence: u64,
    admitted: u64,
}

impl ReferenceSelection {
    fn is_valid(&self) -> bool {
        canonical_uuid(&self.endpoint_id)
            && canonical_uuid(&self.authorization_id)
            && (1..=MAX_SAFE_INTEGER).contains(&self.through_sequence)
    }

    fn matches_peer(&self, view: &PeerMonitoring) -> bool {
        view.version == Some(2)
            && view.endpoint_id == self.endpoint_id
            && view.authorization_id.as_deref() == Some(self.authorization_id.as_str())
            && view.interval_state == IntervalState::Linked
            && view
                .first_interval
                .as_ref()
                .is_some_and(|interval| interval.sequence <= self.through_sequence)
    }

    fn verify_period(&self, engine: &ReadyEngine) -> Result<(), String> {
        let view = engine.read_peer_monitoring(&self.endpoint_id, Some(2))?;
        self.matches_peer(&view)
            .then_some(())
            .ok_or_else(|| "reference_authorization_unavailable".into())
    }

    fn receipt(&self, raw: &[u8], generation: u64) -> Result<ReferenceReceipt, String> {
        const INVALID_REFERENCE: &str = "invalid_reference_reply";
        if raw.iter().find(|byte| !byte.is_ascii_whitespace()) != Some(&b'{') {
            return Err(INVALID_REFERENCE.into());
        }
        let receipt: ReferenceReceipt =
            serde_json::from_slice(raw).map_err(|_| INVALID_REFERENCE)?;
        if receipt.runtime_generation != generation
            || receipt.endpoint_id != self.endpoint_id
            || receipt.authorization_id != self.authorization_id
            || receipt.through_sequence != self.through_sequence
            || receipt.admitted > self.through_sequence
        {
            return Err(INVALID_REFERENCE.into());
        }
        Ok(receipt)
    }
}

fn canonical_uuid(value: &str) -> bool {
    is_uuid(value)
        && !value.bytes().any(|byte| byte.is_ascii_uppercase())
        && value.as_bytes()[14] == b'4'
        && matches!(value.as_bytes()[19], b'8' | b'9' | b'a' | b'b')
}

fn endpoint_selector(endpoint_id: &str, version: Option<u8>) -> Result<Vec<u8>, String> {
    if !canonical_uuid(endpoint_id) {
        return Err("invalid_peer_monitoring_endpoint".into());
    }
    let request = match version {
        None => serde_json::json!({ "endpoint_id": endpoint_id }),
        Some(2) => serde_json::json!({ "endpoint_id": endpoint_id, "version": 2 }),
        _ => return Err("invalid_peer_monitoring_version".into()),
    };
    serde_json::to_vec(&request).map_err(|_| "invalid_peer_monitoring_endpoint".into())
}

fn receipt(
    body: &[u8],
    generation: u64,
    endpoint_id: &str,
    version: Option<u8>,
) -> Result<PeerMonitoring, String> {
    if body.iter().find(|byte| !byte.is_ascii_whitespace()) != Some(&b'{') {
        return Err(INVALID.into());
    }
    let view: PeerMonitoring = serde_json::from_slice(body).map_err(|_| INVALID)?;
    if view.endpoint_id != endpoint_id
        || view.runtime_generation != generation
        || view.version != version
    {
        return Err(INVALID.into());
    }
    let both = view.host_authorized && view.endpoint_authorized;
    if !view.grant_recorded || view.state == GrantState::DeviceRevoked {
        if !matches!(
            view.state,
            GrantState::EnrolledNotAuthorized | GrantState::DeviceRevoked
        ) || view.host_authorized
            || view.endpoint_authorized
            || view.os_permission != Permission::Unknown
            || view.source_state != Source::Unknown
        {
            return Err(INVALID.into());
        }
    }
    let valid = match view.state {
        GrantState::Monitoring | GrantState::Warming => {
            both && view.os_permission == Permission::Granted
                && matches!(view.source_state, Source::Available | Source::CounterOnly)
        }
        GrantState::Authorized => both,
        GrantState::AuthorizationPending => view.host_authorized != view.endpoint_authorized,
        GrantState::EnrolledNotAuthorized => !view.host_authorized && !view.endpoint_authorized,
        _ => true,
    };
    if !valid {
        return Err(INVALID.into());
    }
    let collecting = matches!(view.state, GrantState::Monitoring | GrantState::Warming);
    if view
        .authorization_id
        .as_deref()
        .is_some_and(|id| version != Some(2) || !collecting || !canonical_uuid(id))
        || (view.interval_state == IntervalState::Linked) != view.first_interval.is_some()
    {
        return Err(INVALID.into());
    }
    if let Some(interval) = &view.first_interval {
        if view.authorization_id.is_none()
            || interval.sequence == 0
            || interval.sequence > MAX_SAFE_INTEGER
            || interval.start_ms >= interval.end_ms
            || interval.end_ms > interval.available_at_ms
            || interval.available_at_ms > MAX_SAFE_INTEGER
            || interval.evidence_id.len() != 64
            || !interval
                .evidence_id
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(INVALID.into());
        }
    }
    Ok(view)
}

pub(crate) fn read(
    port: u16,
    session: &EngineSession,
    endpoint_id: &str,
    version: Option<u8>,
    timeout: Duration,
) -> Result<PeerMonitoring, String> {
    let selector = endpoint_selector(endpoint_id, version)?;
    let body = request_endpoint_peer_post(
        port,
        session,
        EndpointPeerPost::ReadMonitoring,
        &selector,
        timeout,
    )?;
    receipt(&body, session.generation(), endpoint_id, version)
}

pub(crate) fn approve_host(
    port: u16,
    session: &EngineSession,
    endpoint_id: &str,
    fingerprint: &str,
    timeout: Duration,
) -> Result<PeerMonitoring, String> {
    let payload = serde_json::to_vec(&serde_json::json!({
        "operation": "approve_host", "endpoint_id": endpoint_id, "fingerprint": fingerprint,
    }))
    .map_err(|_| "invalid_peer_monitoring_endpoint")?;
    let body = request_endpoint_peer_post(
        port,
        session,
        EndpointPeerPost::ReadMonitoring,
        &payload,
        timeout,
    )?;
    let view = receipt(&body, session.generation(), endpoint_id, None)?;
    if !view.host_authorized {
        return Err(INVALID.into());
    }
    Ok(view)
}

#[tauri::command]
pub(crate) async fn danie_peer_monitoring(
    state: State<'_, EngineStatus>,
    generation: u64,
    endpoint_id: String,
    version: Option<u8>,
) -> Result<PeerMonitoring, String> {
    let engine = state
        .connection()
        .filter(|engine| engine.generation() == generation && engine.allows_pairing())
        .ok_or("peer_monitoring_workspace_unavailable")?;
    let active = Arc::clone(&engine);
    let reply =
        async_runtime::spawn_blocking(move || active.read_peer_monitoring(&endpoint_id, version))
            .await
            .map_err(|_| "peer_monitoring_read_failed")?;
    state
        .while_current(&engine, || reply)
        .ok_or("peer_monitoring_stale")?
}

#[tauri::command]
pub(crate) async fn danie_peer_approve_host(
    window: WebviewWindow,
    state: State<'_, EngineStatus>,
    generation: u64,
    endpoint_id: String,
) -> Result<Option<PeerMonitoring>, String> {
    if !canonical_uuid(&endpoint_id) {
        return Err("invalid_peer_monitoring_endpoint".into());
    }
    let engine = state
        .connection()
        .filter(|engine| engine.generation() == generation && engine.allows_pairing())
        .ok_or("peer_monitoring_workspace_unavailable")?;
    let selected = endpoint_id.clone();
    let active = Arc::clone(&engine);
    let peer = async_runtime::spawn_blocking(move || {
        active
            .list_pairing_peers()?
            .into_iter()
            .find(|peer| peer.endpoint_id == selected && peer.revoked_at_ms.is_none())
            .ok_or_else(|| String::from("peer_monitoring_peer_unavailable"))
    })
    .await
    .map_err(|_| "peer_monitoring_read_failed")??;
    if state.while_current(&engine, || ()).is_none() {
        return Err("peer_monitoring_stale".into());
    }
    const APPROVE: &str = "Approve counters";
    let (send, mut receive) = async_runtime::channel(1);
    crate::native_confirmation::show(
        &window,
        "Approve endpoint counters",
        format!(
            "Accept aggregate network counters for device {} with credential {}?\n\nThe endpoint must also approve counters. Packet capture requires separate consent.",
            peer.endpoint_id, peer.fingerprint,
        ),
        APPROVE,
        move |result| {
            let _ = send.try_send(matches!(result, MessageDialogResult::Custom(label) if label == APPROVE));
        },
    );
    if receive.recv().await != Some(true) {
        return Ok(None);
    }
    if state.while_current(&engine, || ()).is_none() {
        return Err("peer_monitoring_stale".into());
    }
    let active = Arc::clone(&engine);
    let reply = async_runtime::spawn_blocking(move || {
        active.approve_counter_host(&endpoint_id, &peer.fingerprint)
    })
    .await
    .map_err(|_| "peer_monitoring_approval_failed")?;
    state
        .while_current(&engine, || reply)
        .ok_or("peer_monitoring_stale")?
        .map(Some)
}

#[tauri::command]
pub(crate) async fn danie_reference_approve(
    window: WebviewWindow,
    state: State<'_, EngineStatus>,
    generation: u64,
    endpoint_id: String,
    authorization_id: String,
    through_sequence: u64,
) -> Result<Option<ReferenceReceipt>, String> {
    let selection = Arc::new(ReferenceSelection {
        endpoint_id,
        authorization_id,
        through_sequence,
    });
    if !(1..=MAX_SAFE_INTEGER).contains(&generation) || !selection.is_valid() {
        return Err("invalid_reference_selector".into());
    }
    let engine = state
        .connection()
        .filter(|engine| engine.generation() == generation && engine.allows_pairing())
        .ok_or("reference_workspace_unavailable")?;
    let _slot = REFERENCE_APPROVAL
        .try_lock()
        .map_err(|_| "reference_approval_busy")?;
    let active = Arc::clone(&engine);
    let requested = Arc::clone(&selection);
    async_runtime::spawn_blocking(move || requested.verify_period(&active))
        .await
        .map_err(|_| "reference_approval_failed")??;
    if state.while_current(&engine, || ()).is_none() {
        return Err("stale_generation".into());
    }

    const APPROVE: &str = "Approve reference samples";
    let (send, mut receive) = async_runtime::channel(1);
    let approval_start = tokio::time::Instant::now();
    crate::native_confirmation::show(
        &window,
        "Approve laboratory reference warm-up",
        format!(
            "Use eligible committed counter windows through sequence {} as the endpoint's D-profile laboratory reference?\n\nEndpoint {}\nAuthorization period {}\n\nThis separate learning consent applies to the displayed endpoint, authorization period, and sequence.",
            selection.through_sequence, selection.endpoint_id, selection.authorization_id,
        ),
        APPROVE,
        move |result| {
            let approved = matches!(result, MessageDialogResult::Custom(label) if label == APPROVE);
            let _ = send.try_send(approved);
        },
    );
    let deadline = approval_start + Duration::from_secs(120);
    let response = tokio::time::timeout_at(deadline, receive.recv())
        .await
        .map_err(|_| "reference_approval_expired")?;
    if response != Some(true) {
        return Ok(None);
    }
    if state.while_current(&engine, || ()).is_none() {
        return Err("stale_generation".into());
    }

    let active = Arc::clone(&engine);
    let result = async_runtime::spawn_blocking(move || {
        selection.verify_period(&active)?;
        if tokio::time::Instant::now() >= deadline {
            return Err("reference_approval_expired".into());
        }
        let payload = serde_json::to_vec(&*selection).map_err(|_| "invalid_reference_selector")?;
        let raw = active.peer_telemetry(EndpointPeerPost::ApproveReference, &payload)?;
        selection.receipt(&raw, generation)
    })
    .await
    .map_err(|_| "reference_approval_failed")?;
    state
        .while_current(&engine, || result)
        .ok_or("stale_generation")?
        .map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const PEER: &str = "09264fc2-79ff-4622-bb63-2c3d0d6bbcd5";
    const OTHER: &str = "09264fc2-79ff-4622-bb63-2c3d0d6bbcd6";

    #[test]
    fn only_a_public_peer_selector_can_reach_the_broker() {
        let frame = endpoint_selector(PEER, None).unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&frame).unwrap(),
            json!({"endpoint_id": PEER})
        );
        for invalid in [
            "",
            "authorize_host",
            &PEER.to_uppercase(),
            &PEER.replace("-4622-", "-1622-"),
        ] {
            assert!(endpoint_selector(invalid, None).is_err());
        }
    }

    #[test]
    fn binds_the_reply_to_the_requested_peer_and_generation() {
        let mut view = json!({
            "endpoint_id": PEER, "runtime_generation": 3, "grant_recorded": false,
            "state": "enrolled_not_authorized", "host_authorized": false, "endpoint_authorized": false,
            "os_permission": "unknown", "source_state": "unknown", "interval_state": "empty", "first_interval": null
        });
        let body = view.to_string();
        assert!(receipt(body.as_bytes(), 3, PEER, None).is_ok());
        assert!(receipt(body.as_bytes(), 3, OTHER, None).is_err());
        assert!(receipt(body.as_bytes(), 4, PEER, None).is_err());
        view["interval_state"] = json!("unlinked");
        view["state"] = json!("device_revoked");
        assert!(receipt(view.to_string().as_bytes(), 3, PEER, None).is_ok());
        for (field, value) in [
            ("first_interval", json!({"sequence": 1})),
            ("interval_state", json!("observed")),
            ("state", json!("monitoring")),
            ("endpoint_authorized", json!(true)),
            ("source_state", json!("counter_only")),
            ("private_key", json!("extra")),
        ] {
            let mut bad = view.clone();
            bad[field] = value;
            assert!(receipt(bad.to_string().as_bytes(), 3, PEER, None).is_err());
        }
        view.as_object_mut().unwrap().remove("first_interval");
        assert!(receipt(view.to_string().as_bytes(), 3, PEER, None).is_err());
        assert!(receipt(
            body.replace(
                "\"runtime_generation\":3",
                "\"runtime_generation\":1,\"runtime_generation\":3"
            )
            .as_bytes(),
            3,
            PEER,
            None
        )
        .is_err());
    }

    #[test]
    fn reference_offer_requires_an_active_linked_authorization_period() {
        let mut selection = ReferenceSelection {
            endpoint_id: PEER.into(),
            authorization_id: OTHER.into(),
            through_sequence: 20,
        };
        let wire = json!({
            "endpoint_id": PEER, "runtime_generation": 3, "grant_recorded": true,
            "state": "warming", "host_authorized": true, "endpoint_authorized": true,
            "os_permission": "granted", "source_state": "counter_only", "interval_state": "linked",
            "version": 2, "authorization_id": OTHER,
            "first_interval": {
                "sequence": 20, "start_ms": 10, "end_ms": 20, "available_at_ms": 21,
                "evidence_id": "f".repeat(64),
            },
        });
        let view = receipt(wire.to_string().as_bytes(), 3, PEER, Some(2)).unwrap();
        assert!(selection.is_valid() && selection.matches_peer(&view));
        assert_eq!(
            serde_json::to_value(&selection).unwrap(),
            json!({
                "endpoint_id": PEER, "authorization_id": OTHER, "through_sequence": 20
            })
        );
        selection.through_sequence = 19;
        assert!(!selection.matches_peer(&view));
        selection.through_sequence = 20;
        selection.authorization_id = PEER.into();
        assert!(!selection.matches_peer(&view));
        selection.through_sequence = MAX_SAFE_INTEGER + 1;
        assert!(!selection.is_valid());
    }

    #[test]
    fn reference_reply_must_match_the_approved_scope_and_sequence() {
        let selection = ReferenceSelection {
            endpoint_id: PEER.into(),
            authorization_id: OTHER.into(),
            through_sequence: 20,
        };
        let wire = json!({
            "runtime_generation": 3, "endpoint_id": PEER, "authorization_id": OTHER,
            "through_sequence": 20, "admitted": 0,
        });
        assert!(selection.receipt(wire.to_string().as_bytes(), 3).is_ok());
        for (field, value) in [
            ("runtime_generation", json!(4)),
            ("endpoint_id", json!(OTHER)),
            ("authorization_id", json!(PEER)),
            ("through_sequence", json!(21)),
            ("admitted", json!(21)),
            ("approval", json!(true)),
        ] {
            let mut mismatched = wire.clone();
            mismatched[field] = value;
            assert!(selection
                .receipt(mismatched.to_string().as_bytes(), 3)
                .is_err());
        }
    }

    #[test]
    fn v2_links_only_verified_intervals_for_the_requested_grant() {
        let mut view = json!({
            "endpoint_id": PEER, "runtime_generation": 3, "grant_recorded": true,
            "state": "warming", "host_authorized": true, "endpoint_authorized": true,
            "os_permission": "granted", "source_state": "counter_only", "interval_state": "linked",
            "version": 2, "authorization_id": OTHER,
            "first_interval": {
                "sequence": 1, "start_ms": 10, "end_ms": 20, "available_at_ms": 21,
                "evidence_id": "f".repeat(64)
            }
        });
        assert!(receipt(view.to_string().as_bytes(), 3, PEER, Some(2)).is_ok());
        assert!(receipt(view.to_string().as_bytes(), 3, PEER, None).is_err());
        view["first_interval"]["available_at_ms"] = json!(19);
        assert!(receipt(view.to_string().as_bytes(), 3, PEER, Some(2)).is_err());
    }
}
