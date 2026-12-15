//! [INPUT]: The ready primary workspace and its broker-projected enrolled fleet.
//! [OUTPUT]: Validated per-source observation coverage with separately scoped current host phases.
//! [POS]: Exposes a fixed read-only native command without granting or changing collection.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use tauri::{State, WebviewWindow};

use crate::{
    counterfactual_types::is_lower_hex_id,
    desktop_endpoint_telemetry::{EndpointTelemetry, PeerMode},
    desktop_pairing::current_engine,
    endpoint_counter_wire::uuid_bytes,
    endpoint_telemetry::Phase,
    runtime_status::EngineStatus,
    sidecar_protocol::EndpointPeerPost,
    workspace_inspection::read_current,
};

const MAX_PEERS: usize = 256;
const MAX_SAFE: u64 = (1 << 53) - 1;

#[derive(Clone, Copy, Deserialize, Serialize, Eq, PartialEq, Ord, PartialOrd)]
#[serde(rename_all = "snake_case")]
enum SourceState {
    Enrolled,
    AwaitingConsent,
    AwaitingObservation,
    Monitoring,
    Partial,
    Stale,
    Paused,
    Disconnected,
    PermissionDenied,
    Expired,
    Revoked,
    Unavailable,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Latest {
    evidence_id: String,
    source_session_id: String,
    policy_revision: String,
    #[serde(serialize_with = "serialize_sequence")]
    sequence: u64,
    start_ms: u64,
    end_ms: u64,
    available_at_ms: u64,
    coverage: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Source {
    state: SourceState,
    authorization_id: Option<String>,
    lease_expires_at_ms: Option<u64>,
    latest: Option<Latest>,
    #[serde(skip_deserializing, skip_serializing_if = "Option::is_none")]
    transport_phase: Option<Phase>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Peer {
    endpoint_id: String,
    credential_revision: String,
    enrolled_at_ms: u64,
    revoked_at_ms: Option<u64>,
    counters: Source,
    flows: Source,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Coverage {
    total_devices: usize,
    counters: BTreeMap<SourceState, usize>,
    flows: BTreeMap<SourceState, usize>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Fleet {
    schema: String,
    runtime_generation: u64,
    writer_generation: u64,
    cutoff_ms: u64,
    devices: Vec<Peer>,
    coverage: Coverage,
}

fn serialize_sequence<S: serde::Serializer>(value: &u64, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&value.to_string())
}

impl Source {
    fn valid(&self, cutoff: u64, revoked: bool) -> bool {
        let has_evidence = matches!(
            self.state,
            SourceState::Monitoring | SourceState::Partial | SourceState::Stale
        );
        if (self.state == SourceState::Revoked) != revoked
            || self
                .authorization_id
                .as_deref()
                .is_some_and(|id| uuid_bytes(id).is_none())
            || self.lease_expires_at_ms.is_some_and(|time| time > MAX_SAFE)
            || self.latest.is_some() != has_evidence
            || (revoked && (self.authorization_id.is_some() || self.lease_expires_at_ms.is_some()))
        {
            return false;
        }
        self.latest.as_ref().is_none_or(|latest| {
            self.authorization_id.is_some()
                && is_lower_hex_id(&latest.evidence_id, 64)
                && uuid_bytes(&latest.source_session_id).is_some()
                && (1..=i64::MAX as u64).contains(&latest.sequence)
                && latest.start_ms < latest.end_ms
                && latest.end_ms <= latest.available_at_ms
                && latest.available_at_ms <= cutoff
                && !latest.policy_revision.is_empty()
                && latest.policy_revision.len() <= 64
                && latest
                    .policy_revision
                    .bytes()
                    .all(|value| value.is_ascii_alphanumeric() || value == b'-')
                && (match self.state {
                    SourceState::Monitoring => latest.coverage == "observed_complete",
                    SourceState::Partial => latest.coverage != "observed_complete",
                    _ => true,
                })
        })
    }
}

impl Fleet {
    fn valid(&self, generation: u64) -> bool {
        if self.schema != "danie-fleet-coverage-v1"
            || self.runtime_generation != generation
            || !(1..=MAX_SAFE).contains(&self.writer_generation)
            || self.cutoff_ms > MAX_SAFE
            || self.devices.len() > MAX_PEERS
            || self.coverage.total_devices != self.devices.len()
        {
            return false;
        }
        let mut ids = BTreeSet::new();
        let mut counters = BTreeMap::new();
        let mut flows = BTreeMap::new();
        let all_valid = self.devices.iter().all(|peer| {
            *counters.entry(peer.counters.state).or_insert(0) += 1;
            *flows.entry(peer.flows.state).or_insert(0) += 1;
            uuid_bytes(&peer.endpoint_id).is_some()
                && ids.insert(&peer.endpoint_id)
                && is_lower_hex_id(&peer.credential_revision, 64)
                && peer.enrolled_at_ms <= self.cutoff_ms
                && peer
                    .revoked_at_ms
                    .is_none_or(|at| (peer.enrolled_at_ms..=self.cutoff_ms).contains(&at))
                && peer
                    .counters
                    .valid(self.cutoff_ms, peer.revoked_at_ms.is_some())
                && peer
                    .flows
                    .valid(self.cutoff_ms, peer.revoked_at_ms.is_some())
        });
        all_valid && self.coverage.counters == counters && self.coverage.flows == flows
    }
}

#[tauri::command]
pub(crate) async fn danie_fleet_coverage(
    window: WebviewWindow,
    state: State<'_, EngineStatus>,
    workers: State<'_, EndpointTelemetry>,
    generation: u64,
) -> Result<Fleet, String> {
    let engine = current_engine(&window, generation)?;
    let mut reply: Fleet = read_current(&state, &engine, |active| {
        let bytes = active.peer_telemetry(
            EndpointPeerPost::FleetCoverage,
            br#"{"operation":"fleet_coverage"}"#,
        )?;
        serde_json::from_slice(&bytes).map_err(|_| "invalid_fleet_reply".into())
    })
    .await?;
    if !reply.valid(generation) {
        return Err("invalid_fleet_reply".into());
    }
    state
        .while_current(&engine, || {
            for phase in workers.host_phases(generation) {
                if let Some(peer) = reply.devices.iter_mut().find(|peer| {
                    peer.endpoint_id == phase.endpoint_id
                        && peer.credential_revision == phase.credential_revision
                        && peer.revoked_at_ms.is_none()
                }) {
                    let source = match phase.mode {
                        PeerMode::Counters => &mut peer.counters,
                        PeerMode::Flows => &mut peer.flows,
                    };
                    source.transport_phase = Some(phase.phase);
                }
            }
            reply
        })
        .ok_or_else(|| "stale_generation".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transport_phase_is_native_and_never_supplied_by_the_broker() {
        let result = serde_json::json!({
            "state": "awaiting_observation",
            "authorization_id": null,
            "lease_expires_at_ms": null,
            "latest": null,
        });
        let mut source: Source = serde_json::from_value(result.clone()).unwrap();
        assert!(serde_json::to_value(&source)
            .unwrap()
            .get("transport_phase")
            .is_none());
        source.transport_phase = Some(Phase::Reconnecting);
        let reply = serde_json::to_value(&source).unwrap();
        assert_eq!(reply["transport_phase"], "reconnecting");
        assert!(serde_json::from_value::<Source>(reply).is_err());
    }
}
