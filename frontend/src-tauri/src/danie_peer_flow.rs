//! [INPUT]: A primary engine generation and an enrolled endpoint selected in Devices.
//! [OUTPUT]: Typed retained flow history and cutoff-visible directional evidence from fixed broker reads.
//! [POS]: Bounds and projects the replies while preserving each observation's credential and authorization.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{collections::HashSet, net::IpAddr, sync::Arc};

use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use tauri::{async_runtime, State};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

use crate::{
    live_flow_window::is_unicast, runtime_status::EngineStatus, sidecar_protocol::EndpointPeerPost,
    telemetry_delivery::is_uuid,
};

const PAGE_SIZE: usize = 4;
const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;
pub(super) const MAX_CUTOFF_MS: u64 = 253_402_300_799_999;
const INVALID: &str = "invalid_peer_flow_reply";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Flow {
    source_address: String,
    source_port: u16,
    destination_address: String,
    destination_port: u16,
    protocol: String,
    direction: String,
    packets: String,
    captured_bytes: String,
    first_timestamp_ms: u64,
    last_timestamp_ms: u64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Gaps {
    source_unconfirmed: bool,
    source_drops: bool,
    truncated: bool,
    capacity_loss: bool,
    counter_overflow: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Window {
    version: u8,
    source: String,
    session_id: String,
    generation: u64,
    interface_index: u32,
    seq: u64,
    start_ms: u64,
    end_ms: u64,
    coverage: String,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    gaps: Option<Gaps>,
    flows: Vec<Flow>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RetainedWindow {
    evidence_id: String,
    authorization_id: String,
    runtime_generation: u64,
    writer_generation: u64,
    credential_revision: String,
    policy_revision: String,
    available_at_ms: u64,
    window: Window,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HistoryReply {
    version: u8,
    endpoint_id: String,
    records: Vec<RetainedWindow>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    next_before: Option<i64>,
}

#[derive(Serialize)]
pub(crate) struct History {
    runtime_generation: u64,
    endpoint_id: String,
    records: Vec<RetainedWindow>,
    next_before: Option<String>,
}

#[derive(Clone, Deserialize, Serialize, Eq, PartialEq, Hash)]
#[serde(deny_unknown_fields)]
pub(super) struct Node {
    kind: String,
    stable_id: String,
    ip_only: bool,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Edge {
    source: Node,
    target: Node,
    relation: String,
    observation_id: String,
    pub(super) observation_end: String,
    pub(super) available_at: String,
    evidence_kind: String,
    pub(super) evidence_id: String,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Coverage {
    Available,
    Empty,
    Unavailable,
    Partial,
    Stale,
    Unknown,
}

#[derive(Deserialize)]
pub(super) struct GraphReply {
    pub(super) schema: String,
    pub(super) endpoint_id: String,
    pub(super) cutoff_ms: u64,
    pub(super) read_only: bool,
    pub(super) exploitability: String,
    pub(super) state: Coverage,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pub(super) reason: Option<String>,
    pub(super) complete: bool,
    pub(super) partial_count: u64,
    pub(super) node_count: usize,
    pub(super) edge_count: usize,
    pub(super) nodes: Vec<Node>,
    pub(super) edges: Vec<Edge>,
    pub(super) visible_evidence_ids: Vec<String>,
}

#[derive(Serialize)]
pub(crate) struct Graph {
    runtime_generation: u64,
    endpoint_id: String,
    cutoff_ms: u64,
    state: Coverage,
    reason: Option<String>,
    complete: bool,
    partial_count: u64,
    edges: Vec<Edge>,
}

pub(super) fn uuid(value: &str) -> bool {
    is_uuid(value)
        && !value.bytes().any(|byte| byte.is_ascii_uppercase())
        && matches!(value.as_bytes()[19], b'8' | b'9' | b'a' | b'b')
}

pub(super) fn digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

pub(super) fn token(value: &str) -> bool {
    (1..=128).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
}

fn cursor(value: Option<&str>) -> Result<Option<i64>, String> {
    value
        .map(|value| {
            value
                .parse::<i64>()
                .ok()
                .filter(|parsed| *parsed > 0 && parsed.to_string() == value)
                .ok_or_else(|| "invalid_peer_flow_selector".into())
        })
        .transpose()
}

pub(super) async fn read<T: DeserializeOwned + Send + 'static>(
    state: &EngineStatus,
    generation: u64,
    endpoint_id: &str,
    operation: EndpointPeerPost,
    payload: Value,
) -> Result<T, String> {
    if !(1..=MAX_SAFE_INTEGER).contains(&generation) || !uuid(endpoint_id) {
        return Err("invalid_peer_flow_selector".into());
    }
    let engine = state
        .connection()
        .filter(|engine| engine.allows_pairing())
        .ok_or("peer_flow_workspace_unavailable")?;
    if engine.generation() != generation {
        return Err("stale_generation".into());
    }
    let active = Arc::clone(&engine);
    let reply = async_runtime::spawn_blocking(move || {
        let body = active.peer_telemetry(operation, payload.to_string().as_bytes())?;
        serde_json::from_slice(&body).map_err(|_| INVALID.to_owned())
    })
    .await
    .map_err(|_| "peer_flow_read_failed")??;
    state
        .while_current(&engine, || reply)
        .ok_or_else(|| "stale_generation".into())
}

fn address(value: &str) -> Option<IpAddr> {
    value
        .parse::<IpAddr>()
        .ok()
        .filter(|address| is_unicast(*address) && address.to_string() == value)
}

fn count(value: &str, positive: bool) -> bool {
    value
        .parse::<u64>()
        .is_ok_and(|count| count.to_string() == value && (!positive || count != 0))
}

fn flows_valid(window: &Window) -> bool {
    let mut seen = HashSet::with_capacity(window.flows.len());
    window.flows.iter().all(|flow| {
        let (Some(source), Some(target)) = (
            address(&flow.source_address),
            address(&flow.destination_address),
        ) else {
            return false;
        };
        source != target
            && source.is_ipv4() == target.is_ipv4()
            && matches!(flow.protocol.as_str(), "TCP" | "UDP")
            && matches!(flow.direction.as_str(), "inbound" | "outbound")
            && count(&flow.packets, true)
            && count(&flow.captured_bytes, false)
            && window.start_ms <= flow.first_timestamp_ms
            && flow.first_timestamp_ms <= flow.last_timestamp_ms
            && flow.last_timestamp_ms < window.end_ms
            && seen.insert((
                source,
                flow.source_port,
                target,
                flow.destination_port,
                &flow.protocol,
            ))
    })
}

fn record_valid(record: &RetainedWindow) -> bool {
    let window = &record.window;
    digest(&record.evidence_id)
        && digest(&record.credential_revision)
        && uuid(&record.authorization_id)
        && token(&record.policy_revision)
        && (1..=MAX_SAFE_INTEGER).contains(&record.runtime_generation)
        && (1..=MAX_SAFE_INTEGER).contains(&record.writer_generation)
        && record.available_at_ms <= MAX_SAFE_INTEGER
        && window.version == 1
        && window.source == "macos_pcap_bpf"
        && uuid(&window.session_id)
        && window.generation == record.runtime_generation
        && window.interface_index > 0
        && (1..=MAX_SAFE_INTEGER).contains(&window.seq)
        && window.end_ms <= record.available_at_ms
        && window.end_ms.checked_sub(window.start_ms) == Some(5_000)
        && window.flows.len() <= 256
        && flows_valid(window)
        && match window.coverage.as_str() {
            "complete" => window.gaps.is_none(),
            "partial" => window.gaps.as_ref().is_some_and(|gap| {
                gap.source_unconfirmed
                    || gap.source_drops
                    || gap.truncated
                    || gap.capacity_loss
                    || gap.counter_overflow
            }),
            "unavailable" => window.gaps.is_none() && window.flows.is_empty(),
            _ => false,
        }
}

fn project_history(
    reply: HistoryReply,
    generation: u64,
    endpoint_id: String,
    before: Option<i64>,
) -> Result<History, String> {
    let identities: HashSet<_> = reply.records.iter().map(|item| &item.evidence_id).collect();
    if reply.version != 1
        || reply.endpoint_id != endpoint_id
        || reply.records.len() > PAGE_SIZE
        || reply.next_before.is_some_and(|next| {
            next < 1
                || reply.records.len() != PAGE_SIZE
                || before.is_some_and(|before| next >= before)
        })
        || identities.len() != reply.records.len()
        || !reply.records.iter().all(record_valid)
    {
        return Err(INVALID.into());
    }
    Ok(History {
        runtime_generation: generation,
        endpoint_id,
        records: reply.records,
        next_before: reply.next_before.map(|next| next.to_string()),
    })
}

#[tauri::command]
pub(crate) async fn danie_peer_flow_history(
    state: State<'_, EngineStatus>,
    generation: u64,
    endpoint_id: String,
    before: Option<String>,
) -> Result<History, String> {
    let before = cursor(before.as_deref())?;
    let reply = read(&state, generation, &endpoint_id, EndpointPeerPost::PeerFlowHistory,
        json!({"operation": "history", "endpoint_id": endpoint_id, "limit": PAGE_SIZE, "before": before})).await?;
    project_history(reply, generation, endpoint_id, before)
}

fn graph_node_valid(node: &Node, endpoint_id: &str) -> bool {
    match node.kind.as_str() {
        "enrolled_endpoint" => node.stable_id == endpoint_id && !node.ip_only,
        "unknown_remote" => digest(&node.stable_id) && node.ip_only,
        _ => false,
    }
}

pub(super) fn graph_time(value: &str) -> Option<u64> {
    if value.len() != 27 || !value.ends_with("000Z") {
        return None;
    }
    let parsed = OffsetDateTime::parse(value, &Rfc3339).ok()?;
    u64::try_from(parsed.unix_timestamp_nanos() / 1_000_000).ok()
}

pub(super) fn project_graph(
    reply: GraphReply,
    generation: u64,
    endpoint_id: String,
    cutoff_ms: u64,
) -> Result<Graph, String> {
    let nodes: HashSet<_> = reply.nodes.iter().collect();
    let observations: HashSet<_> = reply
        .edges
        .iter()
        .map(|edge| &edge.observation_id)
        .collect();
    let evidence: HashSet<_> = reply.visible_evidence_ids.iter().collect();
    if reply.schema != "danie-graph-status-v1"
        || reply.endpoint_id != endpoint_id
        || reply.cutoff_ms != cutoff_ms
        || !reply.read_only
        || reply.exploitability != "not_claimed"
        || reply.reason.as_deref().is_some_and(|reason| !token(reason))
        || reply.partial_count > MAX_SAFE_INTEGER
        || nodes.len() != reply.node_count
        || reply.node_count != reply.nodes.len()
        || reply.node_count > 256
        || observations.len() != reply.edge_count
        || reply.edge_count != reply.edges.len()
        || reply.edge_count > 512
        || (reply.complete && !matches!(reply.state, Coverage::Available))
        || (!reply.edges.is_empty()
            && !matches!(reply.state, Coverage::Available | Coverage::Partial))
        || !reply
            .nodes
            .iter()
            .all(|node| graph_node_valid(node, &endpoint_id))
        || !reply.edges.iter().all(|edge| {
            edge.relation == "observed"
                && edge.evidence_kind == "flow"
                && digest(&edge.observation_id)
                && digest(&edge.evidence_id)
                && evidence.contains(&edge.evidence_id)
                && nodes.contains(&edge.source)
                && nodes.contains(&edge.target)
                && edge.source.ip_only != edge.target.ip_only
                && graph_time(&edge.observation_end)
                    .zip(graph_time(&edge.available_at))
                    .is_some_and(|(observed, available)| {
                        observed <= available && available <= cutoff_ms
                    })
        })
    {
        return Err(INVALID.into());
    }
    Ok(Graph {
        runtime_generation: generation,
        endpoint_id,
        cutoff_ms,
        state: reply.state,
        reason: reply.reason,
        complete: reply.complete,
        partial_count: reply.partial_count,
        edges: reply.edges,
    })
}

#[tauri::command]
pub(crate) async fn danie_peer_flow_graph(
    state: State<'_, EngineStatus>,
    generation: u64,
    endpoint_id: String,
    cutoff_ms: u64,
) -> Result<Graph, String> {
    if cutoff_ms > MAX_CUTOFF_MS {
        return Err("invalid_peer_flow_selector".into());
    }
    let reply = read(
        &state,
        generation,
        &endpoint_id,
        EndpointPeerPost::PeerFlowGraph,
        json!({"endpoint_id": endpoint_id, "cutoff_ms": cutoff_ms}),
    )
    .await?;
    project_graph(reply, generation, endpoint_id, cutoff_ms)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ENDPOINT: &str = "00000000-0000-4000-8000-000000000001";
    const AUTHOR: &str = "00000000-0000-4000-8000-000000000002";

    #[test]
    fn history_preserves_historical_generation_and_a_lossless_cursor() {
        let flows: Vec<_> = (1..=256).map(|port| json!({
            "source_address": "192.0.2.1", "source_port": port,
            "destination_address": "192.0.2.2", "destination_port": 443,
            "protocol": "TCP", "direction": "outbound", "packets": "1", "captured_bytes": "20",
            "first_timestamp_ms": 1, "last_timestamp_ms": 2,
        })).collect();
        let windows: Vec<_> = (1..=4).map(|seq| json!({
            "evidence_id": format!("{seq:064x}"), "authorization_id": AUTHOR, "runtime_generation": 7,
            "writer_generation": 3, "credential_revision": "a".repeat(64), "policy_revision": "local-1",
            "available_at_ms": 5_002, "window": {
                "version": 1, "source": "macos_pcap_bpf", "session_id": AUTHOR, "generation": 7,
                "interface_index": 1, "seq": seq, "start_ms": 0, "end_ms": 5_000,
                "coverage": "complete", "gaps": null, "flows": flows,
            },
        })).collect();
        let page = json!({"version": 1, "endpoint_id": ENDPOINT, "records": windows, "next_before": i64::MAX - 1});
        assert!(page.to_string().len() > 4 * 1024);
        let project = |reply: Value| {
            project_history(
                serde_json::from_value(reply).unwrap(),
                9,
                ENDPOINT.into(),
                Some(i64::MAX),
            )
        };
        let projected = serde_json::to_value(project(page.clone()).unwrap()).unwrap();
        assert_eq!(projected["next_before"], (i64::MAX - 1).to_string());
        assert_eq!(projected["runtime_generation"], 9);
        assert_eq!(projected["records"][0]["runtime_generation"], 7);
        let mut foreign = page.clone();
        foreign["endpoint_id"] = json!(AUTHOR);
        assert!(project(foreign).is_err());
        let mut invalid = page;
        invalid["records"][0]["window"]["flows"][0]["packets"] = json!("01");
        assert!(project(invalid).is_err());
        assert!(cursor(Some("+27")).is_err());
    }

    #[test]
    fn observed_graph_binds_evidence_scope_and_exact_availability_cutoff() {
        let endpoint =
            json!({"kind": "enrolled_endpoint", "stable_id": ENDPOINT, "ip_only": false});
        let unknown =
            json!({"kind": "unknown_remote", "stable_id": "b".repeat(64), "ip_only": true});
        let evidence = "c".repeat(64);
        let snapshot = json!({"schema": "danie-graph-status-v1", "endpoint_id": ENDPOINT, "cutoff_ms": 5_002,
            "read_only": true, "exploitability": "not_claimed", "state": "partial", "reason": "fixture",
            "complete": false, "partial_count": 1, "node_count": 2, "edge_count": 1, "nodes": [endpoint, unknown],
            "edges": [{"source": endpoint, "target": unknown, "relation": "observed", "observation_id": "d".repeat(64),
                "observation_end": "1970-01-01T00:00:05.000000Z", "available_at": "1970-01-01T00:00:05.002000Z",
                "evidence_kind": "flow", "evidence_id": evidence}], "visible_evidence_ids": [evidence],
        });
        let project = |reply: Value| {
            project_graph(
                serde_json::from_value(reply).unwrap(),
                9,
                ENDPOINT.into(),
                5_002,
            )
        };
        let projected = serde_json::to_value(project(snapshot.clone()).unwrap()).unwrap();
        assert_eq!(projected["edges"][0]["target"]["kind"], "unknown_remote");
        let mut future = snapshot.clone();
        future["edges"][0]["available_at"] = json!("1970-01-01T00:00:05.003000Z");
        assert!(project(future).is_err());
        let mut forged = snapshot;
        forged["edges"][0]["evidence_id"] = json!("a".repeat(64));
        assert!(project(forged).is_err());
    }
}
