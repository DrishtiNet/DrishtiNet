//! [INPUT]: Uses the active engine, enrolled endpoint, UTC cutoff, and optional checkpoint and asset IDs.
//! [OUTPUT]: Validates observed flow provenance and separately projects paths over exact stored links.
//! [POS]: Keeps the authenticated Twin read scoped to the ready primary workspace and cutoff.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{collections::HashMap, fmt, marker::PhantomData};

use serde::{de, Deserialize, Deserializer, Serialize};
use serde_json::{json, Value};
use tauri::State;

use crate::{
    danie_peer_flow::{
        digest, graph_time, project_graph, read, token, uuid, Coverage, Edge, GraphReply, Node,
        MAX_CUTOFF_MS,
    },
    evidence_graph_types::{EvidenceGraph, TopologyCheckpoint, TopologyCheckpointMetadata},
    runtime_status::EngineStatus,
    sidecar_protocol::EndpointPeerPost,
};

const INVALID: &str = "invalid_twin_reply";
const INVALID_SELECTOR: &str = "invalid_twin_selector";
const MAX_INFERRED_PATHS: usize = 50;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TwinSnapshot {
    version: u8,
    runtime_generation: u64,
    endpoint_id: String,
    cutoff_ms: u64,
    snapshot_digest: String,
    observed: Observed,
    topology_checkpoint: StoredTopology,
    #[serde(
        default,
        deserialize_with = "deserialize_reachability",
        skip_serializing_if = "Option::is_none"
    )]
    inferred_reachability: Option<InferredReachability>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Observed {
    state: Coverage,
    reason: Option<String>,
    complete: bool,
    visible_ids: Vec<String>,
    evidence: Vec<Observation>,
    nodes: Vec<Node>,
    edges: Vec<Edge>,
    partial_count: u64,
    causal_state: String,
    causal_reason: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Observation {
    evidence_id: String,
    source_kind: String,
    coverage: String,
    authorization_id: String,
    source_session_id: String,
    credential_revision: String,
    policy_revision: String,
    runtime_generation: u64,
    writer_generation: u64,
    interval_start_ms: u64,
    interval_end_ms: u64,
    available_at_ms: u64,
    observed_latest_end_ms: u64,
    clock: Clock,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Clock {
    basis: String,
    lower_ms: Option<i64>,
    upper_ms: Option<i64>,
    committed_at_ms: Option<u64>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct StoredTopology {
    state: String,
    reason: Option<String>,
    metadata: Option<TopologyCheckpointMetadata>,
    graph: Option<EvidenceGraph>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct InferredReachability {
    checkpoint_id: String,
    source_asset_id: String,
    state: InferredState,
    #[serde(deserialize_with = "deserialize_reason")]
    reason: Option<InferredReason>,
    #[serde(deserialize_with = "deserialize_paths")]
    paths: Vec<InferredPath>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum InferredState {
    Complete,
    Partial,
    Unavailable,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum InferredReason {
    StoredCoveragePartial,
    CheckpointUnavailable,
    AssetNotInCheckpoint,
    StoredGraphUnusable,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct InferredPath {
    target_id: String,
    asset_ids: Vec<String>,
    connection_ids: Vec<String>,
}

impl InferredReachability {
    fn matches(&self, checkpoint_id: &str, asset_id: &str, topology: &StoredTopology) -> bool {
        if self.checkpoint_id != checkpoint_id || self.source_asset_id != asset_id {
            return false;
        }
        match (&self.state, &self.reason, &topology.graph) {
            (InferredState::Complete, None, Some(graph)) => {
                graph.has_complete_topology() && self.matches_paths(graph)
            }
            (InferredState::Partial, Some(InferredReason::StoredCoveragePartial), Some(graph)) => {
                self.matches_paths(graph)
            }
            (InferredState::Unavailable, Some(InferredReason::CheckpointUnavailable), None) => {
                self.paths.is_empty()
            }
            (
                InferredState::Unavailable,
                Some(InferredReason::StoredGraphUnusable),
                Some(graph),
            ) => graph.has_asset(asset_id) && self.paths.is_empty(),
            (
                InferredState::Unavailable,
                Some(InferredReason::AssetNotInCheckpoint),
                Some(graph),
            ) => !graph.has_asset(asset_id) && self.paths.is_empty(),
            _ => false,
        }
    }

    fn matches_paths(&self, graph: &EvidenceGraph) -> bool {
        graph.has_asset(&self.source_asset_id)
            && self.paths.len() <= MAX_INFERRED_PATHS
            && self
                .paths
                .windows(2)
                .all(|pair| pair[0].target_id < pair[1].target_id)
            && self
                .paths
                .iter()
                .all(|path| path.matches(graph, &self.source_asset_id))
    }
}

impl InferredPath {
    fn matches(&self, graph: &EvidenceGraph, source: &str) -> bool {
        (2..=7).contains(&self.asset_ids.len())
            && self.asset_ids.first().is_some_and(|asset| asset == source)
            && self.asset_ids.last() == Some(&self.target_id)
            && self.connection_ids.len() == self.asset_ids.len() - 1
            && self.asset_ids.iter().enumerate().all(|(index, id)| {
                valid_stored_id(id) && !self.asset_ids[..index].contains(id) && graph.has_asset(id)
            })
            && self
                .asset_ids
                .windows(2)
                .zip(&self.connection_ids)
                .enumerate()
                .all(|(index, (pair, id))| {
                    valid_stored_id(id)
                        && !self.connection_ids[..index].contains(id)
                        && graph.matches_stored_hop(id, &pair[0], &pair[1])
                })
    }
}

fn valid_stored_id(value: &str) -> bool {
    (1..=128).contains(&value.chars().count())
}

fn deserialize_reachability<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<InferredReachability>, D::Error> {
    Object::<InferredReachability>::deserialize(deserializer).map(|value| Some(value.0))
}

fn deserialize_reason<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<InferredReason>, D::Error> {
    Option::deserialize(deserializer)
}

fn deserialize_paths<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<InferredPath>, D::Error> {
    Vec::<Object<InferredPath>>::deserialize(deserializer)
        .map(|paths| paths.into_iter().map(|path| path.0).collect())
}

struct Object<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ObjectVisitor<T>(PhantomData<T>);

        impl<'de, T: Deserialize<'de>> de::Visitor<'de> for ObjectVisitor<T> {
            type Value = Object<T>;

            fn expecting(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
                output.write_str("a named inferred reachability object")
            }

            fn visit_map<A: de::MapAccess<'de>>(self, access: A) -> Result<Self::Value, A::Error> {
                T::deserialize(de::value::MapAccessDeserializer::new(access)).map(Object)
            }
        }

        deserializer.deserialize_map(ObjectVisitor(PhantomData))
    }
}

impl Observation {
    fn valid_at(&self, cutoff_ms: u64) -> bool {
        let clock = &self.clock;
        let time_valid = match (
            clock.basis.as_str(),
            clock.lower_ms,
            clock.upper_ms,
            clock.committed_at_ms,
        ) {
            ("broker_admission", None, None, None) => {
                self.observed_latest_end_ms == self.interval_end_ms
            }
            ("certified", Some(lower), Some(upper), Some(committed)) => {
                upper
                    .checked_sub(lower)
                    .is_some_and(|width| (0..=100).contains(&width))
                    && self.interval_end_ms.checked_add_signed(upper)
                        == Some(self.observed_latest_end_ms)
                    && self.observed_latest_end_ms <= committed
                    && committed <= self.available_at_ms
            }
            _ => false,
        };
        time_valid
            && digest(&self.evidence_id)
            && self.source_kind == "endpoint_flow_v1"
            && matches!(
                self.coverage.as_str(),
                "observed_complete" | "observed_partial" | "unavailable"
            )
            && uuid(&self.authorization_id)
            && uuid(&self.source_session_id)
            && digest(&self.credential_revision)
            && token(&self.policy_revision)
            && self.runtime_generation > 0
            && self.writer_generation > 0
            && self.interval_start_ms.checked_add(5000) == Some(self.interval_end_ms)
            && self.observed_latest_end_ms <= self.available_at_ms
            && self.available_at_ms <= cutoff_ms
    }
}

impl StoredTopology {
    fn checked(self, checkpoint_id: Option<&str>, cutoff_ms: u64) -> Result<Self, String> {
        let Self {
            state,
            reason,
            metadata,
            graph,
        } = self;
        match (
            state.as_str(),
            reason.as_deref(),
            metadata,
            graph,
            checkpoint_id,
        ) {
            ("unavailable", Some("no_checkpoint_selected"), None, None, None)
            | ("unavailable", Some("checkpoint_unavailable"), None, None, Some(_)) => Ok(Self {
                state,
                reason,
                metadata: None,
                graph: None,
            }),
            ("stored", None, Some(metadata), Some(graph), Some(id)) => {
                let checkpoint = TopologyCheckpoint { metadata, graph };
                if !checkpoint.matches_cutoff(id, cutoff_ms) {
                    return Err(INVALID.into());
                }
                Ok(Self {
                    state,
                    reason,
                    metadata: Some(checkpoint.metadata),
                    graph: Some(checkpoint.graph),
                })
            }
            _ => Err(INVALID.into()),
        }
    }
}

fn project(
    mut reply: TwinSnapshot,
    generation: u64,
    endpoint_id: &str,
    cutoff_ms: u64,
    checkpoint_id: Option<&str>,
    checkpoint_asset_id: Option<&str>,
) -> Result<TwinSnapshot, String> {
    let observed = &reply.observed;
    let evidence: HashMap<_, _> = observed
        .evidence
        .iter()
        .map(|item| (&item.evidence_id, item))
        .collect();
    if reply.version != 1
        || reply.runtime_generation != generation
        || reply.endpoint_id != endpoint_id
        || reply.cutoff_ms != cutoff_ms
        || !digest(&reply.snapshot_digest)
        || observed.evidence.len() > 32
        || observed.visible_ids.len() != observed.evidence.len()
        || evidence.len() != observed.evidence.len()
        || observed.partial_count > observed.evidence.len() as u64
        || !matches!(
            observed.causal_state.as_str(),
            "available" | "truncated" | "unavailable"
        )
        || observed
            .causal_reason
            .as_deref()
            .is_some_and(|reason| !token(reason))
        || !observed
            .visible_ids
            .iter()
            .zip(&observed.evidence)
            .all(|(id, item)| id == &item.evidence_id && item.valid_at(cutoff_ms))
        || !observed.edges.iter().all(|edge| {
            evidence.get(&edge.evidence_id).is_some_and(|item| {
                graph_time(&edge.observation_end) == Some(item.observed_latest_end_ms)
                    && graph_time(&edge.available_at) == Some(item.available_at_ms)
            })
        })
    {
        return Err(INVALID.into());
    }
    project_graph(
        GraphReply {
            schema: "danie-graph-status-v1".into(),
            endpoint_id: endpoint_id.into(),
            cutoff_ms,
            read_only: true,
            exploitability: "not_claimed".into(),
            state: observed.state,
            reason: observed.reason.clone(),
            complete: observed.complete,
            partial_count: observed.partial_count,
            node_count: observed.nodes.len(),
            edge_count: observed.edges.len(),
            nodes: observed.nodes.clone(),
            edges: observed.edges.clone(),
            visible_evidence_ids: observed.visible_ids.clone(),
        },
        generation,
        endpoint_id.into(),
        cutoff_ms,
    )?;
    reply.topology_checkpoint = reply
        .topology_checkpoint
        .checked(checkpoint_id, cutoff_ms)?;
    match (
        checkpoint_id,
        checkpoint_asset_id,
        &reply.inferred_reachability,
    ) {
        (_, None, None) => {}
        (Some(id), Some(asset_id), Some(paths))
            if paths.matches(id, asset_id, &reply.topology_checkpoint) => {}
        _ => return Err(INVALID.into()),
    }
    Ok(reply)
}

fn twin_request(
    endpoint_id: &str,
    cutoff_ms: u64,
    checkpoint_id: Option<&str>,
    checkpoint_asset_id: Option<&str>,
) -> Result<Value, String> {
    if cutoff_ms > MAX_CUTOFF_MS
        || checkpoint_id.is_some_and(|id| !digest(id))
        || checkpoint_asset_id.is_some_and(|id| checkpoint_id.is_none() || !valid_stored_id(id))
    {
        return Err(INVALID_SELECTOR.into());
    }
    let mut frame = json!({
        "operation": "twin_snapshot",
        "endpoint_id": endpoint_id,
        "cutoff_ms": cutoff_ms,
        "checkpoint_id": checkpoint_id,
    });
    if let Some(asset_id) = checkpoint_asset_id {
        frame["checkpoint_asset_id"] = json!(asset_id);
    }
    Ok(frame)
}

#[tauri::command]
pub(crate) async fn danie_peer_flow_twin(
    state: State<'_, EngineStatus>,
    generation: u64,
    endpoint_id: String,
    cutoff_ms: u64,
    checkpoint_id: Option<String>,
    checkpoint_asset_id: Option<String>,
) -> Result<TwinSnapshot, String> {
    let checkpoint_id = checkpoint_id.as_deref();
    let asset_id = checkpoint_asset_id.as_deref();
    let reply = read(
        &state,
        generation,
        &endpoint_id,
        EndpointPeerPost::PeerFlowTwin,
        twin_request(&endpoint_id, cutoff_ms, checkpoint_id, asset_id)?,
    )
    .await?;
    project(
        reply,
        generation,
        &endpoint_id,
        cutoff_ms,
        checkpoint_id,
        asset_id,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const ENDPOINT: &str = "00000000-0000-4000-8000-000000000001";
    const CUTOFF: u64 = 1000;

    fn checkpoint_id() -> String {
        "a".repeat(64)
    }

    fn path(target: &str, assets: &[&str], connections: &[&str]) -> Value {
        json!({"target_id": target, "asset_ids": assets, "connection_ids": connections})
    }

    fn snapshot() -> Value {
        let assets: Vec<_> = ["a", "b", "c"].into_iter().map(|id| json!({
            "asset_id": id, "label": id, "kind": "fixture", "recorded_exposed": null, "asset_value_cents": null,
        })).collect();
        json!({
            "version": 1, "runtime_generation": 7, "endpoint_id": ENDPOINT, "cutoff_ms": CUTOFF,
            "snapshot_digest": "b".repeat(64),
            "observed": {
                "state": "unavailable", "reason": "no_flow_authorization_at_cutoff", "complete": false,
                "visible_ids": [], "evidence": [], "nodes": [], "edges": [], "partial_count": 0,
                "causal_state": "unavailable", "causal_reason": "missing_source",
            },
            "topology_checkpoint": {
                "state": "stored", "reason": null,
                "metadata": {
                    "snapshot_id": checkpoint_id(), "saved_at_ms": 900, "observed_at_ms": null,
                    "node_count": 3, "edge_count": 2, "nodes_truncated": false, "edges_truncated": false,
                },
                "graph": {
                    "schema_version": 1, "snapshot_id": checkpoint_id(), "nodes": assets,
                    "edges": [
                        {"connection_id":"ab", "source_id":"a", "target_id":"b", "evidence":"stored_connection"},
                        {"connection_id":"bc", "source_id":"b", "target_id":"c", "evidence":"stored_connection"},
                    ],
                    "nodes_truncated": false, "edges_truncated": false,
                },
            },
            "inferred_reachability": {
                "checkpoint_id": checkpoint_id(), "source_asset_id": "a", "state": "complete", "reason": null,
                "paths": [path("b", &["a","b"], &["ab"]), path("c", &["a","b","c"], &["ab","bc"])],
            },
        })
    }

    fn projected(reply: Value, asset: Option<&str>) -> Result<TwinSnapshot, String> {
        let reply = serde_json::from_value(reply).map_err(|_| INVALID)?;
        project(reply, 7, ENDPOINT, CUTOFF, Some(&checkpoint_id()), asset)
    }

    #[test]
    fn historical_twin_selectors_keep_legacy_shape_and_require_exact_checkpoint() {
        let id = checkpoint_id();
        let old = twin_request(ENDPOINT, CUTOFF, Some(&id), None).unwrap();
        assert_eq!(
            old,
            json!({
                "operation": "twin_snapshot", "endpoint_id": ENDPOINT, "cutoff_ms": CUTOFF, "checkpoint_id": id,
            })
        );
        let asset = "🧭".repeat(128);
        let explicit = twin_request(ENDPOINT, CUTOFF, Some(&id), Some(&asset)).unwrap();
        assert_eq!(explicit["checkpoint_asset_id"], asset);
        assert!(serde_json::to_vec(&explicit).unwrap().len() < 2048);
        assert!(twin_request(ENDPOINT, CUTOFF, None, Some("a")).is_err());
        assert!(twin_request(ENDPOINT, CUTOFF, Some("invalid"), Some("a")).is_err());
        assert!(twin_request(ENDPOINT, CUTOFF, Some(&id), Some("")).is_err());
        assert!(twin_request(ENDPOINT, CUTOFF, Some(&id), Some(&"🧭".repeat(129))).is_err());
    }

    #[test]
    fn historical_twin_requires_scoped_extension_and_an_already_saved_checkpoint() {
        let valid = snapshot();
        let rendered = serde_json::to_value(projected(valid.clone(), Some("a")).unwrap()).unwrap();
        assert_eq!(
            rendered["inferred_reachability"],
            valid["inferred_reachability"]
        );
        assert_eq!(rendered["observed"]["edges"], json!([]));
        assert!(projected(valid.clone(), None).is_err());
        assert!(projected(valid.clone(), Some("b")).is_err());
        let mut legacy = valid.clone();
        legacy
            .as_object_mut()
            .unwrap()
            .remove("inferred_reachability");
        assert!(
            serde_json::to_value(projected(legacy.clone(), None).unwrap())
                .unwrap()
                .get("inferred_reachability")
                .is_none()
        );
        assert!(projected(legacy, Some("a")).is_err());
        let mut future = valid.clone();
        future["topology_checkpoint"]["metadata"]["saved_at_ms"] = json!(CUTOFF + 1);
        assert!(projected(future, Some("a")).is_err());
        let mut wrong_digest = valid.clone();
        wrong_digest["inferred_reachability"]["checkpoint_id"] = json!("c".repeat(64));
        assert!(projected(wrong_digest, Some("a")).is_err());
        let mut malformed = valid;
        malformed["inferred_reachability"] = Value::Null;
        assert!(projected(malformed, None).is_err());
    }

    #[test]
    fn historical_twin_accepts_only_exact_simple_directed_checkpoint_paths() {
        for replacement in [
            path("c", &["a", "b", "c"], &["ab", "ab"]),
            path("c", &["a", "b", "c"], &["ab", "cb"]),
            path("c", &["a", "c"], &["bc"]),
            path("c", &["a", "b", "a", "c"], &["ab", "ba", "ac"]),
            path("c", &["a", "x", "c"], &["ax", "xc"]),
            path("c", &["a", "b"], &["ab"]),
            path("a", &["c", "b", "a"], &["bc", "ab"]),
            json!(["c", ["a", "b", "c"], ["ab", "bc"]]),
            json!({"target_id":"c", "asset_ids":["a","b","c"], "connection_ids":["ab","bc"], "observed":true}),
        ] {
            let mut invalid = snapshot();
            invalid["inferred_reachability"]["paths"][1] = replacement;
            assert!(projected(invalid, Some("a")).is_err());
        }
        let mut duplicate = snapshot();
        let paths = duplicate["inferred_reachability"]["paths"]
            .as_array_mut()
            .unwrap();
        paths[1] = paths[0].clone();
        assert!(projected(duplicate, Some("a")).is_err());
        let mut unsorted = snapshot();
        unsorted["inferred_reachability"]["paths"]
            .as_array_mut()
            .unwrap()
            .reverse();
        assert!(projected(unsorted, Some("a")).is_err());
        let mut too_many = snapshot();
        too_many["inferred_reachability"]["paths"] =
            json!(vec![path("b", &["a", "b"], &["ab"]); 51]);
        assert!(projected(too_many, Some("a")).is_err());
    }

    #[test]
    fn historical_twin_checks_status_and_unavailability_against_checked_checkpoint() {
        let mut partial = snapshot();
        partial["topology_checkpoint"]["graph"]["nodes_truncated"] = json!(true);
        partial["topology_checkpoint"]["metadata"]["nodes_truncated"] = json!(true);
        assert!(projected(partial.clone(), Some("a")).is_err());
        partial["inferred_reachability"]["state"] = json!("partial");
        partial["inferred_reachability"]["reason"] = json!("stored_coverage_partial");
        assert!(projected(partial, Some("a")).is_ok());

        let mut unavailable = snapshot();
        unavailable["inferred_reachability"]["state"] = json!("unavailable");
        unavailable["inferred_reachability"]["reason"] = json!("stored_graph_unusable");
        assert!(projected(unavailable.clone(), Some("a")).is_err());
        unavailable["inferred_reachability"]["paths"] = json!([]);
        assert!(projected(unavailable.clone(), Some("a")).is_ok());
        unavailable["inferred_reachability"]["source_asset_id"] = json!("missing");
        assert!(projected(unavailable.clone(), Some("missing")).is_err());
        unavailable["inferred_reachability"]["source_asset_id"] = json!("a");
        unavailable["inferred_reachability"]["reason"] = json!("asset_not_in_checkpoint");
        assert!(projected(unavailable.clone(), Some("a")).is_err());
        unavailable["inferred_reachability"]["source_asset_id"] = json!("missing");
        assert!(projected(unavailable.clone(), Some("missing")).is_ok());
        unavailable["inferred_reachability"]["reason"] = json!("checkpoint_unavailable");
        assert!(projected(unavailable.clone(), Some("missing")).is_err());
        unavailable["topology_checkpoint"] = json!({
            "state":"unavailable", "reason":"checkpoint_unavailable", "metadata":null, "graph":null,
        });
        assert!(projected(unavailable.clone(), Some("missing")).is_ok());
        unavailable["inferred_reachability"]["reason"] = json!("stored_graph_unusable");
        assert!(projected(unavailable, Some("missing")).is_err());
        let mut missing_reason = snapshot();
        missing_reason["inferred_reachability"]
            .as_object_mut()
            .unwrap()
            .remove("reason");
        assert!(projected(missing_reason, Some("a")).is_err());
    }
}
