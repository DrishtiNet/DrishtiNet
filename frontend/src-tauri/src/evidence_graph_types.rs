//! [INPUT]: Uses Serde and the local engine's evidence graph response.
//! [OUTPUT]: Provides typed evidence and validates stored asset and connection identities for checkpoint readers.
//! [POS]: Projects the engine response into the fields exposed to the renderer.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use serde::{Deserialize, Serialize};

#[derive(Deserialize, Serialize)]
pub(crate) struct EvidenceGraphResponse {
    graph: EvidenceGraph,
    reachability: Reachability,
    advisories: Advisories,
    coverage: Coverage,
    financial: Financial,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    local_summary: Option<LocalSummary>,
}

#[derive(Deserialize, Serialize)]
pub(crate) struct AssetDetail {
    asset_id: String,
    provenance: AssetDetailProvenance,
    nodes_truncated: bool,
    edges_truncated: bool,
    coverage: Option<Coverage>,
    #[serde(flatten)]
    result: AssetDetailResult,
}

#[derive(Deserialize, Serialize)]
struct AssetDetailProvenance {
    snapshot_id: String,
    observed_at_ms: Option<i64>,
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum AssetDetailResult {
    Found {
        asset: Node,
        connections: Vec<Edge>,
        connections_truncated: bool,
        advisories: Advisories,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reachability: Option<SelectedAssetReachability>,
    },
    Missing,
}

impl AssetDetail {
    pub(crate) fn matches_selection(&self, asset_id: &str, snapshot_id: &str) -> bool {
        self.asset_id == asset_id
            && self.provenance.snapshot_id == snapshot_id
            && match &self.result {
                AssetDetailResult::Found {
                    asset,
                    connections,
                    advisories,
                    reachability,
                    ..
                } => {
                    asset.asset_id == asset_id
                        && connections.len() <= 50
                        && connections
                            .iter()
                            .all(|edge| edge.source_id == asset_id || edge.target_id == asset_id)
                        && advisories.items.len() <= 100
                        && advisories
                            .items
                            .iter()
                            .all(|item| item.asset_id == asset_id)
                        && reachability
                            .as_ref()
                            .is_none_or(|summary| summary.matches_source(asset_id))
                }
                AssetDetailResult::Missing => true,
            }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SelectedAssetReachability {
    targets: Vec<SelectedAssetTarget>,
    truncated: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SelectedAssetTarget {
    asset_id: String,
    hops: u8,
}

impl SelectedAssetReachability {
    fn matches_source(&self, asset_id: &str) -> bool {
        self.targets.len() <= 50
            && self.targets.iter().all(|target| {
                target.asset_id != asset_id
                    && matches!(target.asset_id.chars().count(), 1..=128)
                    && matches!(target.hops, 1..=6)
            })
            && self
                .targets
                .windows(2)
                .all(|pair| pair[0].asset_id < pair[1].asset_id)
    }
}

#[derive(Deserialize, Serialize)]
struct LocalSummary {
    label: String,
    summary: Vec<String>,
    checklist: Vec<String>,
}

#[derive(Deserialize, Serialize)]
pub(crate) struct EvidenceGraph {
    schema_version: u32,
    pub(crate) snapshot_id: String,
    nodes: Vec<Node>,
    edges: Vec<Edge>,
    nodes_truncated: bool,
    edges_truncated: bool,
}

impl EvidenceGraph {
    pub(crate) fn has_asset(&self, id: &str) -> bool {
        self.nodes.iter().any(|node| node.asset_id == id)
    }

    pub(crate) fn has_complete_topology(&self) -> bool {
        !self.nodes_truncated && !self.edges_truncated
    }

    pub(crate) fn matches_stored_hop(&self, id: &str, source: &str, target: &str) -> bool {
        let mut matching = self.edges.iter().filter(|edge| {
            edge.connection_id == id || (edge.source_id == source && edge.target_id == target)
        });
        matching.next().is_some_and(|edge| {
            edge.connection_id == id && edge.source_id == source && edge.target_id == target
        }) && matching.next().is_none()
    }
}

#[derive(Deserialize, Serialize)]
pub(crate) struct TopologyCheckpointMetadata {
    pub(crate) snapshot_id: String,
    pub(crate) saved_at_ms: u64,
    observed_at_ms: (),
    node_count: u32,
    edge_count: u32,
    nodes_truncated: bool,
    edges_truncated: bool,
}

#[derive(Deserialize, Serialize)]
pub(crate) struct TopologyCheckpointList {
    pub(crate) records: Vec<TopologyCheckpointMetadata>,
}

#[derive(Deserialize, Serialize)]
pub(crate) struct TopologyCheckpoint {
    pub(crate) metadata: TopologyCheckpointMetadata,
    pub(crate) graph: EvidenceGraph,
}

impl TopologyCheckpoint {
    pub(crate) fn matches_cutoff(&self, snapshot_id: &str, cutoff_ms: u64) -> bool {
        let graph = &self.graph;
        let metadata = &self.metadata;
        metadata.snapshot_id == snapshot_id
            && graph.snapshot_id == snapshot_id
            && metadata.saved_at_ms <= cutoff_ms
            && graph.schema_version == 1
            && graph.nodes.len() <= 200
            && graph.edges.len() <= 1000
            && graph.nodes.len() == metadata.node_count as usize
            && graph.edges.len() == metadata.edge_count as usize
            && graph.nodes_truncated == metadata.nodes_truncated
            && graph.edges_truncated == metadata.edges_truncated
    }
}

#[derive(Deserialize, Serialize)]
struct Node {
    asset_id: String,
    label: String,
    kind: String,
    recorded_exposed: Option<bool>,
    asset_value_cents: Option<String>,
}

#[derive(Deserialize, Serialize)]
struct Edge {
    connection_id: String,
    source_id: String,
    target_id: String,
    evidence: EdgeEvidence,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum EdgeEvidence {
    StoredConnection,
}

#[derive(Deserialize, Serialize)]
struct Reachability {
    paths: Vec<ReachabilityPath>,
    truncated: bool,
}

#[derive(Deserialize, Serialize)]
struct ReachabilityPath {
    source_id: String,
    target_id: String,
    asset_ids: Vec<String>,
}

#[derive(Deserialize, Serialize)]
struct Advisories {
    items: Vec<Advisory>,
    truncated: bool,
}

#[derive(Deserialize, Serialize)]
struct Advisory {
    asset_id: String,
    cve_id: String,
    applicability: Applicability,
    historical: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Applicability {
    ExactMatch,
    VersionUnknown,
}

#[derive(Deserialize, Serialize)]
struct Coverage {
    topology: TopologyCoverage,
    paths: PathCoverage,
    counter_coverage: CounterCoverage,
    last_counter_interval_at_ms: Option<i64>,
    intel_pack: IntelPackState,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum TopologyCoverage {
    Empty,
    AssetsOnly,
    StoredConnections,
    Partial,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum PathCoverage {
    Bounded,
    Truncated,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum CounterCoverage {
    Observed,
    Unavailable,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum IntelPackState {
    Fresh,
    Stale,
    Missing,
    Unavailable,
}

#[derive(Deserialize, Serialize)]
struct Financial {
    currency: Currency,
    loss_fraction_bps: u16,
    quantified_targets: u32,
    unvalued_targets: u32,
    exposure_cents: Option<String>,
}

#[derive(Deserialize, Serialize)]
enum Currency {
    #[serde(rename = "USD")]
    Usd,
}

#[cfg(test)]
mod tests {
    use serde_json::{from_value, json, to_value};

    use super::AssetDetail;

    #[test]
    fn asset_detail_only_exposes_the_selected_snapshot_and_incident_edges() {
        let mut response = json!({
            "status": "found",
            "asset_id": "asset-1",
            "provenance": {
                "source": "stored_evidence_graph",
                "workspace_id": "workspace-private",
                "schema_version": 1,
                "snapshot_id": "snapshot-1",
                "observed_at_ms": null,
            },
            "coverage": null,
            "nodes_truncated": false,
            "edges_truncated": false,
            "asset": { "asset_id": "asset-1", "label": "Server", "kind": "server" },
            "connections": [{
                "connection_id": "edge-1",
                "source_id": "asset-1",
                "target_id": "asset-2",
                "evidence": "stored_connection",
            }],
            "connections_truncated": false,
            "advisories": { "items": [], "truncated": false },
        });
        let detail: AssetDetail = from_value(response.clone()).unwrap();
        assert!(detail.matches_selection("asset-1", "snapshot-1"));
        assert!(!detail.matches_selection("asset-1", "snapshot-2"));
        assert!(!detail.matches_selection("asset-2", "snapshot-1"));
        let projected = to_value(detail).unwrap();
        assert_eq!(projected["provenance"]["snapshot_id"], "snapshot-1");
        assert!(projected["provenance"].get("workspace_id").is_none());
        assert!(projected.get("reachability").is_none());

        response["reachability"] = json!({
            "targets": [{ "asset_id": "asset-2", "hops": 1 }, { "asset_id": "asset-3", "hops": 3 }],
            "truncated": false,
        });
        let loaded: AssetDetail = from_value(response.clone()).unwrap();
        assert!(loaded.matches_selection("asset-1", "snapshot-1"));
        assert_eq!(
            to_value(loaded).unwrap()["reachability"],
            response["reachability"],
        );

        let targets = response["reachability"]["targets"].clone();
        for invalid in [
            json!([{ "asset_id": "asset-1", "hops": 1 }]),
            json!([{ "asset_id": "asset-2", "hops": 7 }]),
            json!([targets[0].clone(), targets[0].clone()]),
            json!([targets[1].clone(), targets[0].clone()]),
            json!((0..51)
                .map(|i| json!({"asset_id": format!("asset-{i:03}"), "hops": 1}))
                .collect::<Vec<_>>()),
        ] {
            response["reachability"]["targets"] = invalid;
            let rejected: AssetDetail = from_value(response.clone()).unwrap();
            assert!(!rejected.matches_selection("asset-1", "snapshot-1"));
        }
        response["reachability"]["targets"] = targets;

        response["connections"][0]["source_id"] = json!("asset-3");
        let unrelated: AssetDetail = from_value(response).unwrap();
        assert!(!unrelated.matches_selection("asset-1", "snapshot-1"));
    }
}
