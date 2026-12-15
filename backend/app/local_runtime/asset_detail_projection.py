"""
[INPUT]: Uses a current StoredEvidenceGraph, its workspace scope, an asset ID, and optional coverage and verified associations.
[OUTPUT]: project_asset_detail returns the selected asset, incident evidence and bounded stored reachability, or a typed missing result.
[POS]: Projects one workspace asset from stored topology for native analyst views.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

from collections.abc import Iterable, Mapping
from typing import Literal, TypedDict

from pydantic import ValidationError

from .evidence_graph_advisories import project_graph_advisories
from .evidence_graph_contract import StoredEvidenceGraph
from .evidence_graph_coverage import EvidenceGraphCoverage, project_evidence_graph_coverage
from .evidence_graph_paths import compute_reachability

_MAX_INCIDENT_CONNECTIONS = 50
_MAX_EPOCH_MS = (1 << 63) - 1


class AssetDetailProvenance(TypedDict):
    source: Literal["stored_evidence_graph"]
    workspace_id: str
    schema_version: Literal[1]
    snapshot_id: str
    observed_at_ms: int | None


class _AssetDetailEvidence(TypedDict):
    provenance: AssetDetailProvenance
    coverage: EvidenceGraphCoverage | None
    nodes_truncated: bool
    edges_truncated: bool


class AssetDetailMissing(_AssetDetailEvidence):
    status: Literal["missing"]
    asset_id: str | None
    reason: Literal["no_selection", "asset_not_in_snapshot"]


class _AdvisoryReference(TypedDict):
    asset_id: str
    cve_id: str
    applicability: Literal["exact_match", "version_unknown"]
    historical: bool


class _AdvisoryReferences(TypedDict):
    items: list[_AdvisoryReference]
    truncated: bool


class _ReachabilityTarget(TypedDict):
    asset_id: str
    hops: int


class _SelectedReachability(TypedDict):
    targets: list[_ReachabilityTarget]
    truncated: bool


class AssetDetailFound(_AssetDetailEvidence):
    status: Literal["found"]
    asset_id: str
    asset: dict[str, object]
    connections: list[dict[str, object]]
    connections_truncated: bool
    advisories: _AdvisoryReferences
    reachability: _SelectedReachability


AssetDetailResult = AssetDetailFound | AssetDetailMissing


def project_asset_detail(
    *,
    workspace_id: str,
    graph_workspace_id: str,
    graph: StoredEvidenceGraph | dict[str, object],
    asset_id: str | None,
    observed_at_ms: int | None = None,
    coverage: EvidenceGraphCoverage | None = None,
    advisory_associations: Iterable[Mapping[str, object]] = (),
) -> AssetDetailResult:
    """Project the selected ID from a graph read by the caller under the current workspace lease.

    Bind graph_workspace_id to the lease that supplied the graph. Supply coverage
    for the same snapshot and associations already verified in that workspace
    against the local pack. observed_at_ms describes the topology evidence.
    """
    if (
        type(workspace_id) is not str or not 1 <= len(workspace_id) <= 128
        or type(graph_workspace_id) is not str or graph_workspace_id != workspace_id
    ):
        raise ValueError("invalid_asset_detail_scope")
    if asset_id is not None and (type(asset_id) is not str or not 1 <= len(asset_id) <= 128):
        raise ValueError("invalid_asset_detail_selection")
    if observed_at_ms is not None and (
        type(observed_at_ms) is not int or not 0 <= observed_at_ms <= _MAX_EPOCH_MS
    ):
        raise ValueError("invalid_asset_detail_observation_time")

    try:
        snapshot = StoredEvidenceGraph.model_validate(graph)
    except ValidationError:
        raise ValueError("invalid_asset_detail_graph") from None

    if coverage is not None:
        if not isinstance(coverage, dict) or coverage.keys() != EvidenceGraphCoverage.__required_keys__:
            raise ValueError("invalid_asset_detail_coverage")
        expected_coverage = project_evidence_graph_coverage(
            node_count=len(snapshot.nodes),
            edge_count=len(snapshot.edges),
            graph_truncated=snapshot.nodes_truncated or snapshot.edges_truncated,
            paths_truncated=coverage["paths"] == "truncated",
            intel_pack=coverage["intel_pack"],
            last_counter_interval_at_ms=coverage["last_counter_interval_at_ms"],
        )
        if coverage != expected_coverage:
            raise ValueError("invalid_asset_detail_coverage")
        coverage = expected_coverage

    evidence: _AssetDetailEvidence = {
        "provenance": {
            "source": "stored_evidence_graph",
            "workspace_id": graph_workspace_id,
            "schema_version": snapshot.schema_version,
            "snapshot_id": snapshot.snapshot_id,
            "observed_at_ms": observed_at_ms,
        },
        "coverage": coverage,
        "nodes_truncated": snapshot.nodes_truncated,
        "edges_truncated": snapshot.edges_truncated,
    }
    if asset_id is None:
        return {**evidence, "status": "missing", "asset_id": None, "reason": "no_selection"}
    asset = next((node for node in snapshot.nodes if node.asset_id == asset_id), None)
    if asset is None:
        return {**evidence, "status": "missing", "asset_id": asset_id, "reason": "asset_not_in_snapshot"}

    incident = [edge for edge in snapshot.edges if asset_id in (edge.source_id, edge.target_id)]
    advisories = project_graph_advisories(
        (asset_id,), advisory_associations, pack_state=coverage["intel_pack"] if coverage else "unavailable",
    )
    stored = snapshot.model_dump(mode="json")
    paths = compute_reachability(stored["nodes"], stored["edges"], source_id=asset_id)
    return {
        **evidence,
        "status": "found",
        "asset_id": asset_id,
        "asset": asset.model_dump(mode="json"),
        "connections": [edge.model_dump(mode="json") for edge in incident[:_MAX_INCIDENT_CONNECTIONS]],
        "connections_truncated": len(incident) > _MAX_INCIDENT_CONNECTIONS,
        "advisories": advisories,
        "reachability": {
            "targets": [{"asset_id": path["target_id"], "hops": len(path["asset_ids"]) - 1} for path in paths["paths"]],
            "truncated": paths["truncated"],
        },
    }
