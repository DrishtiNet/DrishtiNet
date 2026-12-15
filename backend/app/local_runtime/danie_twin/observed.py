"""
[INPUT]: A leased workspace snapshot, enrolled endpoint, cutoff, optional saved topology, and optional stored asset.
[OUTPUT]: Authenticated flow observations, a separate checkpoint, and reachability inferred from that checkpoint.
[POS]: Read-only Twin projection for the private DANIE graph route. A stored checkpoint supplies no observed edges.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from hashlib import sha256
import json
from typing import Literal, TypedDict

from ..danie_evidence.schema import _require_lease
from ..danie_runtime.errors import DanieRuntimeError
from ..danie_runtime.flow_reads import _MAX_UTC_MS, remote_graph
from ..evidence_graph_paths import compute_reachability
from ..topology_checkpoint import TopologyCheckpointError, read_topology_checkpoint


class _InferredPath(TypedDict):
    target_id: str
    asset_ids: list[str]
    connection_ids: list[str]


class _InferredReachability(TypedDict):
    checkpoint_id: str
    source_asset_id: str
    state: Literal["complete", "partial", "unavailable"]
    reason: Literal[
        "stored_coverage_partial", "checkpoint_unavailable", "asset_not_in_checkpoint", "stored_graph_unusable",
    ] | None
    paths: list[_InferredPath]


def valid_checkpoint_asset_id(value: object) -> bool:
    return (
        type(value) is str
        and 1 <= len(value) <= 128
        and all(not "\ud800" <= character <= "\udfff" for character in value)
    )


def read_twin_snapshot(connection, runtime, endpoint_id, cutoff_ms, checkpoint_id, *, now_ms, checkpoint_asset_id=None):
    runtime._live()
    runtime._endpoint(endpoint_id)
    _require_lease(connection, runtime.lease, allow_retired=False)
    if type(cutoff_ms) is not int or not 0 <= cutoff_ms <= min(now_ms, _MAX_UTC_MS):
        raise DanieRuntimeError("invalid_clock")
    if checkpoint_asset_id is not None and (
        checkpoint_id is None or not valid_checkpoint_asset_id(checkpoint_asset_id)
    ):
        raise DanieRuntimeError("invalid_danie_request")

    principal = runtime.principal
    enrolled = connection.execute(
        """SELECT 1 FROM endpoint_peers
           WHERE organization_id = ? AND endpoint_id = ? AND enrolled_at_ms <= ?""",
        (principal.organization_id, endpoint_id, cutoff_ms),
    ).fetchone()
    if enrolled is None:
        raise DanieRuntimeError("peer_not_found")

    observed = remote_graph(connection, principal.workspace_id, endpoint_id, cutoff_ms, include_provenance=True)
    if observed is None:
        observed = {
            "state": "unavailable", "reason": "no_flow_authorization_at_cutoff",
            "complete": False, "visible_ids": [], "evidence": [], "nodes": [], "edges": [],
            "partial_count": 0, "causal_state": "unavailable", "causal_reason": "missing_source",
        }
    checkpoint = _checkpoint(connection, principal.organization_id, checkpoint_id, cutoff_ms)
    snapshot = {
        "version": 1,
        "runtime_generation": runtime.generation,
        "endpoint_id": endpoint_id,
        "cutoff_ms": cutoff_ms,
        "observed": observed,
        "topology_checkpoint": checkpoint,
    }
    if checkpoint_asset_id is not None:
        snapshot["inferred_reachability"] = _infer_checkpoint(checkpoint, checkpoint_id, checkpoint_asset_id)
    canonical = json.dumps(snapshot, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return {**snapshot, "snapshot_digest": sha256(canonical.encode("ascii")).hexdigest()}


def _checkpoint(connection, organization_id, checkpoint_id, cutoff_ms):
    empty = {"state": "unavailable", "metadata": None, "graph": None}
    if checkpoint_id is None:
        return {**empty, "reason": "no_checkpoint_selected"}
    try:
        checkpoint = read_topology_checkpoint(connection, organization_id, checkpoint_id)
    except TopologyCheckpointError as error:
        if error.code == "invalid_snapshot_id":
            raise DanieRuntimeError(error.code) from error
        return {**empty, "reason": "checkpoint_unavailable"}
    if checkpoint["metadata"]["saved_at_ms"] > cutoff_ms:
        return {**empty, "reason": "checkpoint_unavailable"}
    return {"state": "stored", "reason": None, **checkpoint}


def _infer_checkpoint(checkpoint: dict, checkpoint_id: str, source_asset_id: str) -> _InferredReachability:
    unavailable: _InferredReachability = {
        "checkpoint_id": checkpoint_id,
        "source_asset_id": source_asset_id,
        "state": "unavailable",
        "reason": "checkpoint_unavailable",
        "paths": [],
    }
    graph = checkpoint["graph"]
    if graph is None:
        return unavailable
    if not any(node["asset_id"] == source_asset_id for node in graph["nodes"]):
        return {**unavailable, "reason": "asset_not_in_checkpoint"}
    try:
        reachability = compute_reachability(graph["nodes"], graph["edges"], source_id=source_asset_id)
    except ValueError:
        return {**unavailable, "reason": "stored_graph_unusable"}

    connections = {(edge["source_id"], edge["target_id"]): edge["connection_id"] for edge in graph["edges"]}
    paths: list[_InferredPath] = []
    for path in reachability["paths"]:
        asset_ids = path["asset_ids"]
        paths.append({
            "target_id": path["target_id"],
            "asset_ids": asset_ids,
            "connection_ids": [connections[pair] for pair in zip(asset_ids, asset_ids[1:])],
        })
    partial = graph["nodes_truncated"] or graph["edges_truncated"] or reachability["truncated"]
    return {
        "checkpoint_id": checkpoint_id,
        "source_asset_id": source_asset_id,
        "state": "partial" if partial else "complete",
        "reason": "stored_coverage_partial" if partial else None,
        "paths": paths,
    }
