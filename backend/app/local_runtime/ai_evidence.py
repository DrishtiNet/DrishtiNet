"""
[INPUT]: Uses the caller's scoped SQLite read, stored asset vulnerabilities, and the L17 snapshot.
[OUTPUT]: Projects bounded remediation model input and separate trusted validation evidence.
[POS]: Admits stored evidence for L18 operation selection within the local runtime.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

import json
from hashlib import sha256
from sqlite3 import Connection

from .counterfactual_contract import CounterfactualOperation
from .evidence_graph_contract import build_stored_evidence_graph
from .evidence_graph_coverage import EvidenceGraphCoverage, project_evidence_graph_coverage
from .evidence_graph_paths import compute_reachability
from .evidence_graph_snapshot import project_evidence_graph
from .telemetry_coverage import read_coverage_page

_MAX_CANDIDATES = 8
_POLICY_REVISION = 1

_SCOPED_FINDING = """
    SELECT f.detected_at, f.id, f.org_id, f.asset_id, f.vulnerability_id,
           f.service_id, f.status, f.resolved_at
    FROM main.asset_vulnerabilities AS f
    JOIN main.assets AS a ON a.id = f.asset_id AND a.org_id = f.org_id
    WHERE f.org_id = :org_id AND f.id = :finding_id AND f.asset_id = :asset_id
        AND f.status = 'open'
"""

def _read_coverage(session: Connection, org_id: str, graph: dict) -> EvidenceGraphCoverage:
    installation = session.execute(
        "SELECT installation_id FROM main.workspace_meta WHERE singleton = 1 AND organization_id = ?",
        (org_id,),
    ).fetchone()
    windows = read_coverage_page(session, org_id, installation[0], limit=1)["windows"] if installation else []
    paths = compute_reachability(graph["nodes"], graph["edges"])
    return project_evidence_graph_coverage(
        node_count=len(graph["nodes"]),
        edge_count=len(graph["edges"]),
        graph_truncated=graph["nodes_truncated"] or graph["edges_truncated"],
        paths_truncated=paths["truncated"],
        intel_pack="unavailable",
        last_counter_interval_at_ms=windows[0]["observed_at_ms"] if windows else None,
    )


def project_remediation_evidence(
    session: Connection, org_id: str, *, finding_id: str, asset_id: str, snapshot_id: str,
) -> dict:
    """Read detached evidence. The caller ends the scoped read before inference."""
    finding = session.execute(
        _SCOPED_FINDING, {"org_id": org_id, "finding_id": finding_id, "asset_id": asset_id},
    ).fetchone()
    if finding is None:
        return {"status": "inaccessible_selection"}

    stored = project_evidence_graph(session, org_id)
    graph = build_stored_evidence_graph(**stored)
    if snapshot_id != graph.snapshot_id:
        return {"status": "stale_snapshot"}
    asset = next((node for node in graph.nodes if node.asset_id == asset_id), None)
    if asset is None:
        if graph.nodes_truncated:
            return {"status": "evidence_gap", "limitation_codes": ["nodes_truncated"]}
        return {"status": "inaccessible_selection"}

    finding_ref, asset_ref = "f1", "a1"
    reference_kinds = {finding_ref: "finding", asset_ref: "asset"}
    reference_ids = {finding_ref: finding_id, asset_ref: asset_id}
    pairs: list[tuple[CounterfactualOperation, str]] = []
    if asset.recorded_exposed is True:
        pairs.append(("remove_recorded_exposure", asset_ref))

    incident_edges = [edge for edge in graph.edges if asset_id in (edge.source_id, edge.target_id)]
    remaining = _MAX_CANDIDATES - len(pairs)
    connections = []
    for index, edge in enumerate(incident_edges[:remaining], start=1):
        ref = f"c{index}"
        if edge.source_id == edge.target_id:
            direction = "self"
        elif edge.source_id == asset_id:
            direction = "outgoing"
        else:
            direction = "incoming"
        connections.append({"ref": ref, "direction": direction})
        reference_kinds[ref] = "connection"
        reference_ids[ref] = edge.connection_id
        pairs.append(("block_recorded_connection", ref))

    coverage = _read_coverage(session, org_id, stored)
    limitations = ["product_version_unverified", "advisory_pack_unavailable"]
    asset_facts: dict[str, str | bool] = {"ref": asset_ref}
    if asset.recorded_exposed is None:
        limitations.append("exposure_unknown")
    else:
        asset_facts["recorded_exposed"] = asset.recorded_exposed
    if graph.nodes_truncated:
        limitations.append("nodes_truncated")
    if graph.edges_truncated:
        limitations.append("edges_truncated")
    if coverage["paths"] == "truncated":
        limitations.append("paths_truncated")
    if coverage["counter_coverage"] == "unavailable":
        limitations.append("counter_coverage_unavailable")
    if len(incident_edges) > remaining:
        limitations.append("candidate_cap")
    if not pairs:
        return {"status": "evidence_gap", "limitation_codes": [*limitations, "no_eligible_targets"]}

    finding_bytes = json.dumps(tuple(finding), ensure_ascii=True, separators=(",", ":")).encode("ascii")
    return {
        "status": "ready",
        "model_input": {
            "schema_version": 1,
            "finding": {"ref": finding_ref, "status": "open"},
            "asset": asset_facts,
            "connections": connections,
            "eligible_pairs": [{"operation_id": operation, "target_ref": ref} for operation, ref in pairs],
            "limitation_codes": limitations,
        },
        "validation_context": {
            "reference_kinds": reference_kinds,
            "reference_ids": reference_ids,
            "allowed_pairs": frozenset(pairs),
            "finding_ref": finding_ref,
            "asset_ref": asset_ref,
            "org_id": org_id,
            "snapshot_id": graph.snapshot_id,
            "graph_schema_version": graph.schema_version,
            "finding_digest": sha256(finding_bytes).hexdigest(),
            "finding_detected_at": finding[0],
            "policy_revision": _POLICY_REVISION,
            "nodes_truncated": graph.nodes_truncated,
            "edges_truncated": graph.edges_truncated,
            "coverage": coverage,
        },
    }
