"""
[INPUT]: Uses stored graph counts, graph and path truncation flags, a committed counter-window timestamp, and local intel pack state.
[OUTPUT]: project_evidence_graph_coverage returns the coverage states for the supplied evidence.
[POS]: Projects coverage from evidence supplied by local runtime callers.
[PROTOCOL]: Update this header on change, then check AGENTS.md

Observed interface counters establish sampling coverage only. They establish
neither a topology link nor connectivity during missing intervals.
"""
from typing import Literal, TypedDict

_MAX_I64 = (1 << 63) - 1
_Topology = Literal["empty", "assets_only", "stored_connections", "partial"]
_IntelPackState = Literal["fresh", "stale", "missing", "unavailable"]


class EvidenceGraphCoverage(TypedDict):
    topology: _Topology
    paths: Literal["bounded", "truncated"]
    counter_coverage: Literal["observed", "unavailable"]
    last_counter_interval_at_ms: int | None
    intel_pack: _IntelPackState


def project_evidence_graph_coverage(
    *,
    node_count: int,
    edge_count: int,
    graph_truncated: bool,
    paths_truncated: bool,
    intel_pack: _IntelPackState,
    last_counter_interval_at_ms: int | None = None,
) -> EvidenceGraphCoverage:
    """Return coverage for a stored graph snapshot. Reject invalid evidence with ValueError."""
    if type(node_count) is not int or node_count < 0:
        raise ValueError("Node count must be a nonnegative integer.")
    if type(edge_count) is not int or not 0 <= edge_count <= node_count ** 2:
        raise ValueError("Edge count must fit the number of directed asset pairs.")
    if type(graph_truncated) is not bool or type(paths_truncated) is not bool:
        raise ValueError("Truncation flags must be booleans.")
    if last_counter_interval_at_ms is not None and (
        type(last_counter_interval_at_ms) is not int
        or not 0 <= last_counter_interval_at_ms <= _MAX_I64
    ):
        raise ValueError("Counter timestamp must be nonnegative signed 64-bit epoch milliseconds.")
    if intel_pack not in ("fresh", "stale", "missing", "unavailable"):
        raise ValueError("Invalid local intel pack state.")

    topology: _Topology
    if graph_truncated:
        topology = "partial"
    elif edge_count:
        topology = "stored_connections"
    elif node_count:
        topology = "assets_only"
    else:
        topology = "empty"

    return {
        "topology": topology,
        "paths": "truncated" if paths_truncated else "bounded",
        "counter_coverage": "observed" if last_counter_interval_at_ms is not None else "unavailable",
        "last_counter_interval_at_ms": last_counter_interval_at_ms,
        "intel_pack": intel_pack,
    }
