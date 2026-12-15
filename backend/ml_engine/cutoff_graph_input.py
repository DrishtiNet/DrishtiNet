"""
[INPUT]: Uses cutoff-scoped asset ownership, timestamped evidence, and a caller-supplied feature contract.
[OUTPUT]: Provides build_cutoff_graph_input, shape-aligned graph data, and typed graph unavailability.
[POS]: Projects evidence for the optional ensemble graph input before artifact admission.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Literal

MAX_GRAPH_ASSETS = 200
MAX_GRAPH_EDGES = 1_000
MAX_NODE_OBSERVATIONS = 2_000
MAX_EDGE_OBSERVATIONS = 10_000
MAX_GRAPH_FEATURE_WIDTH = 128
_MAX_ID_LENGTH = 128
_FLOAT32_MAX = float.fromhex("0x1.fffffep+127")
_UTC_OFFSET = timedelta(0)

_FeatureRow = tuple[float, ...]
_EvidenceOrder = tuple[datetime, datetime, str, str]
_Rejection = Literal[
    "foreign_workspace", "invalid_provenance", "unowned_asset", "unknown_time",
    "invalid_time", "post_cutoff", "incompatible_features", "missing_features",
    "missing_node_features",
]
_UnavailableReason = Literal[
    "asset_limit", "node_observation_limit", "edge_observation_limit", "edge_limit",
    "conflicting_node_observation", "no_usable_nodes", "no_usable_edges",
]


@dataclass(frozen=True, slots=True)
class GraphProvenance:
    """Source and record identity with event time and first availability time in UTC."""

    workspace_id: str
    source_id: str
    observation_id: str
    observed_at: datetime | None
    available_at: datetime | None


@dataclass(frozen=True, slots=True)
class GraphNodeObservation:
    asset_id: str
    feature_schema: str
    features: tuple[float | None, ...] | None
    provenance: GraphProvenance


@dataclass(frozen=True, slots=True)
class GraphEdgeObservation:
    source_asset_id: str
    target_asset_id: str
    provenance: GraphProvenance


@dataclass(frozen=True, slots=True)
class GraphInputContext:
    workspace_id: str
    cutoff: datetime
    feature_schema: str
    state_dims: int
    schema_version: Literal[1] = 1


@dataclass(frozen=True, slots=True)
class GraphCoverage:
    """Scoped inventory, submitted observation counts, and selected evidence freshness."""

    owned_asset_count: int
    node_observation_count: int
    edge_observation_count: int
    node_count: int
    edge_count: int
    node_rejections: tuple[tuple[_Rejection, int], ...]
    edge_rejections: tuple[tuple[_Rejection, int], ...]
    oldest_observed_at: datetime | None
    newest_observed_at: datetime | None


@dataclass(frozen=True, slots=True)
class CutoffGraphInput:
    """One graph, with provenance aligned to feature rows and directed edge columns."""

    context: GraphInputContext
    coverage: GraphCoverage
    asset_ids: tuple[str, ...]
    x_graph: tuple[_FeatureRow, ...]
    edge_index: tuple[tuple[int, ...], tuple[int, ...]]
    batch: tuple[int, ...]
    node_provenance: tuple[GraphProvenance, ...]
    edge_provenance: tuple[GraphProvenance, ...]


@dataclass(frozen=True, slots=True)
class GraphUnavailable:
    context: GraphInputContext
    reason: _UnavailableReason
    coverage: GraphCoverage | None = None


def _valid_id(value: object) -> bool:
    return isinstance(value, str) and 0 < len(value) <= _MAX_ID_LENGTH


def _is_utc(value: object) -> bool:
    return isinstance(value, datetime) and value.utcoffset() == _UTC_OFFSET


def _evidence_order(
    provenance: GraphProvenance, context: GraphInputContext,
) -> _EvidenceOrder | _Rejection:
    if provenance.workspace_id != context.workspace_id:
        return "foreign_workspace"
    if not _valid_id(provenance.source_id) or not _valid_id(provenance.observation_id):
        return "invalid_provenance"
    observed, available = provenance.observed_at, provenance.available_at
    if observed is None or available is None:
        return "unknown_time"
    if not _is_utc(observed) or not _is_utc(available):
        return "invalid_time"
    if observed > context.cutoff or available > context.cutoff:
        return "post_cutoff"
    if available < observed:
        return "invalid_time"
    return observed, available, provenance.source_id, provenance.observation_id


def _feature_row(features: tuple[float | None, ...] | None, width: int) -> _FeatureRow | _Rejection:
    if features is None:
        return "missing_features"
    if len(features) != width:
        return "incompatible_features"
    row = []
    for value in features:
        if value is None:
            return "missing_features"
        if type(value) not in (int, float) or not -_FLOAT32_MAX <= value <= _FLOAT32_MAX:
            return "incompatible_features"
        row.append(0.0 if value == 0 else float(value))
    return tuple(row)


def build_cutoff_graph_input(
    *,
    workspace_id: str,
    cutoff: datetime,
    owned_asset_ids: Sequence[str],
    feature_schema: str,
    state_dims: int,
    node_observations: Sequence[GraphNodeObservation],
    edge_observations: Sequence[GraphEdgeObservation],
) -> CutoffGraphInput | GraphUnavailable:
    """Build one graph from authoritative workspace ownership as of the cutoff.

    The latest eligible observation wins by event time, availability time, source
    ID, then observation ID. A missing or invalid feature row in the requested
    schema drops the asset and its incident edges. Repeated observations contribute
    at most one feature row per asset and one edge per directed pair. A graph
    requires at least one observed edge. Caps fail closed.
    """
    if not _valid_id(workspace_id) or not _valid_id(feature_schema) or not _is_utc(cutoff):
        raise ValueError("Workspace ID, feature schema, and explicit UTC cutoff are required")
    if type(state_dims) is not int or not 0 < state_dims <= MAX_GRAPH_FEATURE_WIDTH:
        raise ValueError("Graph feature width is outside the supported range")
    context = GraphInputContext(workspace_id, cutoff, feature_schema, state_dims)
    if len(owned_asset_ids) > MAX_GRAPH_ASSETS:
        return GraphUnavailable(context, "asset_limit")
    if len(node_observations) > MAX_NODE_OBSERVATIONS:
        return GraphUnavailable(context, "node_observation_limit")
    if len(edge_observations) > MAX_EDGE_OBSERVATIONS:
        return GraphUnavailable(context, "edge_observation_limit")
    if isinstance(owned_asset_ids, str) or not all(_valid_id(asset_id) for asset_id in owned_asset_ids):
        raise ValueError("Owned asset IDs must be nonempty bounded strings")
    owned = set(owned_asset_ids)

    nodes: dict[str, tuple[_EvidenceOrder, _FeatureRow | _Rejection, GraphProvenance]] = {}
    conflicts: set[str] = set()
    node_rejections: Counter[_Rejection] = Counter()
    for observation in node_observations:
        order = _evidence_order(observation.provenance, context)
        if isinstance(order, str):
            node_rejections[order] += 1
            continue
        asset_id = observation.asset_id
        if not _valid_id(asset_id) or asset_id not in owned:
            node_rejections["unowned_asset"] += 1
            continue
        if observation.feature_schema != feature_schema:
            node_rejections["incompatible_features"] += 1
            continue
        row = _feature_row(observation.features, state_dims)
        if isinstance(row, str):
            node_rejections[row] += 1
        previous = nodes.get(asset_id)
        if previous is None or order > previous[0]:
            nodes[asset_id] = order, row, observation.provenance
            conflicts.discard(asset_id)
        elif order == previous[0] and row != previous[1]:
            conflicts.add(asset_id)
    if conflicts:
        return GraphUnavailable(context, "conflicting_node_observation")

    asset_ids = []
    x_graph = []
    node_provenance = []
    for asset_id, (_, row, provenance) in sorted(nodes.items()):
        if isinstance(row, tuple):
            asset_ids.append(asset_id)
            x_graph.append(row)
            node_provenance.append(provenance)
    indices = {asset_id: index for index, asset_id in enumerate(asset_ids)}

    edges: dict[tuple[int, int], tuple[_EvidenceOrder, GraphProvenance]] = {}
    edge_rejections: Counter[_Rejection] = Counter()
    for observation in edge_observations:
        order = _evidence_order(observation.provenance, context)
        if isinstance(order, str):
            edge_rejections[order] += 1
            continue
        source, target = observation.source_asset_id, observation.target_asset_id
        if any(not _valid_id(asset_id) or asset_id not in owned for asset_id in (source, target)):
            edge_rejections["unowned_asset"] += 1
            continue
        if source not in indices or target not in indices:
            edge_rejections["missing_node_features"] += 1
            continue
        edge = indices[source], indices[target]
        previous = edges.get(edge)
        if previous is None or order > previous[0]:
            edges[edge] = order, observation.provenance
            if len(edges) > MAX_GRAPH_EDGES:
                return GraphUnavailable(context, "edge_limit")

    ordered_edges = tuple(sorted(edges))
    edge_provenance = tuple(edges[edge][1] for edge in ordered_edges)
    observed_times = [
        provenance.observed_at for provenance in (*node_provenance, *edge_provenance)
        if provenance.observed_at is not None
    ]
    coverage = GraphCoverage(
        owned_asset_count=len(owned),
        node_observation_count=len(node_observations),
        edge_observation_count=len(edge_observations),
        node_count=len(asset_ids),
        edge_count=len(edges),
        node_rejections=tuple(sorted(node_rejections.items())),
        edge_rejections=tuple(sorted(edge_rejections.items())),
        oldest_observed_at=min(observed_times, default=None),
        newest_observed_at=max(observed_times, default=None),
    )
    if not asset_ids:
        return GraphUnavailable(context, "no_usable_nodes", coverage)
    if not ordered_edges:
        return GraphUnavailable(context, "no_usable_edges", coverage)
    return CutoffGraphInput(
        context=context,
        coverage=coverage,
        asset_ids=tuple(asset_ids),
        x_graph=tuple(x_graph),
        edge_index=(tuple(source for source, _ in ordered_edges), tuple(target for _, target in ordered_edges)),
        batch=(0,) * len(asset_ids),
        node_provenance=tuple(node_provenance),
        edge_provenance=edge_provenance,
    )
