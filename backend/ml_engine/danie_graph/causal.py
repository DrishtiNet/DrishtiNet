"""
[INPUT]: Timestamped directed relation events, a workspace generation, and a UTC cutoff.
[OUTPUT]: A capped causal graph snapshot, or an explicit unavailable graph.
[POS]: Builds DN-G01 relationship evidence without synthesizing owned-asset feature rows.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from ipaddress import ip_address
from typing import Literal

from .common import LIMITS, canonical_digest, require_id, require_utc, stamp, valid_id

MAX_GRAPH_NODES = 256
MAX_GRAPH_EDGES = 512
MAX_RELATION_EVENTS = 10_000

NODE_KINDS = (
    "declared_policy",
    "enrolled_endpoint",
    "gateway_attributed",
    "inferred_relation",
    "unknown_remote",
)
_RELATIONS = frozenset({"observed", "inferred"})
_EVIDENCE_KINDS = frozenset({"flow", "counter", "checkpoint"})
_NodeKey = tuple[str, str]
_EdgeKey = tuple[_NodeKey, _NodeKey, str]
_Rank = tuple[datetime, datetime, str]


@dataclass(frozen=True, slots=True)
class NodeRef:
    """Identity supplied with an event. An IP address is not an enrolled device."""

    kind: str
    stable_id: str
    ip_only: bool = False


@dataclass(frozen=True, slots=True)
class RelationEvent:
    """One directed relation. Checkpoint save time is ignored as observation time."""

    workspace_id: str
    generation: str
    source: NodeRef
    target: NodeRef
    relation: str
    observation_end: datetime | None
    available_at: datetime | None
    observation_id: str
    evidence_kind: str
    category: str | None = None
    checkpoint_saved_at: datetime | None = None


@dataclass(frozen=True, slots=True)
class GraphNode:
    kind: str
    stable_id: str
    ip_only: bool


@dataclass(frozen=True, slots=True)
class GraphEdge:
    source: GraphNode
    target: GraphNode
    relation: str
    observation_id: str
    observation_end: datetime
    available_at: datetime
    evidence_kind: str
    category: str | None


@dataclass(frozen=True, slots=True)
class GraphCoverage:
    submitted_events: int
    admitted_events: int
    admitted_node_count: int
    admitted_edge_count: int
    node_count: int
    edge_count: int
    unknown_count: int
    observed_edges: int
    inferred_edges: int
    truncated: bool
    complete: bool
    source_present: bool
    omitted_by_cap: int
    rejections: tuple[tuple[str, int], ...]


@dataclass(frozen=True, slots=True)
class CausalGraph:
    """Eligible relations at or before cutoff. `complete` is false when the source or snapshot is partial."""

    schema_version: Literal[1]
    state: Literal["available", "truncated", "unavailable"]
    reason: str | None
    workspace_id: str
    generation: str
    cutoff: datetime
    nodes: tuple[GraphNode, ...]
    edges: tuple[GraphEdge, ...]
    coverage: GraphCoverage
    unknown_count: int
    digest: str
    complete: bool
    limits: tuple[str, ...] = LIMITS


def _is_ip(value: str) -> bool:
    try:
        ip_address(value)
    except ValueError:
        return False
    return True


def _node_problem(node: object) -> str | None:
    if not isinstance(node, NodeRef) or type(node.ip_only) is not bool:
        return "ambiguous_identity"
    if node.kind not in NODE_KINDS or not valid_id(node.stable_id):
        return "ambiguous_identity"
    address_identity = node.ip_only or _is_ip(node.stable_id)
    if address_identity and node.kind != "unknown_remote":
        return "ambiguous_identity"
    return None


def _category_problem(category: object) -> bool:
    return category is not None and not valid_id(category)


def _event_rejection(event: RelationEvent, workspace_id: str, generation: str, cutoff: datetime) -> str | None:
    if event.workspace_id != workspace_id:
        return "foreign_workspace"
    if event.generation != generation:
        return "stale_generation"
    if event.evidence_kind == "counter":
        return "counter_only"
    if event.evidence_kind == "checkpoint":
        return "checkpoint_not_observation"
    if event.evidence_kind not in _EVIDENCE_KINDS:
        return "unsupported_evidence"
    source_problem = _node_problem(event.source)
    if source_problem is not None:
        return source_problem
    target_problem = _node_problem(event.target)
    if target_problem is not None:
        return target_problem
    if event.relation not in _RELATIONS:
        return "invalid_relation"
    if not valid_id(event.observation_id) or _category_problem(event.category):
        return "invalid_evidence"
    observed = event.observation_end
    available = event.available_at
    if observed is None or available is None:
        return "unknown_time"
    if require_utc(observed, "observation end") != observed or require_utc(available, "availability") != available:
        return "invalid_time"
    if available < observed:
        return "invalid_time"
    if observed > cutoff or available > cutoff:
        return "post_cutoff"
    return None


def _node_key(node: NodeRef) -> _NodeKey:
    return node.kind, node.stable_id


def _graph_node(node: NodeRef) -> GraphNode:
    address_identity = node.ip_only or _is_ip(node.stable_id)
    return GraphNode(node.kind, node.stable_id, address_identity)


def _edge_from(event: RelationEvent) -> GraphEdge:
    assert event.observation_end is not None and event.available_at is not None
    return GraphEdge(
        source=_graph_node(event.source),
        target=_graph_node(event.target),
        relation=event.relation,
        observation_id=event.observation_id,
        observation_end=event.observation_end,
        available_at=event.available_at,
        evidence_kind=event.evidence_kind,
        category=event.category,
    )


def _coverage(
    *,
    submitted: int,
    admitted_events: int,
    admitted_nodes: int,
    admitted_edges: int,
    nodes: Sequence[GraphNode],
    edges: Sequence[GraphEdge],
    truncated: bool,
    complete: bool,
    source_present: bool,
    rejections: Counter[str],
) -> GraphCoverage:
    unknown = sum(node.kind == "unknown_remote" for node in nodes)
    return GraphCoverage(
        submitted_events=submitted,
        admitted_events=admitted_events,
        admitted_node_count=admitted_nodes,
        admitted_edge_count=admitted_edges,
        node_count=len(nodes),
        edge_count=len(edges),
        unknown_count=unknown,
        observed_edges=sum(edge.relation == "observed" for edge in edges),
        inferred_edges=sum(edge.relation == "inferred" for edge in edges),
        truncated=truncated,
        complete=complete,
        source_present=source_present,
        omitted_by_cap=admitted_edges - len(edges),
        rejections=tuple(sorted(rejections.items())),
    )


def _payload(graph: CausalGraph) -> dict[str, object]:
    def node_payload(node: GraphNode) -> dict[str, object]:
        return {"ip_only": node.ip_only, "kind": node.kind, "stable_id": node.stable_id}

    return {
        "complete": graph.complete,
        "coverage": {
            "admitted_edge_count": graph.coverage.admitted_edge_count,
            "admitted_events": graph.coverage.admitted_events,
            "admitted_node_count": graph.coverage.admitted_node_count,
            "complete": graph.coverage.complete,
            "edge_count": graph.coverage.edge_count,
            "inferred_edges": graph.coverage.inferred_edges,
            "node_count": graph.coverage.node_count,
            "observed_edges": graph.coverage.observed_edges,
            "omitted_by_cap": graph.coverage.omitted_by_cap,
            "rejections": [list(item) for item in graph.coverage.rejections],
            "source_present": graph.coverage.source_present,
            "submitted_events": graph.coverage.submitted_events,
            "truncated": graph.coverage.truncated,
            "unknown_count": graph.coverage.unknown_count,
        },
        "cutoff": stamp(graph.cutoff),
        "edge_cap": MAX_GRAPH_EDGES,
        "edges": [
            {
                "available_at": stamp(edge.available_at),
                "category": edge.category,
                "evidence_kind": edge.evidence_kind,
                "observation_end": stamp(edge.observation_end),
                "observation_id": edge.observation_id,
                "relation": edge.relation,
                "source": node_payload(edge.source),
                "target": node_payload(edge.target),
            }
            for edge in graph.edges
        ],
        "generation": graph.generation,
        "node_cap": MAX_GRAPH_NODES,
        "nodes": [node_payload(node) for node in graph.nodes],
        "reason": graph.reason,
        "schema_version": graph.schema_version,
        "state": graph.state,
        "unknown_count": graph.unknown_count,
        "workspace_id": graph.workspace_id,
    }


def _finish(
    *,
    state: Literal["available", "truncated", "unavailable"],
    reason: str | None,
    workspace_id: str,
    generation: str,
    cutoff: datetime,
    nodes: tuple[GraphNode, ...],
    edges: tuple[GraphEdge, ...],
    coverage: GraphCoverage,
) -> CausalGraph:
    graph = CausalGraph(
        schema_version=1,
        state=state,
        reason=reason,
        workspace_id=workspace_id,
        generation=generation,
        cutoff=cutoff,
        nodes=nodes,
        edges=edges,
        coverage=coverage,
        unknown_count=coverage.unknown_count,
        digest="",
        complete=coverage.complete,
    )
    digest = canonical_digest(_payload(graph))  # type: ignore[arg-type]
    return CausalGraph(
        schema_version=1,
        state=state,
        reason=reason,
        workspace_id=workspace_id,
        generation=generation,
        cutoff=cutoff,
        nodes=nodes,
        edges=edges,
        coverage=coverage,
        unknown_count=coverage.unknown_count,
        digest=digest,
        complete=coverage.complete,
    )


def _unavailable(
    *,
    reason: str,
    workspace_id: str,
    generation: str,
    cutoff: datetime,
    submitted: int,
    source_present: bool,
    rejections: Counter[str] | None = None,
) -> CausalGraph:
    coverage = _coverage(
        submitted=submitted,
        admitted_events=0,
        admitted_nodes=0,
        admitted_edges=0,
        nodes=(),
        edges=(),
        truncated=False,
        complete=False,
        source_present=source_present,
        rejections=rejections or Counter(),
    )
    return _finish(
        state="unavailable",
        reason=reason,
        workspace_id=workspace_id,
        generation=generation,
        cutoff=cutoff,
        nodes=(),
        edges=(),
        coverage=coverage,
    )


def _select(edges: Sequence[GraphEdge]) -> tuple[tuple[GraphNode, ...], tuple[GraphEdge, ...], bool]:
    """Keep a deterministic node cap, then a deterministic edge cap."""
    node_order: dict[_NodeKey, GraphNode] = {}
    for edge in edges:
        node_order[(edge.source.kind, edge.source.stable_id)] = edge.source
        node_order[(edge.target.kind, edge.target.stable_id)] = edge.target
    ordered_nodes = [node_order[key] for key in sorted(node_order)]
    truncated = len(ordered_nodes) > MAX_GRAPH_NODES
    if truncated:
        kept = {(node.kind, node.stable_id) for node in ordered_nodes[:MAX_GRAPH_NODES]}
        selected = [
            edge for edge in edges
            if (edge.source.kind, edge.source.stable_id) in kept
            and (edge.target.kind, edge.target.stable_id) in kept
        ]
    else:
        selected = list(edges)
    selected.sort(key=lambda edge: (
        edge.source.kind,
        edge.source.stable_id,
        edge.target.kind,
        edge.target.stable_id,
        edge.relation,
        edge.observation_id,
    ))
    if len(selected) > MAX_GRAPH_EDGES:
        truncated = True
        selected = selected[:MAX_GRAPH_EDGES]
    retained: dict[_NodeKey, GraphNode] = {}
    for edge in selected:
        retained[(edge.source.kind, edge.source.stable_id)] = edge.source
        retained[(edge.target.kind, edge.target.stable_id)] = edge.target
    nodes = tuple(retained[key] for key in sorted(retained))
    return nodes, tuple(selected), truncated


def build_causal_graph(
    *,
    workspace_id: str,
    generation: str,
    cutoff: datetime,
    source_present: bool,
    events: Sequence[RelationEvent],
) -> CausalGraph:
    """Project directed relations that were observed and available at or before `cutoff`.

    A missing flow source returns an unavailable graph. It does not return an empty
    graph marked complete. IP-only identities stay `unknown_remote`. Counter totals
    and checkpoint save times do not create edges. Node and edge caps are 256 and 512.
    """
    workspace = require_id(workspace_id, "Workspace ID")
    current_generation = require_id(generation, "Generation")
    cutoff_at = require_utc(cutoff, "Cutoff")
    if type(source_present) is not bool:
        raise ValueError("Source presence must be true or false")
    if isinstance(events, (str, bytes)) or not isinstance(events, Sequence):
        raise ValueError("Relation events must be a sequence")
    submitted = len(events)
    if source_present is False:
        return _unavailable(
            reason="missing_source",
            workspace_id=workspace,
            generation=current_generation,
            cutoff=cutoff_at,
            submitted=submitted,
            source_present=False,
        )
    if submitted > MAX_RELATION_EVENTS:
        return _unavailable(
            reason="event_limit",
            workspace_id=workspace,
            generation=current_generation,
            cutoff=cutoff_at,
            submitted=submitted,
            source_present=True,
        )

    rejections: Counter[str] = Counter()
    by_observation: dict[str, list[tuple[_EdgeKey, _Rank, RelationEvent]]] = {}
    for event in events:
        if not isinstance(event, RelationEvent):
            raise ValueError("Each relation must be a RelationEvent")
        try:
            reason = _event_rejection(event, workspace, current_generation, cutoff_at)
        except ValueError:
            reason = "invalid_time"
        if reason is not None:
            rejections[reason] += 1
            continue
        assert event.observation_end is not None and event.available_at is not None
        key = (_node_key(event.source), _node_key(event.target), event.relation)
        rank = (event.observation_end, event.available_at, event.observation_id)
        by_observation.setdefault(event.observation_id, []).append((key, rank, event))

    winners: dict[_EdgeKey, tuple[_Rank, RelationEvent]] = {}
    for observation_id, grouped in by_observation.items():
        signatures = {
            (key, event.category, event.evidence_kind, event.relation, rank)
            for key, rank, event in grouped
        }
        if len(signatures) > 1:
            rejections["contradictory"] += len(grouped)
            continue
        key, rank, event = grouped[0]
        previous = winners.get(key)
        if previous is None or rank > previous[0]:
            winners[key] = rank, event
        elif rank == previous[0] and event.category != previous[1].category:
            rejections["contradictory"] += 1
            winners.pop(key)

    admitted = tuple(
        _edge_from(event)
        for _, event in sorted(winners.values(), key=lambda item: (
            item[1].source.kind,
            item[1].source.stable_id,
            item[1].target.kind,
            item[1].target.stable_id,
            item[1].relation,
            item[1].observation_id,
        ))
    )
    admitted_nodes = {
        (edge.source.kind, edge.source.stable_id) for edge in admitted
    } | {
        (edge.target.kind, edge.target.stable_id) for edge in admitted
    }
    if not admitted:
        return _unavailable(
            reason="no_eligible_relations",
            workspace_id=workspace,
            generation=current_generation,
            cutoff=cutoff_at,
            submitted=submitted,
            source_present=True,
            rejections=rejections,
        )

    nodes, edges, truncated = _select(admitted)
    if not edges:
        return _unavailable(
            reason="cap_excluded_relations",
            workspace_id=workspace,
            generation=current_generation,
            cutoff=cutoff_at,
            submitted=submitted,
            source_present=True,
            rejections=rejections,
        )
    state: Literal["available", "truncated"] = "truncated" if truncated else "available"
    coverage = _coverage(
        submitted=submitted,
        admitted_events=len(admitted),
        admitted_nodes=len(admitted_nodes),
        admitted_edges=len(admitted),
        nodes=nodes,
        edges=edges,
        truncated=truncated,
        complete=not truncated,
        source_present=True,
        rejections=rejections,
    )
    return _finish(
        state=state,
        reason="truncated" if truncated else None,
        workspace_id=workspace,
        generation=current_generation,
        cutoff=cutoff_at,
        nodes=nodes,
        edges=edges,
        coverage=coverage,
    )
