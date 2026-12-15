"""
[INPUT]: Committed evidence records, stored checkpoints, and a caller-supplied graph state.
[OUTPUT]: A read-only projection of evidence ids, provenance, and explicit unavailable sections. Inferred evidence produces only inferred edges.
[POS]: Implements DN-G05. Display does not change firewall rules, routes, or processes.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Literal

from ml_engine.danie_graph.common import require_id, utc_datetime, valid_id

_GRAPH_STATES = frozenset({"available", "truncated", "unavailable"})


@dataclass(frozen=True, slots=True)
class TwinEvidence:
    evidence_id: str
    workspace_id: str
    source_id: str
    committed: bool
    generation: str | None = None
    observation_time: datetime | None = None
    available_at: datetime | None = None
    inferred: bool = False


@dataclass(frozen=True, slots=True)
class TwinCheckpoint:
    """A stored checkpoint. `saved_at` is save time and does not fill observation time."""

    checkpoint_id: str
    workspace_id: str
    evidence_ids: tuple[str, ...] = ()
    committed: bool = True
    saved_at: datetime | None = None
    observation_time: datetime | None = None


@dataclass(frozen=True, slots=True)
class TwinEdge:
    evidence_id: str
    source_node: str
    target_node: str
    relation: str


@dataclass(frozen=True, slots=True)
class ProjectedEvidence:
    evidence_id: str
    source_id: str
    workspace_id: str
    generation: str | None
    observation_time: datetime | Literal["unknown"]
    available_at: datetime | None
    inferred: bool


@dataclass(frozen=True, slots=True)
class ProjectedCheckpoint:
    checkpoint_id: str
    valid: Literal[True]
    observation_time: datetime | Literal["unknown"]
    checkpoint_save_time: datetime | None
    evidence_ids: tuple[str, ...]
    workspace_id: str


@dataclass(frozen=True, slots=True)
class ProjectedEdge:
    evidence_id: str
    source_id: str
    workspace_id: str
    source_node: str
    target_node: str
    relation: str
    observation_time: datetime | Literal["unknown"]
    available_at: datetime | None
    generation: str | None
    inferred: bool


@dataclass(frozen=True, slots=True)
class UnavailableItem:
    reason: str
    evidence_id: str | None = None
    checkpoint_id: str | None = None


@dataclass(frozen=True, slots=True)
class TwinProjection:
    schema_version: Literal[1]
    state: Literal["available", "unavailable"]
    reason: str | None
    workspace_id: str
    evidence: tuple[ProjectedEvidence, ...]
    checkpoints: tuple[ProjectedCheckpoint, ...]
    edges: tuple[ProjectedEdge, ...]
    unavailable: tuple[UnavailableItem, ...]
    omitted_uncommitted: int
    read_only: Literal[True] = True
    system_effects: tuple[str, ...] = ()
    prevention: Literal["not_claimed"] = "not_claimed"


def _observation_label(value: datetime | None) -> datetime | Literal["unknown"]:
    stamped = utc_datetime(value)
    if stamped is None:
        return "unknown"
    return stamped


def _require_text(value: object) -> bool:
    return valid_id(value)


def project_twin(
    *,
    workspace_id: str,
    evidence: Sequence[TwinEvidence],
    checkpoints: Sequence[TwinCheckpoint] = (),
    graph_state: str,
    graph_reason: str | None = None,
    graph_edges: Sequence[TwinEdge] = (),
) -> TwinProjection:
    """Project committed ids and provenance. Incomplete graph evidence stays unavailable.

    Old checkpoints with no observation time remain valid and are labeled
    `observation_time=unknown`. Save time is kept on a separate field.
    """
    workspace = require_id(workspace_id, "Workspace ID")
    if graph_state not in _GRAPH_STATES:
        raise ValueError("Graph state must be available, truncated, or unavailable")
    if isinstance(evidence, (str, bytes)) or not isinstance(evidence, Sequence):
        raise ValueError("Evidence must be a sequence")
    if isinstance(checkpoints, (str, bytes)) or not isinstance(checkpoints, Sequence):
        raise ValueError("Checkpoints must be a sequence")
    if isinstance(graph_edges, (str, bytes)) or not isinstance(graph_edges, Sequence):
        raise ValueError("Graph edges must be a sequence")

    unavailable: list[UnavailableItem] = []
    projected_evidence: list[ProjectedEvidence] = []
    committed_ids: dict[str, TwinEvidence] = {}
    omitted_uncommitted = 0
    for record in evidence:
        if not isinstance(record, TwinEvidence) or type(record.committed) is not bool:
            raise ValueError("Each evidence record must be TwinEvidence")
        if record.workspace_id != workspace:
            continue
        if record.committed is False:
            omitted_uncommitted += 1
            continue
        if not _require_text(record.evidence_id) or not _require_text(record.source_id):
            unavailable.append(UnavailableItem("incomplete_provenance", record.evidence_id or None))
            continue
        if record.generation is not None and not _require_text(record.generation):
            unavailable.append(UnavailableItem("incomplete_provenance", record.evidence_id))
            continue
        projected_evidence.append(ProjectedEvidence(
            evidence_id=record.evidence_id,
            source_id=record.source_id,
            workspace_id=workspace,
            generation=record.generation,
            observation_time=_observation_label(record.observation_time),
            available_at=utc_datetime(record.available_at),
            inferred=record.inferred,
        ))
        committed_ids[record.evidence_id] = record

    projected_checkpoints: list[ProjectedCheckpoint] = []
    for checkpoint in checkpoints:
        if not isinstance(checkpoint, TwinCheckpoint) or type(checkpoint.committed) is not bool:
            raise ValueError("Each checkpoint must be TwinCheckpoint")
        if checkpoint.workspace_id != workspace or checkpoint.committed is False:
            continue
        if not _require_text(checkpoint.checkpoint_id):
            unavailable.append(UnavailableItem("incomplete_checkpoint"))
            continue
        linked: list[str] = []
        for evidence_id in checkpoint.evidence_ids:
            if evidence_id in committed_ids:
                linked.append(evidence_id)
            else:
                unavailable.append(UnavailableItem(
                    "unresolved_evidence", evidence_id=evidence_id if valid_id(evidence_id) else None,
                    checkpoint_id=checkpoint.checkpoint_id,
                ))
        projected_checkpoints.append(ProjectedCheckpoint(
            checkpoint_id=checkpoint.checkpoint_id,
            valid=True,
            observation_time=_observation_label(checkpoint.observation_time),
            checkpoint_save_time=utc_datetime(checkpoint.saved_at),
            evidence_ids=tuple(sorted(set(linked))),
            workspace_id=workspace,
        ))

    projected_edges: list[ProjectedEdge] = []
    if graph_state != "available":
        graph_unavailable_reason = graph_reason or graph_state
        unavailable.append(UnavailableItem(graph_unavailable_reason))
    else:
        for edge in graph_edges:
            if not isinstance(edge, TwinEdge):
                raise ValueError("Each graph edge must be TwinEdge")
            record = committed_ids.get(edge.evidence_id)
            if record is None:
                unavailable.append(UnavailableItem("uncommitted_edge", edge.evidence_id))
                continue
            if not _require_text(edge.source_node) or not _require_text(edge.target_node):
                unavailable.append(UnavailableItem("incomplete_edge", edge.evidence_id))
                continue
            if edge.relation not in ("observed", "inferred"):
                unavailable.append(UnavailableItem("incomplete_edge", edge.evidence_id))
                continue
            inferred = record.inferred or edge.relation == "inferred"
            projected_edges.append(ProjectedEdge(
                evidence_id=record.evidence_id,
                source_id=record.source_id,
                workspace_id=workspace,
                source_node=edge.source_node,
                target_node=edge.target_node,
                relation="inferred" if inferred else "observed",
                observation_time=_observation_label(record.observation_time),
                available_at=utc_datetime(record.available_at),
                generation=record.generation,
                inferred=inferred,
            ))
        graph_unavailable_reason = None if projected_edges else "no_committed_edges"
        if graph_unavailable_reason is not None:
            unavailable.append(UnavailableItem(graph_unavailable_reason))

    state: Literal["available", "unavailable"] = "available" if graph_unavailable_reason is None else "unavailable"
    reason = None if state == "available" else graph_unavailable_reason
    return TwinProjection(
        schema_version=1,
        state=state,
        reason=reason,
        workspace_id=workspace,
        evidence=tuple(sorted(projected_evidence, key=lambda item: item.evidence_id)),
        checkpoints=tuple(sorted(projected_checkpoints, key=lambda item: item.checkpoint_id)),
        edges=tuple(sorted(projected_edges, key=lambda item: (item.evidence_id, item.source_node, item.target_node))),
        unavailable=tuple(unavailable),
        omitted_uncommitted=omitted_uncommitted,
    )
