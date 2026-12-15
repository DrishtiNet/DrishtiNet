"""
[INPUT]: Uses Pydantic and scoped stored asset and connection records supplied by the caller.
[OUTPUT]: Defines the immutable v1 evidence graph and its content-addressed snapshot builder.
[POS]: Gives local runtime readers a shared identity and validation boundary for stored topology.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import json
from hashlib import sha256
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

MAX_EVIDENCE_GRAPH_NODES = 200
MAX_EVIDENCE_GRAPH_EDGES = 1000

_Identity = Annotated[str, Field(min_length=1, max_length=128)]
_Label = Annotated[str, Field(min_length=1, max_length=255)]
_Kind = Annotated[str, Field(min_length=1, max_length=50)]
_Cents = Annotated[str, Field(max_length=20, pattern=r"^(0|[1-9][0-9]*)$")]
_SnapshotId = Annotated[str, Field(min_length=64, max_length=64, pattern=r"^[0-9a-f]{64}$")]


class EvidenceGraphNode(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", frozen=True, revalidate_instances="always")

    asset_id: _Identity
    label: _Label
    kind: _Kind
    recorded_exposed: bool | None
    asset_value_cents: _Cents | None


class EvidenceGraphEdge(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", frozen=True, revalidate_instances="always")

    connection_id: _Identity
    source_id: _Identity
    target_id: _Identity
    evidence: Literal["stored_connection"]


class _EvidenceGraphContent(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", frozen=True, revalidate_instances="always")

    schema_version: Literal[1]
    nodes: Annotated[tuple[EvidenceGraphNode, ...], Field(max_length=MAX_EVIDENCE_GRAPH_NODES)]
    edges: Annotated[tuple[EvidenceGraphEdge, ...], Field(max_length=MAX_EVIDENCE_GRAPH_EDGES)]
    nodes_truncated: bool
    edges_truncated: bool

    @field_validator("schema_version", mode="before")
    @classmethod
    def _validate_version_type(cls, value: object) -> object:
        if type(value) is not int:
            raise ValueError("Schema version must be an integer.")
        return value

    @field_validator("nodes", "edges", mode="before")
    @classmethod
    def _freeze_arrays(cls, value: object) -> object:
        return tuple(value) if isinstance(value, list) else value


def _fingerprint(content: dict[str, object]) -> str:
    encoded = json.dumps(content, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return sha256(encoded.encode("utf-8")).hexdigest()


class StoredEvidenceGraph(_EvidenceGraphContent):
    snapshot_id: _SnapshotId

    @model_validator(mode="after")
    def _validate_graph(self) -> StoredEvidenceGraph:
        asset_ids = [node.asset_id for node in self.nodes]
        connection_ids = [edge.connection_id for edge in self.edges]
        known_assets = set(asset_ids)
        if len(known_assets) != len(asset_ids):
            raise ValueError("Asset IDs must be unique.")
        if len(set(connection_ids)) != len(connection_ids):
            raise ValueError("Connection IDs must be unique.")
        if asset_ids != sorted(asset_ids) or connection_ids != sorted(connection_ids):
            raise ValueError("Nodes and edges must be sorted by their IDs.")

        pairs = {(edge.source_id, edge.target_id) for edge in self.edges}
        if len(pairs) != len(self.edges):
            raise ValueError("Each directed asset pair may have only one connection.")
        if any(source not in known_assets or target not in known_assets for source, target in pairs):
            raise ValueError("Connection endpoints must reference graph assets.")

        if self.snapshot_id != _fingerprint(self.model_dump(mode="json", exclude={"snapshot_id"})):
            raise ValueError("Snapshot ID must match the graph content fingerprint.")
        return self


def build_stored_evidence_graph(
    *,
    nodes: list[EvidenceGraphNode | dict[str, object]] | tuple[EvidenceGraphNode | dict[str, object], ...],
    edges: list[EvidenceGraphEdge | dict[str, object]] | tuple[EvidenceGraphEdge | dict[str, object], ...],
    nodes_truncated: bool,
    edges_truncated: bool,
) -> StoredEvidenceGraph:
    """Validate input, order records by identity, and fingerprint the v1 graph."""
    content = _EvidenceGraphContent.model_validate(
        {
            "schema_version": 1,
            "nodes": nodes,
            "edges": edges,
            "nodes_truncated": nodes_truncated,
            "edges_truncated": edges_truncated,
        }
    ).model_dump(mode="json")
    content["nodes"].sort(key=lambda node: node["asset_id"])
    content["edges"].sort(key=lambda edge: edge["connection_id"])
    return StoredEvidenceGraph.model_validate({**content, "snapshot_id": _fingerprint(content)})
