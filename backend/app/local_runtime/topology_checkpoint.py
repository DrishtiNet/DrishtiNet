"""
[INPUT]: Uses the leased SQLite writer, workspace organization, and stored evidence graph projection.
[OUTPUT]: Defines schema v7 and scoped checkpoint save, list, and read operations.
[POS]: Persists immutable topology content for desktop history and comparison.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

import re
import sqlite3
from typing import Literal, TypedDict

from pydantic import ValidationError

from .evidence_graph_contract import (
    MAX_EVIDENCE_GRAPH_EDGES,
    MAX_EVIDENCE_GRAPH_NODES,
    StoredEvidenceGraph,
    build_stored_evidence_graph,
)
from .evidence_graph_snapshot import project_evidence_graph

_CHECKPOINT_LIMIT = 32
# The graph contract permits up to six JSON bytes per character in bounded strings.
_MAX_PAYLOAD_BYTES = 3 * 1024 * 1024
_MAX_SAVED_AT_MS = (1 << 63) - 1
_SNAPSHOT_ID = re.compile(r"[0-9a-f]{64}")
_METADATA_COLUMNS = "snapshot_id, saved_at_ms, node_count, edge_count, nodes_truncated, edges_truncated"
_WORKSPACE_ORGANIZATION = "(SELECT organization_id FROM main.workspace_meta WHERE singleton = 1 AND organization_id = ?)"

TOPOLOGY_CHECKPOINT_VERSION = 7
TOPOLOGY_CHECKPOINT_SCHEMA_V7: tuple[str, ...] = (
    f"""
    CREATE TABLE topology_checkpoints (
        organization_id TEXT NOT NULL REFERENCES workspace_meta(organization_id),
        snapshot_id TEXT NOT NULL CHECK (length(snapshot_id) = 64 AND snapshot_id NOT GLOB '*[^0-9a-f]*'),
        saved_at_ms INTEGER NOT NULL CHECK (typeof(saved_at_ms) = 'integer' AND saved_at_ms >= 0),
        node_count INTEGER NOT NULL CHECK (typeof(node_count) = 'integer' AND node_count BETWEEN 0 AND {MAX_EVIDENCE_GRAPH_NODES}),
        edge_count INTEGER NOT NULL CHECK (typeof(edge_count) = 'integer' AND edge_count BETWEEN 0 AND {MAX_EVIDENCE_GRAPH_EDGES}),
        nodes_truncated INTEGER NOT NULL CHECK (nodes_truncated IN (0, 1)),
        edges_truncated INTEGER NOT NULL CHECK (edges_truncated IN (0, 1)),
        payload_json TEXT NOT NULL CHECK (
            typeof(payload_json) = 'text' AND length(CAST(payload_json AS BLOB)) BETWEEN 1 AND {_MAX_PAYLOAD_BYTES}
        ),
        PRIMARY KEY (organization_id, snapshot_id)
    )
    """,
)

TopologyCheckpointErrorCode = Literal[
    "invalid_scope", "invalid_snapshot_id", "invalid_saved_at_ms", "invalid_current_graph",
    "stale_snapshot", "checkpoint_limit", "checkpoint_not_found", "corrupt_checkpoint",
]


class TopologyCheckpointError(ValueError):
    """A checkpoint operation failed with a stable error code."""

    def __init__(self, code: TopologyCheckpointErrorCode) -> None:
        self.code = code
        super().__init__(code)


class TopologyCheckpointMetadata(TypedDict):
    snapshot_id: str
    saved_at_ms: int
    observed_at_ms: None
    node_count: int
    edge_count: int
    nodes_truncated: bool
    edges_truncated: bool


class TopologyCheckpoint(TypedDict):
    metadata: TopologyCheckpointMetadata
    graph: dict


def _valid_snapshot_id(value: object) -> bool:
    return type(value) is str and _SNAPSHOT_ID.fullmatch(value) is not None


def _require_scope(connection: sqlite3.Connection, organization_id: str) -> None:
    if type(organization_id) is not str or connection.execute(
        f"SELECT {_WORKSPACE_ORGANIZATION}", (organization_id,),
    ).fetchone()[0] is None:
        raise TopologyCheckpointError("invalid_scope")


def _metadata(row: sqlite3.Row | tuple) -> TopologyCheckpointMetadata:
    snapshot_id, saved_at_ms, node_count, edge_count, nodes_truncated, edges_truncated = row[:6]
    if (
        not _valid_snapshot_id(snapshot_id)
        or type(saved_at_ms) is not int or not 0 <= saved_at_ms <= _MAX_SAVED_AT_MS
        or type(node_count) is not int or not 0 <= node_count <= MAX_EVIDENCE_GRAPH_NODES
        or type(edge_count) is not int or not 0 <= edge_count <= min(MAX_EVIDENCE_GRAPH_EDGES, node_count**2)
        or type(nodes_truncated) is not int or nodes_truncated not in (0, 1)
        or type(edges_truncated) is not int or edges_truncated not in (0, 1)
    ):
        raise TopologyCheckpointError("corrupt_checkpoint")
    return {
        "snapshot_id": snapshot_id,
        "saved_at_ms": saved_at_ms,
        "observed_at_ms": None,
        "node_count": node_count,
        "edge_count": edge_count,
        "nodes_truncated": bool(nodes_truncated),
        "edges_truncated": bool(edges_truncated),
    }


def _stored_row(connection: sqlite3.Connection, organization_id: str, snapshot_id: str) -> sqlite3.Row | tuple | None:
    return connection.execute(
        f"""SELECT {_METADATA_COLUMNS},
                   CASE WHEN typeof(payload_json) = 'text'
                          AND length(CAST(payload_json AS BLOB)) BETWEEN 1 AND ?
                        THEN CAST(payload_json AS BLOB) END
            FROM main.topology_checkpoints
            WHERE organization_id = {_WORKSPACE_ORGANIZATION} AND snapshot_id = ?""",
        (_MAX_PAYLOAD_BYTES, organization_id, snapshot_id),
    ).fetchone()


def _decode(row: sqlite3.Row | tuple) -> tuple[TopologyCheckpointMetadata, StoredEvidenceGraph]:
    metadata = _metadata(row)
    try:
        graph = StoredEvidenceGraph.model_validate_json(row[6])
    except ValidationError:
        raise TopologyCheckpointError("corrupt_checkpoint") from None
    if (
        metadata["snapshot_id"] != graph.snapshot_id
        or metadata["node_count"] != len(graph.nodes)
        or metadata["edge_count"] != len(graph.edges)
        or metadata["nodes_truncated"] != graph.nodes_truncated
        or metadata["edges_truncated"] != graph.edges_truncated
    ):
        raise TopologyCheckpointError("corrupt_checkpoint")
    return metadata, graph


def save_topology_checkpoint(
    connection: sqlite3.Connection,
    organization_id: str,
    *,
    expected_snapshot_id: str,
    saved_at_ms: int,
) -> TopologyCheckpointMetadata:
    """Save the current projection through an idle workspace writer."""
    if not _valid_snapshot_id(expected_snapshot_id):
        raise TopologyCheckpointError("invalid_snapshot_id")
    if type(saved_at_ms) is not int or not 0 <= saved_at_ms <= _MAX_SAVED_AT_MS:
        raise TopologyCheckpointError("invalid_saved_at_ms")
    if connection.in_transaction:
        raise sqlite3.OperationalError("topology checkpoint requires an idle workspace writer")

    connection.execute("BEGIN IMMEDIATE")
    try:
        _require_scope(connection, organization_id)
        try:
            graph = build_stored_evidence_graph(**project_evidence_graph(connection, organization_id))
        except ValidationError:
            raise TopologyCheckpointError("invalid_current_graph") from None
        if graph.snapshot_id != expected_snapshot_id:
            raise TopologyCheckpointError("stale_snapshot")

        existing = _stored_row(connection, organization_id, graph.snapshot_id)
        if existing is not None:
            metadata, _ = _decode(existing)
        else:
            count = connection.execute(
                "SELECT count(*) FROM main.topology_checkpoints WHERE organization_id = ?",
                (organization_id,),
            ).fetchone()[0]
            if count >= _CHECKPOINT_LIMIT:
                raise TopologyCheckpointError("checkpoint_limit")

            fields = (
                graph.snapshot_id, saved_at_ms, len(graph.nodes), len(graph.edges),
                int(graph.nodes_truncated), int(graph.edges_truncated),
            )
            connection.execute(
                f"""INSERT INTO main.topology_checkpoints (organization_id, {_METADATA_COLUMNS}, payload_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (organization_id, *fields, graph.model_dump_json()),
            )
            metadata = _metadata(fields)
        connection.execute("COMMIT")
    finally:
        if connection.in_transaction:
            connection.execute("ROLLBACK")
    return metadata


def list_topology_checkpoints(connection: sqlite3.Connection, organization_id: str) -> list[TopologyCheckpointMetadata]:
    """Return metadata in descending save order with ascending snapshot IDs for ties."""
    _require_scope(connection, organization_id)
    rows = connection.execute(
        f"""SELECT {_METADATA_COLUMNS} FROM main.topology_checkpoints
            WHERE organization_id = {_WORKSPACE_ORGANIZATION}
            ORDER BY saved_at_ms DESC, snapshot_id ASC LIMIT ?""",
        (organization_id, _CHECKPOINT_LIMIT),
    )
    return [_metadata(row) for row in rows]


def read_topology_checkpoint(
    connection: sqlite3.Connection,
    organization_id: str,
    snapshot_id: str,
) -> TopologyCheckpoint:
    """Return validated saved metadata and graph content."""
    if not _valid_snapshot_id(snapshot_id):
        raise TopologyCheckpointError("invalid_snapshot_id")
    _require_scope(connection, organization_id)
    row = _stored_row(connection, organization_id, snapshot_id)
    if row is None:
        raise TopologyCheckpointError("checkpoint_not_found")
    metadata, graph = _decode(row)
    return {"metadata": metadata, "graph": graph.model_dump(mode="json")}
