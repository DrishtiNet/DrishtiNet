"""
[INPUT]: Uses the authenticated broker, workspace lease, stored topology and bounded graph projections.
[OUTPUT]: Exposes fixed save, list, read and read-only replay operations for topology checkpoints.
[POS]: Resolves a checkpoint in the authenticated workspace. Replay computes over the saved graph only.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

import json
import sqlite3
from time import time_ns

from fastapi import APIRouter, Request
from starlette.concurrency import run_in_threadpool

from app.core.errors import envelope

from .desktop_intelligence_routes import _read_body
from .desktop_routes import _response, _workspace_unavailable
from .evidence_graph_financial import project_conditional_exposure
from .evidence_graph_paths import compute_reachability
from .storage_quota import StorageQuotaError
from .topology_checkpoint import (
    TOPOLOGY_CHECKPOINT_VERSION,
    TopologyCheckpoint,
    TopologyCheckpointError,
    list_topology_checkpoints,
    read_topology_checkpoint,
    save_topology_checkpoint,
)
from .workspace import write_workspace

router = APIRouter(prefix="/desktop/v1/topology-checkpoints")


def _unique_fields(pairs):
    values = dict(pairs)
    if len(values) != len(pairs):
        raise ValueError("duplicate field")
    return values


def _replay_checkpoint(checkpoint: TopologyCheckpoint) -> dict:
    graph = checkpoint["graph"]
    try:
        reachability = compute_reachability(graph["nodes"], graph["edges"])
        financial = project_conditional_exposure(graph["nodes"], reachability["paths"], loss_fraction_bps=10_000)
    except ValueError:
        raise TopologyCheckpointError("corrupt_checkpoint") from None
    return {"metadata": checkpoint["metadata"], "reachability": reachability, "financial": financial}


async def _handle(request: Request, operation: str):
    state = request.app.state
    workspace, reader, session = state.workspace, state.workspace_reader, state.broker_session
    if workspace is None or reader is None:
        return _workspace_unavailable()
    if workspace.schema_version < TOPOLOGY_CHECKPOINT_VERSION:
        return _response(envelope("checkpoint_unsupported", "Topology checkpoints require schema v7"), 501)
    if operation == "save" and (state.workspace_writer_lease is None or state.workspace_database is None):
        return _workspace_unavailable()

    raw = await _read_body(request, "application/json", 256)
    fields = set() if operation == "list" else {"snapshot_id"}
    try:
        payload = json.loads(raw, object_pairs_hook=_unique_fields)
        if type(payload) is not dict:
            raise ValueError("invalid fields")
        replay = operation == "read" and payload.keys() == {"snapshot_id", "replay"} and payload["replay"] is True
        if not replay and payload.keys() != fields:
            raise ValueError("invalid fields")
    except (ValueError, RecursionError):
        return _response(envelope("invalid_checkpoint_request", "Invalid topology checkpoint request"), 400)

    org = workspace.principal.organization_id

    def replay_is_current():
        return (session is not None and state.broker_session is session and state.workspace is workspace
                and state.workspace_reader is reader)

    def run():
        if operation == "save":
            with write_workspace(state.workspace_database) as connection:
                return save_topology_checkpoint(
                    connection, org, expected_snapshot_id=payload["snapshot_id"], saved_at_ms=time_ns() // 1_000_000,
                )
        if replay and not replay_is_current():
            return None
        with (reader if replay else state.workspace_reader)() as connection:
            if operation == "list":
                return {"records": list_topology_checkpoints(connection, org)}
            checkpoint = read_topology_checkpoint(connection, org, payload["snapshot_id"])
        return _replay_checkpoint(checkpoint) if replay else checkpoint

    try:
        result = await run_in_threadpool(run)
        if replay and (result is None or not replay_is_current()):
            return _workspace_unavailable()
        return _response(result)
    except TopologyCheckpointError as exc:
        if replay and not replay_is_current():
            return _workspace_unavailable()
        status = {"invalid_snapshot_id": 400, "checkpoint_not_found": 404,
                  "checkpoint_limit": 409, "stale_snapshot": 412}.get(exc.code, 503)
        return _response(envelope(exc.code, "Topology checkpoint request failed"), status)
    except (sqlite3.Error, StorageQuotaError):
        return _workspace_unavailable()


@router.post("/save")
async def save_checkpoint(request: Request):
    return await _handle(request, "save")


@router.post("/list")
async def list_checkpoints(request: Request):
    return await _handle(request, "list")


@router.post("/read")
async def read_checkpoint(request: Request):
    return await _handle(request, "read")
