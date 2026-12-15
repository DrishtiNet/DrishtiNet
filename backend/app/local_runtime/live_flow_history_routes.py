"""
[INPUT]: Uses authenticated desktop requests, a workspace lease, and native storage approval.
[OUTPUT]: Provides bounded approve, commit, retire, and history operations.
[POS]: Keeps the approval in the current engine and serializes writes before returning ACKs.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

import json
import sqlite3
from threading import Lock
from time import time_ns

from fastapi import APIRouter, Request
from starlette.concurrency import run_in_threadpool

from app.core.errors import envelope

from .desktop_intelligence_routes import _read_body
from .desktop_routes import _response, _workspace_unavailable
from .identity import _canonical_uuid
from .live_flow_history import (
    LIVE_FLOW_SCHEMA_VERSION,
    MAX_LIVE_FLOW_WINDOW_BYTES,
    LiveFlowApproval,
    LiveFlowStoreError,
    approve_live_flow_session,
    commit_live_flow_window,
    read_live_flow_history,
    retire_live_flow_session,
)
from .storage_quota import StorageQuotaError
from .workspace import write_workspace

router = APIRouter(prefix="/desktop/v1/live-flow-history")


class LiveFlowDelivery:
    """One storage approval and nonblocking write admission for this engine."""

    def __init__(self):
        self.lock = Lock()
        self.approval: LiveFlowApproval | None = None


def _unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate field")
    return fields


def _error(code: str, status: int):
    return _response(envelope(code, "Live flow history operation failed"), status)


async def _handle(request: Request, operation: str):
    state = request.app.state
    workspace, reader, lease = state.workspace, state.workspace_reader, state.workspace_writer_lease
    if workspace is None or reader is None or lease is None or lease.closed:
        return _workspace_unavailable()
    if workspace.schema_version < LIVE_FLOW_SCHEMA_VERSION:
        return _error("live_flow_history_unsupported", 501)
    if operation != "history" and (state.recovered_workspace or state.paired_recovery_activation is not None):
        return _error("live_flow_reauthorization_required", 403)

    raw = await _read_body(
        request, "application/json", MAX_LIVE_FLOW_WINDOW_BYTES if operation == "commit" else 4096,
    )
    try:
        payload = json.loads(raw, object_pairs_hook=_unique_fields)
        if type(payload) is not dict:
            raise ValueError("invalid request")
    except (ValueError, RecursionError):
        return _error("invalid_live_flow_request", 400)

    principal = workspace.principal
    delivery = state.live_flow_delivery

    def run():
        if state.workspace is not workspace or state.workspace_writer_lease is not lease or lease.closed:
            raise LiveFlowStoreError("workspace_unavailable")
        now_ms = time_ns() // 1_000_000
        if operation == "history":
            if payload.keys() - {"session_id", "before", "limit"}:
                raise LiveFlowStoreError("invalid_live_flow_request")
            with reader() as connection:
                return read_live_flow_history(connection, principal, now_ms=now_ms, **payload)

        if not delivery.lock.acquire(blocking=False):
            raise LiveFlowStoreError("live_flow_busy")
        try:
            if operation == "approve":
                if payload.keys() != {"interface_index", "local_addresses"}:
                    raise LiveFlowStoreError("invalid_live_flow_request")
                with write_workspace(state.workspace_database) as connection:
                    delivery.approval = approve_live_flow_session(
                        connection, principal, generation=state.broker_session.generation,
                        interface_index=payload["interface_index"], approved_local_addresses=payload["local_addresses"],
                    )
                return {"session_id": delivery.approval.session_id}
            if operation == "retire" and (payload.keys() != {"session_id"} or not _canonical_uuid(payload["session_id"])):
                raise LiveFlowStoreError("invalid_live_flow_request")
            approval = delivery.approval
            if approval is None or approval.session_id != payload.get("session_id"):
                raise LiveFlowStoreError("stale_live_flow_scope")
            if operation == "retire":
                # Deny subsequent commits even when the on-disk retirement fails.
                delivery.approval = None
                with write_workspace(state.workspace_database) as connection:
                    retire_live_flow_session(connection, principal, approval)
                return {"session_id": approval.session_id}
            with write_workspace(state.workspace_database) as connection:
                return commit_live_flow_window(connection, principal, approval, payload, now_ms=now_ms)
        finally:
            delivery.lock.release()

    try:
        return _response(await run_in_threadpool(run))
    except (LiveFlowStoreError, StorageQuotaError) as error:
        if error.code == "workspace_storage_pressure":
            return _error(error.code, 507)
        if error.code in {
            "stale_live_flow_scope", "live_flow_busy", "live_flow_conflict", "live_flow_retry_expired",
            "live_flow_window_expired",
        }:
            return _error(error.code, 409)
        if error.code.startswith("invalid_live_flow") or error.code in {
            "duplicate_live_flow_tuple", "live_flow_tuple_out_of_scope",
        }:
            return _error(error.code, 400)
        return _workspace_unavailable()
    except sqlite3.Error:
        return _workspace_unavailable()


@router.post("/approve")
async def approve(request: Request):
    return await _handle(request, "approve")


@router.post("/commit")
async def commit(request: Request):
    return await _handle(request, "commit")


@router.post("/retire")
async def retire(request: Request):
    return await _handle(request, "retire")


@router.post("/history")
async def history(request: Request):
    return await _handle(request, "history")
