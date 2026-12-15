"""
[INPUT]: The authenticated desktop broker, current primary workspace lease, and exact native pause scope.
[OUTPUT]: Admits one pause attempt, reads its durable receipt, or commits its native outcome.
[POS]: Keeps pause audit storage private. The native monitor owns approval, transition, and verification.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import json
import sqlite3

from fastapi import APIRouter, Request
from starlette.concurrency import run_in_threadpool

from app.core.errors import DomainError, envelope

from . import monitor_pause_audit as audit
from .desktop_intelligence_routes import _read_body, _unique_fields
from .desktop_routes import _response, _workspace_unavailable
from .storage_quota import StorageQuotaError
from .workspace import WorkspaceError, write_workspace

router = APIRouter(prefix="/desktop/v1/monitor")
_AUDIT_SCHEMA = 11
_MAX_FRAME_BYTES = 512
_SCOPE_FIELDS = {"operation_id", "generation", "monitor_epoch", "journal_session_id"}
_BASE_FIELDS = _SCOPE_FIELDS | {"operation"}
_EXIT_FIELDS = {"state", "paused_epoch", "receipt_id"}
_REASON_FIELDS = {"state", "reason"}
_STORE_STATUS = {
    "invalid_monitor_pause_scope": 400,
    "invalid_monitor_pause_receipt": 400,
    "invalid_monitor_pause_outcome": 400,
    "stale_monitor_pause_scope": 409,
    "monitor_pause_audit_pending": 409,
    "monitor_pause_outcome_conflict": 409,
    "monitor_pause_not_requested": 404,
}


def _error(code: str, status: int):
    return _response(envelope(code, "Local monitor pause audit failed"), status)


def _parse_frame(raw: bytes) -> dict:
    payload = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_fields)
    if type(payload) is not dict or not _BASE_FIELDS <= payload.keys():
        raise ValueError("missing pause scope")
    if (
        not audit._uuid(payload["operation_id"])
        or not audit._uuid(payload["journal_session_id"])
        or not audit._u64(payload["generation"])
        or not audit._u64(payload["monitor_epoch"])
    ):
        raise ValueError("invalid pause scope")

    operation = payload["operation"]
    if operation in ("admit", "read") and payload.keys() == _BASE_FIELDS:
        return payload
    if operation == "finish":
        state = payload.get("state")
        if state == "completed" and payload.keys() == (_BASE_FIELDS | _EXIT_FIELDS):
            if audit._u64(payload["paused_epoch"]) and audit._uuid(payload["receipt_id"]):
                return payload
        if state in ("failed", "uncertain") and payload.keys() == (_BASE_FIELDS | _REASON_FIELDS):
            if type(payload["reason"]) is str:
                return payload
    raise ValueError("unexpected pause audit fields")


def _record(record: audit.MonitorPauseRecord | None) -> dict | None:
    if record is None:
        return None
    return {
        "state": record.state, "requested_at_ms": record.requested_at_ms,
        "finished_at_ms": record.finished_at_ms, "reason": record.reason, "receipt_id": record.receipt_id,
    }


def _finish(connection, scope, operation_id, payload):
    state = payload["state"]
    if state == "completed":
        receipt = audit.MonitorPauseWorkerExitReceipt(scope, operation_id, payload["paused_epoch"], payload["receipt_id"])
        return audit.finish_monitor_pause(connection, scope, operation_id, state=state, receipt=receipt)
    return audit.finish_monitor_pause(connection, scope, operation_id, state=state, reason=payload["reason"])


@router.post("/pause-audit")
async def monitor_pause_audit(request: Request):
    state = request.app.state
    if state.recovered_workspace or state.paired_recovery_activation is not None:
        return _error("monitor_pause_reauthorization_required", 403)

    workspace = state.workspace
    database = state.workspace_database
    writer = state.workspace_writer_lease
    reader = state.workspace_reader
    session = state.broker_session

    def current() -> bool:
        return (
            workspace is not None and state.workspace is workspace and workspace.schema_version >= _AUDIT_SCHEMA
            and database is not None and state.workspace_database == database
            and writer is not None and state.workspace_writer_lease is writer and not writer.closed
            and reader is not None and state.workspace_reader is reader
            and session is not None and state.broker_session is session
            and state.monitor_pause_audit_ready is True
            and not state.recovered_workspace and state.paired_recovery_activation is None
        )

    if not current():
        return _workspace_unavailable()
    try:
        payload = _parse_frame(await _read_body(request, "application/json", _MAX_FRAME_BYTES))
    except DomainError as error:
        return _error(error.code, error.status)
    except (ValueError, RecursionError):
        return _error("invalid_monitor_pause_request", 400)
    if payload["generation"] != session.generation:
        return _error("stale_monitor_pause_scope", 409)

    scope = audit.MonitorPauseScope(
        workspace.principal, session.generation, payload["monitor_epoch"], payload["journal_session_id"],
    )
    operation_id = payload["operation_id"]

    def run() -> dict:
        if not current():
            raise WorkspaceError("workspace_unavailable")
        operation = payload["operation"]
        response = {field: payload[field] for field in _SCOPE_FIELDS}
        if operation == "read":
            with reader() as connection:
                return {**response, "record": _record(audit.read_monitor_pause(connection, scope, operation_id))}
        with write_workspace(database) as connection:
            if not current():
                raise WorkspaceError("workspace_unavailable")
            if operation == "admit":
                inserted = audit.request_monitor_pause(connection, scope, operation_id, current_scope=scope)
                return {**response, "inserted": inserted}
            return {**response, "record": _record(_finish(connection, scope, operation_id, payload))}

    try:
        result = await run_in_threadpool(run)
    except audit.MonitorPauseAuditError as error:
        return _error(error.code, _STORE_STATUS.get(error.code, 503))
    except (WorkspaceError, StorageQuotaError, sqlite3.Error):
        return _error("monitor_pause_audit_unavailable", 503)
    return _response(result) if current() else _workspace_unavailable()
