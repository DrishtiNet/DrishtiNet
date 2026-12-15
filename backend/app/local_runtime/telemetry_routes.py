"""
[INPUT]: Receives bounded requests from the generation-authenticated desktop broker.
[OUTPUT]: Exposes fixed telemetry ingest, recovery, and historical coverage routes.
[POS]: Resolves scope from the leased workspace principal and keeps validation errors private.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
import sqlite3
import time

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from pydantic import ValidationError
from starlette.concurrency import run_in_threadpool
from starlette.requests import ClientDisconnect

from app.core.errors import envelope

from .storage_quota import StorageQuotaError, read_storage_policy
from .storage_retention import prune_expired_sessions
from .telemetry_contract import TelemetryBatch
from .telemetry_coverage import InvalidCoverageCursor, read_coverage, read_coverage_page
from .telemetry_ingest import TelemetryConflict, ingest_batch
from .telemetry_recovery import interrupt_open_sessions
from .workspace import WorkspaceError, read_workspace, write_workspace

router = APIRouter(prefix="/desktop/v1/telemetry")
_MAX_BATCH_BYTES = 64 * 1024
_MILLISECONDS_PER_DAY = 86_400_000


def _response(body: dict, status: int = 200) -> JSONResponse:
    return JSONResponse(body, status_code=status, headers={"Cache-Control": "no-store"})


def _error(code: str, message: str, status: int) -> JSONResponse:
    return _response(envelope(code, message), status)


def _workspace_unavailable() -> JSONResponse:
    return _error("workspace_unavailable", "Local workspace is unavailable", 503)


def _storage_pressure() -> JSONResponse:
    return _error("workspace_storage_pressure", "Local workspace storage is full", 507)


async def _bounded_body(request: Request, limit: int) -> bytearray:
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > limit:
            raise OverflowError
        body.extend(chunk)
    return body


def _commit_batch(database, principal, batch: TelemetryBatch):
    with write_workspace(database) as connection:
        return ingest_batch(connection, principal.organization_id, principal.installation_id, batch)


@router.post("/batches")
async def batches(request: Request) -> JSONResponse:
    state = request.app.state
    if state.workspace is None or state.workspace_database is None:
        return _workspace_unavailable()
    if request.headers.getlist("content-type") != ["application/json"]:
        return _error("invalid_telemetry_batch", "Expected a telemetry JSON batch", 400)
    try:
        batch = TelemetryBatch.model_validate_json(await _bounded_body(request, _MAX_BATCH_BYTES))
    except OverflowError:
        return _error("telemetry_batch_too_large", "Telemetry batch exceeds its size limit", 413)
    except (ValidationError, ClientDisconnect):
        return _error("invalid_telemetry_batch", "Telemetry batch is invalid", 400)
    try:
        ack = await run_in_threadpool(_commit_batch, state.workspace_database, state.workspace.principal, batch)
    except TelemetryConflict:
        return _error("telemetry_conflict", "Telemetry batch conflicts with the committed sequence", 409)
    except (WorkspaceError, StorageQuotaError, sqlite3.Error) as error:
        if getattr(error, "code", None) == "workspace_storage_pressure":
            return _storage_pressure()
        return _error("telemetry_storage_failed", "Local telemetry could not be committed", 503)
    return _response(ack.model_dump())


def _recover(database, principal, retain: bool):
    with write_workspace(database) as connection:
        scope = (principal.organization_id, principal.installation_id)
        interrupted = interrupt_open_sessions(connection, *scope)
        if retain:
            days, _ = read_storage_policy(connection)
            cutoff = max(0, time.time_ns() // 1_000_000 - days * _MILLISECONDS_PER_DAY)
            prune_expired_sessions(connection, *scope, cutoff_ms=cutoff)
        return interrupted


@router.post("/recover")
async def recover(request: Request) -> JSONResponse:
    state = request.app.state
    if state.workspace is None or state.workspace_database is None:
        return _workspace_unavailable()
    fields = request.headers.getlist("x-drishti-recovery")
    if len(fields) != 1 or not (1 <= len(fields[0]) <= 19) or not fields[0].isascii() or not fields[0].isdecimal():
        return _error("invalid_telemetry_recovery", "Expected a recovery sequence", 400)
    recovery_id = int(fields[0])
    if not 1 <= recovery_id <= (1 << 63) - 1 or str(recovery_id) != fields[0]:
        return _error("invalid_telemetry_recovery", "Expected a recovery sequence", 400)
    try:
        await _bounded_body(request, 0)
    except (OverflowError, ClientDisconnect):
        return _error("invalid_telemetry_recovery", "Expected an empty recovery request", 400)
    maintenance = request.headers.getlist("x-drishti-maintenance")
    if maintenance not in ([], ["retention"]):
        return _error("invalid_telemetry_recovery", "Unknown maintenance operation", 400)
    try:
        count = await run_in_threadpool(
            state.telemetry_recovery.recover, recovery_id,
            lambda: _recover(state.workspace_database, state.workspace.principal, bool(maintenance)),
        )
    except (WorkspaceError, StorageQuotaError, sqlite3.Error) as error:
        if getattr(error, "code", None) == "workspace_storage_pressure":
            return _storage_pressure()
        return _error("telemetry_recovery_failed", "Local telemetry recovery is unavailable", 503)
    return _response({"recovery_id": recovery_id, "interrupted_sessions": count})


@router.get("/coverage")
def coverage(request: Request) -> JSONResponse:
    state = request.app.state
    if state.workspace is None or state.workspace_database is None:
        return _workspace_unavailable()
    principal = state.workspace.principal
    try:
        with read_workspace(state.workspace_database) as connection:
            return _response(read_coverage(connection, principal.organization_id, principal.installation_id))
    except sqlite3.Error:
        return _workspace_unavailable()


@router.get("/history")
def history(request: Request) -> JSONResponse:
    state = request.app.state
    if state.workspace is None or state.workspace_database is None:
        return _workspace_unavailable()
    parameters = request.query_params
    limits = parameters.getlist("limit")
    cursors = parameters.getlist("after")
    if set(parameters) - {"limit", "after"} or len(limits) > 1 or len(cursors) > 1:
        return _error("invalid_history_page", "Monitoring history pagination is invalid", 400)
    raw_limit = limits[0] if limits else "50"
    if len(raw_limit) not in (1, 2) or not raw_limit.isascii() or not raw_limit.isdecimal():
        return _error("invalid_history_page", "Monitoring history pagination is invalid", 400)
    principal = state.workspace.principal
    try:
        with read_workspace(state.workspace_database) as connection:
            return _response(read_coverage_page(
                connection, principal.organization_id, principal.installation_id,
                limit=int(raw_limit), after=cursors[0] if cursors else None,
            ))
    except (InvalidCoverageCursor, ValueError):
        return _error("invalid_history_page", "Monitoring history pagination is invalid", 400)
    except sqlite3.Error:
        return _workspace_unavailable()
