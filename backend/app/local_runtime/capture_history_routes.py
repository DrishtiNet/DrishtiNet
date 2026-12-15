"""
[INPUT]: Uses the authenticated desktop broker, the leased workspace, and validated aggregate captures.
[OUTPUT]: Registers bounded capture summary insertion and keyset history reads.
[POS]: Keeps raw captures in the native picker and writes only aggregates to the current workspace.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
import json
import sqlite3

from fastapi import APIRouter, Request
from starlette.concurrency import run_in_threadpool

from app.core.errors import DomainError, envelope

from .capture_history import (
    CAPTURE_HISTORY_PAGE_SIZE,
    CAPTURE_HISTORY_VERSION,
    InvalidCaptureHistoryPage,
    InvalidCaptureSummary,
    insert_capture_summary,
    read_capture_history_page,
)
from .desktop_intelligence_routes import _read_body
from .desktop_routes import _response, _workspace_unavailable
from .storage_quota import StorageQuotaError
from .workspace import write_workspace

router = APIRouter(prefix="/desktop/v1/captures")


def _unique_fields(pairs: list[tuple[str, object]]) -> dict:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate field")
    return fields


async def _payload(request: Request) -> dict:
    raw = await _read_body(request, "application/json", 2048)
    try:
        value = json.loads(raw, object_pairs_hook=_unique_fields)
    except (ValueError, RecursionError) as exc:
        raise DomainError("Invalid capture history request", code="invalid_capture_history", status=400) from exc
    if not isinstance(value, dict):
        raise DomainError("Invalid capture history request", code="invalid_capture_history", status=400)
    return value


def _history_unsupported():
    return _response(envelope("capture_history_unsupported", "Capture history requires a schema v5 workspace"), 409)


@router.post("/save")
async def save_capture(request: Request):
    state = request.app.state
    workspace, database = state.workspace, state.workspace_database
    if workspace is None or database is None or state.workspace_writer_lease is None:
        return _workspace_unavailable()
    if workspace.schema_version < CAPTURE_HISTORY_VERSION:
        return _history_unsupported()

    payload = await _payload(request)
    if payload.keys() != {"record_id", "summary"} or not isinstance(payload["record_id"], str):
        return _response(envelope("invalid_capture_history", "Invalid capture history request"), 400)

    def commit():
        with write_workspace(database) as connection:
            return insert_capture_summary(
                connection, workspace.principal.organization_id, payload["summary"], record_id=payload["record_id"],
            )

    try:
        return _response(await run_in_threadpool(commit))
    except InvalidCaptureSummary:
        return _response(envelope("invalid_capture_summary", "Invalid capture summary"), 400)
    except (sqlite3.Error, StorageQuotaError):
        return _workspace_unavailable()


@router.post("/history")
async def read_history(request: Request):
    state = request.app.state
    workspace, reader = state.workspace, state.workspace_reader
    if workspace is None or reader is None:
        return _workspace_unavailable()
    if workspace.schema_version < CAPTURE_HISTORY_VERSION:
        return _history_unsupported()

    payload = await _payload(request)
    if not payload.keys() <= {"limit", "after"}:
        return _response(envelope("invalid_capture_history", "Invalid capture history request"), 400)

    def read():
        with reader() as connection:
            return read_capture_history_page(
                connection, workspace.principal.organization_id,
                limit=payload.get("limit", CAPTURE_HISTORY_PAGE_SIZE), after=payload.get("after"),
            )

    try:
        return _response(await run_in_threadpool(read))
    except InvalidCaptureHistoryPage:
        return _response(envelope("invalid_capture_history", "Invalid capture history page"), 400)
    except (sqlite3.Error, ValueError, TypeError):
        return _workspace_unavailable()
