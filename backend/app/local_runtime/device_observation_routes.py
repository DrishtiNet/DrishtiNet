"""
[INPUT]: Uses the authenticated desktop profile and its active workspace lease.
[OUTPUT]: Exposes fixed endpoints to save a native cache snapshot and read its history.
[POS]: Derives scope and save time at the engine boundary.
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
from .device_observation_contract import InvalidDeviceObservation
from .device_observations import (
    DEVICE_OBSERVATION_SCHEMA_VERSION,
    MAX_DEVICE_OBSERVATION_BYTES,
    DeviceObservationStoreError,
    list_device_observations,
    save_device_observation,
)
from .storage_quota import StorageQuotaError
from .workspace import write_workspace

router = APIRouter(prefix="/desktop/v1/device-observations")


def _unique_fields(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate field")
    return result


def _error(code, status):
    return _response(envelope(code, "Device observation operation failed"), status)


async def _handle(request: Request, *, save: bool):
    state = request.app.state
    workspace = state.workspace
    if workspace is None or state.workspace_reader is None:
        return _workspace_unavailable()
    if workspace.schema_version < DEVICE_OBSERVATION_SCHEMA_VERSION:
        return _error("observation_history_unsupported", 501)
    if save and (state.workspace_writer_lease is None or state.workspace_database is None):
        return _workspace_unavailable()

    raw = await _read_body(request, "application/json", MAX_DEVICE_OBSERVATION_BYTES if save else 16)
    try:
        payload = json.loads(raw, object_pairs_hook=_unique_fields)
        if not save and (type(payload) is not dict or payload):
            raise ValueError("unexpected history input")
    except (ValueError, RecursionError):
        return _error("invalid_observation_request", 400)

    organization = workspace.principal.organization_id

    def run():
        if save:
            with write_workspace(state.workspace_database) as connection:
                return save_device_observation(connection, organization, payload, saved_at_ms=time_ns() // 1_000_000)
        with state.workspace_reader() as connection:
            return {"records": list_device_observations(connection, organization)}

    try:
        return _response(await run_in_threadpool(run))
    except InvalidDeviceObservation:
        return _error("invalid_observation_request", 400)
    except DeviceObservationStoreError as error:
        if str(error) == "snapshot_conflict":
            return _error("observation_snapshot_conflict", 409)
        return _workspace_unavailable()
    except StorageQuotaError:
        return _error("observation_storage_full", 507)
    except sqlite3.Error as error:
        if getattr(error, "sqlite_errorcode", None) == sqlite3.SQLITE_FULL:
            return _error("observation_storage_full", 507)
        return _workspace_unavailable()


@router.post("/save")
async def save_observation(request: Request):
    return await _handle(request, save=True)


@router.post("/history")
async def observation_history(request: Request):
    return await _handle(request, save=False)
