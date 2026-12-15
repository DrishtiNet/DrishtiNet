"""
[INPUT]: Uses broker-guarded requests, the private workspace, and synchronous CSV services.
[OUTPUT]: Provides fixed CSV forecast and preview routes and abandoned-stage recovery.
[POS]: Validates upload framing and owns staging until the worker releases the file.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import asyncio
import os
import re
import stat
from collections.abc import Callable
from contextlib import suppress
from pathlib import Path
from tempfile import NamedTemporaryFile, TemporaryDirectory
from threading import Event, Lock

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from starlette.requests import ClientDisconnect

from app.core.errors import DomainError, envelope

from .storage_quota import StorageQuotaError, require_free_space

_MAX_IMPORT_BYTES = 100 * 1024**2
_MAX_PREVIEW_BYTES = 32 * 1024**2
_STAGE_PREFIX = "forecast-import-"
_STAGE_DIRECTORY = re.compile(r"forecast-import-[a-z0-9_]{8}")
_STAGE_FILE = re.compile(r"tmp[a-z0-9_]{8}\.csv")


def recover_import_staging(directory: Path) -> None:
    """Remove our abandoned stages after acquiring the workspace writer lease."""
    for stage in directory.iterdir():
        if not _STAGE_DIRECTORY.fullmatch(stage.name):
            continue
        info = stage.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            continue
        files = list(stage.iterdir())
        if len(files) > 1:
            continue
        for file in files:
            info = file.lstat()
            if not _STAGE_FILE.fullmatch(file.name) or not stat.S_ISREG(info.st_mode):
                break
            if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1:
                break
            file.unlink()
        else:
            stage.rmdir()


def _response(body: dict, status: int = 200) -> JSONResponse:
    return JSONResponse(body, status_code=status, headers={"Cache-Control": "no-store"})


def _rejection(code: str, message: str, status: int) -> JSONResponse:
    return _response(envelope(code, message), status)


def _invalid_length() -> JSONResponse:
    return _rejection("invalid_content_length", "A positive Content-Length must match the CSV body", 400)


def _too_large(maximum: int) -> JSONResponse:
    if maximum == _MAX_IMPORT_BYTES:
        return _rejection("import_too_large", "Forecast import exceeds the 100 MiB limit", 413)
    return _rejection("import_too_large", "Flow CSV preview exceeds the 32 MiB limit", 413)


def _run_staged(
    operation: Callable[[Path], dict | None],
    staging: TemporaryDirectory,
    staged_csv: Path,
    admission: Lock,
    failure_code: str,
    failure_message: str,
) -> JSONResponse:
    try:
        with staging:
            result = operation(staged_csv)
        if result is None:
            return _rejection("preview_cancelled", "CSV preview was cancelled", 408)
        return _response(result)
    except DomainError as error:
        return _rejection(error.code, failure_message, error.status)
    except Exception:
        return _rejection(failure_code, failure_message, 500)
    finally:
        admission.release()


def create_import_router(import_forecast: Callable[..., dict], preview_flow_csv: Callable[..., dict | None]) -> APIRouter:
    router = APIRouter(prefix="/desktop/v1")
    admission = Lock()

    @router.post("/forecast/import")
    async def import_csv(request: Request) -> JSONResponse:
        return await stage_csv(request, preview=False)

    @router.post("/captures/preview-csv")
    async def preview_csv(request: Request) -> JSONResponse:
        return await stage_csv(request, preview=True)

    async def stage_csv(request: Request, *, preview: bool) -> JSONResponse:
        maximum = _MAX_PREVIEW_BYTES if preview else _MAX_IMPORT_BYTES
        failure_code = "csv_preview_failed" if preview else "forecast_import_failed"
        failure_message = "Flow CSV preview failed" if preview else "Forecast import failed"
        state = request.app.state
        workspace = getattr(state, "workspace", None)
        workspace_database = getattr(state, "workspace_database", None)
        if workspace is None or workspace_database is None:
            return _rejection("workspace_unavailable", "Local workspace is unavailable", 503)
        if request.headers.getlist("content-type") != ["text/csv"]:
            message = "Flow CSV preview requires text/csv" if preview else "Forecast import requires text/csv"
            return _rejection("unsupported_media_type", message, 415)

        lengths = request.headers.getlist("content-length")
        if len(lengths) != 1 or request.headers.getlist("transfer-encoding"):
            return _invalid_length()
        length = lengths[0]
        if not length.isascii() or not length.isdecimal():
            return _invalid_length()
        length = length.lstrip("0")
        if not length:
            return _invalid_length()
        if len(length) > len(str(maximum)):
            return _too_large(maximum)
        expected = int(length)
        if expected > maximum:
            return _too_large(maximum)
        if not admission.acquire(blocking=False):
            if preview:
                return _rejection("csv_preview_busy", "Another CSV file action is active", 429)
            return _rejection("forecast_unavailable", "Another forecast import is active", 503)

        staging = None
        worker_owns_stage = False
        try:
            try:
                require_free_space(workspace_database.parent, expected)
                staging = TemporaryDirectory(prefix=_STAGE_PREFIX, dir=workspace_database.parent)
                with NamedTemporaryFile(dir=staging.name, suffix=".csv", delete=False) as output:
                    received = 0
                    async for chunk in request.stream():
                        received += len(chunk)
                        if received > maximum:
                            return _too_large(maximum)
                        if received > expected:
                            return _invalid_length()
                        output.write(chunk)
                    if received != expected:
                        return _invalid_length()
                    staged_csv = Path(output.name)

                cancelled = Event()

                def operation(path: Path) -> dict | None:
                    if preview:
                        return preview_flow_csv(path, cancelled=cancelled.is_set)
                    return import_forecast(path, workspace_database, workspace.principal.organization_id)

                # Keep the stage until the worker exits, including on disconnect.
                pending = asyncio.get_running_loop().run_in_executor(
                    None, _run_staged, operation, staging, staged_csv, admission, failure_code, failure_message,
                )
                worker_owns_stage = True
                disconnected = asyncio.create_task(request.receive()) if preview else None
                try:
                    if disconnected is not None:
                        finished, _ = await asyncio.wait((pending, disconnected), return_when=asyncio.FIRST_COMPLETED)
                        if disconnected in finished and disconnected.result()["type"] == "http.disconnect":
                            cancelled.set()
                    return await asyncio.shield(pending)
                except asyncio.CancelledError:
                    cancelled.set()
                    await asyncio.shield(pending)
                    raise
                finally:
                    if disconnected is not None:
                        disconnected.cancel()
                        with suppress(asyncio.CancelledError):
                            await disconnected
            finally:
                if not worker_owns_stage:
                    try:
                        if staging is not None:
                            staging.cleanup()
                    finally:
                        admission.release()
        except ClientDisconnect:
            return _invalid_length()
        except StorageQuotaError as error:
            if error.code == "workspace_storage_pressure":
                return _rejection(error.code, "Local workspace storage is full", 507)
            return _rejection(error.code, "Local workspace storage is unavailable", 503)
        except OSError:
            return _rejection(failure_code, failure_message, 500)

    return router
