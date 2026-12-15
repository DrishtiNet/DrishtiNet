"""
[INPUT]: Uses the broker-authenticated ASGI app, its leased snapshot reader, and desktop projections.
[OUTPUT]: Provides a primary router for inventory, graph, redacted report, and diagnostics, plus a separate forecast preview router.
[POS]: Accepts no client-supplied organization, file path, or forecast input.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
import sqlite3
from collections.abc import Callable

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from app.core.errors import envelope

from .desktop_diagnostics import read_workspace_diagnostics
from .desktop_graph import project_graph
from .desktop_inventory import project_inventory
from .desktop_report import render_workspace_report
from .storage_quota import StorageQuotaError

primary_router = APIRouter(prefix="/desktop/v1")


def _response(body: dict, status: int = 200) -> JSONResponse:
    return JSONResponse(body, status_code=status, headers={"Cache-Control": "no-store"})


def _workspace_unavailable() -> JSONResponse:
    return _response(envelope("workspace_unavailable", "Local workspace is unavailable"), 503)


def _read_projection(request: Request, project: Callable[[sqlite3.Connection, str], dict]):
    state = request.app.state
    workspace = getattr(state, "workspace", None)
    if workspace is None or state.workspace_reader is None:
        return _workspace_unavailable()
    try:
        with state.workspace_reader() as connection:
            return _response(project(connection, workspace.principal.organization_id))
    except sqlite3.Error:
        return _workspace_unavailable()


@primary_router.get("/inventory")
def inventory(request: Request) -> JSONResponse:
    return _read_projection(request, project_inventory)


@primary_router.get("/graph")
def graph(request: Request) -> JSONResponse:
    return _read_projection(request, project_graph)


@primary_router.get("/report")
def report(request: Request) -> JSONResponse:
    return _read_projection(request, lambda connection, org_id: {
        "html": render_workspace_report(connection, org_id),
    })


@primary_router.get("/diagnostics")
def diagnostics(request: Request) -> JSONResponse:
    state = request.app.state
    workspace = getattr(state, "workspace", None)
    if workspace is None or state.workspace_reader is None:
        return _workspace_unavailable()
    principal = workspace.principal
    try:
        with state.workspace_reader() as connection:
            return _response(read_workspace_diagnostics(connection, principal.organization_id, principal.installation_id))
    except (sqlite3.Error, StorageQuotaError):
        return _workspace_unavailable()


def create_forecast_router() -> APIRouter:
    from .desktop_forecast import ForecastUnavailableError, preview_forecast
    from .forecast_topology import has_workspace_topology

    router = APIRouter(prefix=primary_router.prefix)

    @router.get("/forecast/preview")
    def forecast_preview(request: Request) -> JSONResponse:
        state = request.app.state
        workspace = getattr(state, "workspace", None)
        if workspace is None or state.workspace_reader is None:
            return _workspace_unavailable()
        try:
            with state.workspace_reader() as connection:
                topology_available = has_workspace_topology(connection, workspace.principal.organization_id)
            return _response(preview_forecast(topology_available=topology_available))
        except sqlite3.Error:
            return _workspace_unavailable()
        except ForecastUnavailableError as error:
            return _response(envelope(error.code, str(error)), 503)

    return router
