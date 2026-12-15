"""
[INPUT]: Uses the validated principal on the leased workspace in desktop app state.
[OUTPUT]: Registers a fixed, uncached read of the persistent installation UUID as sensor_id.
[POS]: Supplies local monitor identity through the desktop broker guard.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from app.core.errors import envelope

router = APIRouter(prefix="/desktop/v1")


@router.get("/monitor/identity")
def monitor_identity(request: Request) -> JSONResponse:
    workspace = getattr(request.app.state, "workspace", None)
    headers = {"Cache-Control": "no-store"}
    if workspace is None:
        return JSONResponse(
            envelope("workspace_unavailable", "Local workspace is unavailable"),
            status_code=503,
            headers=headers,
        )
    return JSONResponse({"sensor_id": workspace.principal.installation_id}, headers=headers)
