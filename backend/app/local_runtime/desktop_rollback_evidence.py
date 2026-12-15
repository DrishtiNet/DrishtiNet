"""
[INPUT]: Uses the broker-authorized request, capture V2 pack roots, and the lifespan's workspace and writer lease.
[OUTPUT]: Returns V1 capture evidence or the V2 replay source principal to the private macOS broker.
[POS]: Capture authenticates current pack roles. Replay identifies the leased source before inspecting the saved set.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import json
from dataclasses import asdict

from fastapi import APIRouter, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse
from starlette.requests import ClientDisconnect

from app.core.errors import envelope

from .intel_pack_store import IntelPackStoreError
from .paired_rollback.command import _decode_pack_roots
from .paired_rollback.manifest import _fields, _reject_constant, _unique_fields, _version
from .paired_rollback.pack_evidence import capture_pack_evidence
from .paired_rollback.recovery_binding import PairedRecoveryBindingError, _require_writer
from .paths import WorkspacePathError

router = APIRouter(prefix="/desktop/v1")
_MAX_REQUEST_BYTES = 4 * 1024


def _response(body: dict, status: int = 200) -> JSONResponse:
    return JSONResponse(body, status_code=status, headers={"Cache-Control": "no-store"})


def _read_evidence(request: Request, roots: dict[str, bytes] | None) -> JSONResponse:
    state = request.app.state
    workspace = getattr(state, "workspace", None)
    paths = getattr(state, "workspace_paths", None)
    lease = getattr(state, "workspace_writer_lease", None)
    if workspace is None or paths is None or lease is None:
        return _response(envelope("workspace_unavailable", "Local workspace is unavailable"), 503)

    try:
        if roots is None:
            with paths._open_workspace() as workspace_fd:
                _require_writer(paths.writer_lock.name, workspace_fd, lease)
                return _response({"version": 2, "scope": asdict(workspace.principal)})
        packs = capture_pack_evidence(paths, writer_lease=lease, trusted_keys=roots)
    except (IntelPackStoreError, PairedRecoveryBindingError, WorkspacePathError, OSError):
        return _response(envelope("rollback_evidence_unavailable", "Rollback evidence is unavailable"), 503)

    return _response({
        "version": 1,
        "scope": asdict(workspace.principal),
        "schema_version": workspace.schema_version,
        "packs": [asdict(pack) for pack in packs],
    })


@router.post("/rollback/evidence", include_in_schema=False)
async def rollback_evidence(request: Request) -> JSONResponse:
    body = bytearray()
    try:
        async for chunk in request.stream():
            if len(body) + len(chunk) > _MAX_REQUEST_BYTES:
                return _response(envelope("rollback_evidence_too_large", "Rollback evidence request is too large"), 413)
            body.extend(chunk)
        fields = json.loads(body.decode("utf-8"), object_pairs_hook=_unique_fields, parse_constant=_reject_constant)
        if isinstance(fields, dict) and fields.keys() == {"version"}:
            if type(fields["version"]) is not int or fields["version"] != 2:
                raise ValueError("Unsupported replay principal request")
            roots = None
        else:
            fields = _fields(fields, "version", "pack_roots")
            _version(fields["version"])
            roots = _decode_pack_roots(fields["pack_roots"])
    except (ClientDisconnect, ValueError, RecursionError):
        return _response(envelope("invalid_rollback_evidence_request", "Invalid rollback evidence request"), 400)

    return await run_in_threadpool(_read_evidence, request, roots)
