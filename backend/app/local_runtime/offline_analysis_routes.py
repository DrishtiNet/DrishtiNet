"""
[INPUT]: Uses the authenticated desktop broker, its current workspace and writer lease, and bounded JSON frames.
[OUTPUT]: Exports the private router for lexical URL observations and declared configuration findings.
[POS]: Admits requests under the active workspace lease and runs both analyzers in memory.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

import json
from collections.abc import Callable, Mapping

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from app.core.errors import DomainError, envelope

from .desktop_intelligence_routes import _read_body
from .desktop_routes import _response, _workspace_unavailable
from .offline_configuration_analysis import (
    MAX_CONFIGURATION_SNAPSHOT_BYTES,
    analyze_configuration_snapshot,
)
from .offline_url_trust import MAX_URL_LENGTH, analyze_offline_url

router = APIRouter(prefix="/desktop/v1/analysis")

# A supplementary Unicode character can consume two JSON escapes.
MAX_URL_REQUEST_BYTES = 12 * MAX_URL_LENGTH + len(b'{"url":""}')


def _analyze_url_frame(raw: bytes) -> dict:
    # Preserve duplicate fields for the single-field check.
    pairs = json.loads(raw.decode("utf-8"), object_pairs_hook=tuple)
    if not isinstance(pairs, tuple) or len(pairs) != 1 or pairs[0][0] != "url":
        raise ValueError("Invalid URL analysis request")
    return analyze_offline_url(pairs[0][1])


async def _analyze(
    request: Request,
    max_bytes: int,
    analyze: Callable[[bytes], Mapping[str, object]],
    invalid_code: str,
    invalid_message: str,
) -> JSONResponse:
    state = request.app.state
    workspace = getattr(state, "workspace", None)
    lease = getattr(state, "workspace_writer_lease", None)
    if workspace is None or lease is None or lease.closed:
        return _workspace_unavailable()

    def workspace_is_current() -> bool:
        return (
            getattr(state, "workspace", None) is workspace
            and getattr(state, "workspace_writer_lease", None) is lease
            and not lease.closed
        )

    try:
        raw = await _read_body(request, "application/json", max_bytes)
    except DomainError as error:
        response = _response(envelope(error.code, error.message), error.status)
    else:
        if not workspace_is_current():
            return _workspace_unavailable()
        try:
            result = analyze(raw)
        except (ValueError, RecursionError):
            response = _response(envelope(invalid_code, invalid_message), 400)
        else:
            response = _response(dict(result))

    return response if workspace_is_current() else _workspace_unavailable()


@router.post("/url")
async def analyze_url(request: Request) -> JSONResponse:
    return await _analyze(
        request, MAX_URL_REQUEST_BYTES, _analyze_url_frame,
        "invalid_url_analysis_request", "Invalid URL analysis request",
    )


@router.post("/configuration")
async def analyze_configuration(request: Request) -> JSONResponse:
    return await _analyze(
        request, MAX_CONFIGURATION_SNAPSHOT_BYTES, analyze_configuration_snapshot,
        "invalid_configuration_analysis_request", "Invalid configuration analysis request",
    )
