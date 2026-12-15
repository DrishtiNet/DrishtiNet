"""
[INPUT]: Uses the authenticated desktop broker, its active workspace lease, and native-approved public identity.
[OUTPUT]: Exports the fixed peer router with fingerprint-bound revocation requests and receipts.
[POS]: Derives workspace scope and write times in the engine. Confirms committed writes and rechecks the lease before publishing peer summaries.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

import base64
import json
import re
import sqlite3
from time import time_ns

from fastapi import APIRouter, Request
from starlette.concurrency import run_in_threadpool

from app.core.errors import DomainError, envelope

from .desktop_intelligence_routes import _read_body
from .desktop_routes import _response, _workspace_unavailable
from .endpoint_peer_registry import (
    ENDPOINT_PEER_SCHEMA_VERSION,
    MAX_ENDPOINT_PUBLIC_KEY_BYTES,
    EndpointPeer,
    EndpointPeerStoreError,
    EndpointPeerSummary,
    commit_endpoint_peer,
    list_endpoint_peers,
    resolve_endpoint_peer,
    revoke_endpoint_peer,
)
from .endpoint_rotation_routes import handle_rotation
from .identity import _canonical_uuid
from .storage_quota import StorageQuotaError
from .workspace import write_workspace

router = APIRouter(prefix="/desktop/v1/endpoint-peers")

_REQUEST_FIELDS = {
    "register": {"public_key_der", "fingerprint"},
    "resolve": {"fingerprint"},
    "revoke": {"endpoint_id", "fingerprint"},
    "list": set(),
}
_STORE_ERRORS = {
    "invalid_fingerprint": ("invalid_endpoint_peer_request", 400),
    "invalid_public_key": ("invalid_endpoint_peer_request", 400),
    "fingerprint_mismatch": ("invalid_endpoint_peer_request", 400),
    "peer_revoked": ("endpoint_peer_revoked", 409),
    "peer_retired": ("endpoint_peer_retired", 409),
    "peer_binding_conflict": ("endpoint_peer_conflict", 409),
    "peer_credential_changed": ("endpoint_peer_credential_changed", 412),
    "peer_registry_full": ("endpoint_peer_registry_full", 409),
}


def _unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate field")
    return fields


def _fingerprint(value: object) -> bytes:
    if not isinstance(value, str) or re.fullmatch(r"[0-9a-f]{64}", value) is None:
        raise ValueError("invalid fingerprint")
    return bytes.fromhex(value)


def _public_key_der(value: object) -> bytes:
    if not isinstance(value, str):
        raise ValueError("invalid public key encoding")
    decoded = base64.b64decode(value, validate=True)
    if not 1 <= len(decoded) <= MAX_ENDPOINT_PUBLIC_KEY_BYTES or base64.b64encode(decoded).decode("ascii") != value:
        raise ValueError("invalid public key encoding")
    return decoded


def _public_peer(peer: EndpointPeer | EndpointPeerSummary) -> dict:
    return {
        "endpoint_id": peer.endpoint_id,
        "fingerprint": peer.fingerprint.hex(),
        "enrolled_at_ms": peer.enrolled_at_ms,
    }


def _error(code: str, status: int):
    return _response(envelope(code, "Endpoint peer operation failed"), status)


async def _handle(request: Request, operation: str):
    state = request.app.state
    if state.recovered_workspace or state.paired_recovery_activation is not None:
        return _error("endpoint_peer_reauthorization_required", 403)

    workspace = state.workspace
    lease = state.workspace_writer_lease
    database = state.workspace_database
    reader = state.workspace_reader
    if workspace is None or lease is None or lease.closed or database is None or reader is None:
        return _workspace_unavailable()
    if workspace.schema_version < ENDPOINT_PEER_SCHEMA_VERSION:
        return _error("endpoint_peer_registry_unsupported", 501)

    def workspace_is_current() -> bool:
        return state.workspace is workspace and state.workspace_writer_lease is lease and not lease.closed

    def run(payload: dict) -> dict | None:
        if not workspace_is_current():
            raise DomainError("Endpoint peer operation failed", code="workspace_unavailable", status=503)
        principal = workspace.principal
        if operation == "list":
            with reader() as connection:
                peers = list_endpoint_peers(connection, principal)
            return {"peers": [{**_public_peer(peer), "revoked_at_ms": peer.revoked_at_ms} for peer in peers]}

        if operation == "revoke":
            endpoint_id = payload["endpoint_id"]
            if not _canonical_uuid(endpoint_id):
                raise ValueError("invalid endpoint ID")
            fingerprint = _fingerprint(payload["fingerprint"])
            with write_workspace(database) as connection:
                revoked_at_ms = revoke_endpoint_peer(
                    connection, principal, endpoint_id, revoked_at_ms=time_ns() // 1_000_000,
                    expected_fingerprint=fingerprint,
                )
            if revoked_at_ms is None:
                return None
            return {"endpoint_id": endpoint_id, "fingerprint": fingerprint.hex(), "revoked_at_ms": revoked_at_ms}

        fingerprint = _fingerprint(payload["fingerprint"])
        if operation == "resolve":
            with reader() as connection:
                peer = resolve_endpoint_peer(connection, principal, fingerprint)
            return _public_peer(peer) if peer is not None else None

        key_der = _public_key_der(payload["public_key_der"])
        with write_workspace(database) as connection:
            peer = commit_endpoint_peer(connection, principal, key_der, fingerprint, enrolled_at_ms=time_ns() // 1_000_000)
        return _public_peer(peer)

    try:
        raw = await _read_body(request, "application/json", 8192 if operation == "register" else 256)
        payload = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_fields)
        if not isinstance(payload, dict) or payload.keys() != _REQUEST_FIELDS[operation]:
            raise ValueError("unexpected request fields")
        result = await run_in_threadpool(run, payload)
    except DomainError as error:
        return _response(envelope(error.code, error.message), error.status)
    except EndpointPeerStoreError as error:
        failure = _STORE_ERRORS.get(str(error))
        return _error(*failure) if failure is not None else _workspace_unavailable()
    except (ValueError, RecursionError):
        return _error("invalid_endpoint_peer_request", 400)
    except StorageQuotaError as error:
        if error.code == "workspace_storage_pressure":
            return _error("endpoint_peer_storage_full", 507)
        return _workspace_unavailable()
    except sqlite3.Error as error:
        if getattr(error, "sqlite_errorcode", None) == sqlite3.SQLITE_FULL:
            return _error("endpoint_peer_storage_full", 507)
        return _workspace_unavailable()

    if operation == "list" and not workspace_is_current():
        return _workspace_unavailable()
    if result is None:
        return _error("endpoint_peer_not_found", 404)
    return _response(result)


@router.post("/register")
async def register_peer(request: Request):
    return await _handle(request, "register")


@router.post("/resolve")
async def resolve_peer(request: Request):
    return await _handle(request, "resolve")


@router.post("/revoke")
async def revoke_peer(request: Request):
    return await _handle(request, "revoke")


@router.post("/list")
async def list_peers(request: Request):
    return await _handle(request, "list")


@router.post("/rotation")
async def rotate_peer(request: Request):
    return await handle_rotation(request)
