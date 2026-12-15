"""
[INPUT]: Uses an authenticated primary workspace lease and native rotation selectors.
[OUTPUT]: Issues bounded challenges, verifies dual P-256 proofs, and reconstructs durable receipts.
[POS]: Admits rotation through the fixed peer broker. The Rust host owns operator confirmation.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

from __future__ import annotations

import base64
import hashlib
import json
import sqlite3
from dataclasses import dataclass
from secrets import token_bytes
from threading import Lock
from time import monotonic_ns, time_ns

from fastapi import Request
from starlette.concurrency import run_in_threadpool

from app.core.errors import DomainError, envelope

from .desktop_intelligence_routes import _read_body
from .desktop_routes import _response, _workspace_unavailable
from .endpoint_peer_registry import (
    EndpointPeerStoreError,
    read_endpoint_by_id,
    read_endpoint_rotation,
    rotate_endpoint_peer,
)
from .endpoint_rotation_proof import (
    EndpointRotationChallenge,
    endpoint_rotation_transcript,
    verify_endpoint_rotation_proof,
)
from .identity import _canonical_uuid
from .storage_quota import StorageQuotaError
from .workspace import write_workspace

_MAX_BODY = 2048
_MAX_PENDING = 16
_LIFETIME_MS = 60_000
_FIELDS = {
    "describe": {"operation", "endpoint_id"},
    "offer": {"operation", "endpoint_id", "current_fingerprint", "replacement_fingerprint"},
    "commit": {"operation", "endpoint_id", "nonce", "replacement_key", "current_signature", "replacement_signature"},
    "receipt": {"operation", "endpoint_id", "current_fingerprint", "replacement_fingerprint"},
}


def _error(code, status):
    return _response(envelope(code, "Endpoint rotation failed"), status)


def _unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate field")
    return fields


def _digest(value):
    if type(value) is not str or len(value) != 64:
        raise ValueError("invalid digest")
    raw = bytes.fromhex(value)
    if raw.hex() != value:
        raise ValueError("noncanonical digest")
    return raw


def _der(value, minimum, maximum):
    if type(value) is not str:
        raise ValueError("invalid der")
    raw = base64.b64decode(value, validate=True)
    if not minimum <= len(raw) <= maximum or base64.b64encode(raw).decode("ascii") != value:
        raise ValueError("invalid der")
    return raw


@dataclass
class _Offer:
    proof: EndpointRotationChallenge
    payload_digest: bytes | None = None


class RotationOffers:
    """One live offer per endpoint. The identity transition owns the durable receipt."""

    def __init__(self, lease, broker):
        self.lease = lease
        self.broker = broker
        self._lock = Lock()
        self._offers: dict[str, _Offer] = {}

    def run(self, payload, workspace, reader, database, current):
        endpoint = payload["endpoint_id"]
        operation = payload["operation"]
        with self._lock:
            if not current():
                raise EndpointPeerStoreError("workspace_unavailable")
            now = monotonic_ns() // 1_000_000
            self._offers = {endpoint: offer for endpoint, offer in self._offers.items() if now < offer.proof.expires_at_ms}
            principal = workspace.principal
            scope = {
                "installation_id": principal.installation_id,
                "workspace_id": principal.workspace_id,
                "organization_id": principal.organization_id,
                "endpoint_id": endpoint,
            }
            scope = {"scope": scope, "runtime_generation": self.broker.generation}
            if operation in ("receipt", "offer"):
                before = _digest(payload["current_fingerprint"])
                after = _digest(payload["replacement_fingerprint"])
                if before == after:
                    raise ValueError("equal keys")
            if operation == "receipt":
                return self._receipt(reader, principal, endpoint, before, after, scope)

            with reader() as connection:
                peer = read_endpoint_by_id(connection, principal, endpoint)
            if peer is None or peer.revoked_at_ms is not None:
                raise EndpointPeerStoreError("inactive_rotation_peer")
            if operation == "describe":
                return {**scope, "fingerprint": peer.fingerprint.hex()}

            offer = self._offers.get(endpoint)
            if operation == "offer":
                if peer.fingerprint != before or (offer is not None and (
                    offer.proof.current_fingerprint != before or offer.proof.replacement_fingerprint != after
                )):
                    raise EndpointPeerStoreError("rotation_conflict")
                if offer is None:
                    if len(self._offers) >= _MAX_PENDING:
                        raise EndpointPeerStoreError("rotation_busy")
                    offer = _Offer(EndpointRotationChallenge(
                        principal, endpoint, before, after, self.broker.generation,
                        token_bytes(32), now, now + _LIFETIME_MS,
                    ))
                    self._offers[endpoint] = offer
                return {
                    **scope, "current_fingerprint": before.hex(), "replacement_fingerprint": after.hex(),
                    "nonce": offer.proof.nonce.hex(), "issued_at_ms": offer.proof.issued_at_ms,
                    "expires_at_ms": offer.proof.expires_at_ms,
                    "transcript": base64.b64encode(endpoint_rotation_transcript(offer.proof)).decode("ascii"),
                }

            nonce = _digest(payload["nonce"])
            key = _der(payload["replacement_key"], 91, 91)
            current_sig = _der(payload["current_signature"], 8, 72)
            replacement_sig = _der(payload["replacement_signature"], 8, 72)
            if offer is None or nonce != offer.proof.nonce:
                raise EndpointPeerStoreError("inactive_rotation_offer")
            proof = offer.proof
            packet_id = hashlib.sha256(
                json.dumps(payload, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")
            ).digest()
            if offer.payload_digest is not None:
                if offer.payload_digest != packet_id:
                    raise EndpointPeerStoreError("rotation_conflict")
                return self._receipt(reader, principal, endpoint, proof.current_fingerprint, proof.replacement_fingerprint, scope)

            verified = verify_endpoint_rotation_proof(
                principal=principal,
                current_peer=peer,
                broker_generation=self.broker.generation,
                challenge=proof,
                replacement_public_key_der=key,
                current_signature_der=current_sig,
                replacement_signature_der=replacement_sig,
                now_ms=now,
                max_lifetime_ms=_LIFETIME_MS,
            )
            with write_workspace(database) as connection:
                if not current() or monotonic_ns() // 1_000_000 >= proof.expires_at_ms:
                    raise EndpointPeerStoreError("inactive_rotation_offer")
                rotated = rotate_endpoint_peer(
                    connection, principal, endpoint, proof.current_fingerprint, verified.replacement_public_key_der,
                    proof.replacement_fingerprint, rotated_at_ms=time_ns() // 1_000_000,
                )
            if rotated is None:
                raise EndpointPeerStoreError("inactive_rotation_peer")
            offer.payload_digest = packet_id
            return self._receipt(reader, principal, endpoint, proof.current_fingerprint, proof.replacement_fingerprint, scope)

    @staticmethod
    def _receipt(reader, principal, endpoint, before, after, scope):
        with reader() as connection:
            rotated_at = read_endpoint_rotation(connection, principal, endpoint, before, after)
        if rotated_at is None:
            raise EndpointPeerStoreError("missing_rotation_receipt")
        return {
            **scope, "current_fingerprint": before.hex(), "replacement_fingerprint": after.hex(),
            "rotated_at_ms": rotated_at,
        }


async def handle_rotation(request: Request):
    state = request.app.state
    if state.recovered_workspace or state.paired_recovery_activation is not None:
        return _error("endpoint_peer_reauthorization_required", 403)
    workspace, lease = state.workspace, state.workspace_writer_lease
    database, reader, broker = state.workspace_database, state.workspace_reader, state.broker_session

    def current():
        return (
            workspace is not None and lease is not None and not lease.closed and database is not None
            and reader is not None and broker is not None and state.broker_session is broker
            and state.workspace is workspace and state.workspace_writer_lease is lease
        )

    if not current():
        return _workspace_unavailable()
    if workspace.schema_version < 13:
        return _error("endpoint_peer_rotation_unsupported", 501)
    offers = getattr(state, "endpoint_rotation_offers", None)
    if offers is None or offers.lease is not lease or offers.broker is not broker:
        offers = state.endpoint_rotation_offers = RotationOffers(lease, broker)
    try:
        raw = await _read_body(request, "application/json", _MAX_BODY)
        payload = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_fields)
        if (
            type(payload) is not dict or type(payload.get("operation")) is not str
            or payload.keys() != _FIELDS.get(payload["operation"])
            or not _canonical_uuid(payload.get("endpoint_id"))
        ):
            raise ValueError("invalid rotation request")
        value = await run_in_threadpool(offers.run, payload, workspace, reader, database, current)
    except DomainError as error:
        return _response(envelope(error.code, error.message), error.status)
    except EndpointPeerStoreError as error:
        code = str(error)
        if code == "workspace_unavailable":
            return _workspace_unavailable()
        if code == "missing_rotation_receipt":
            return _error(code, 404)
        return _error("endpoint_peer_rotation_conflict", 409)
    except (ValueError, RecursionError):
        return _error("invalid_endpoint_peer_rotation", 400)
    except StorageQuotaError as error:
        if error.code == "workspace_storage_pressure":
            return _error("endpoint_peer_storage_full", 507)
        return _workspace_unavailable()
    except sqlite3.Error as error:
        if getattr(error, "sqlite_errorcode", None) == sqlite3.SQLITE_FULL:
            return _error("endpoint_peer_storage_full", 507)
        return _workspace_unavailable()
    return _response(value) if current() else _workspace_unavailable()
