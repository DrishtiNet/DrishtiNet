"""
[INPUT]: The current workspace writer lease, native host approval, and a proof signed by the enrolled endpoint.
[OUTPUT]: A bounded one-use permission challenge, a commit-bound counter grant receipt, and exact period retirement.
[POS]: The authenticated private broker verifies endpoint-reported counter access before authorizing collection.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from dataclasses import dataclass
from re import fullmatch
from secrets import token_bytes
from struct import pack
from threading import Lock
from uuid import UUID, uuid4

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from ..danie_evidence.schema import immediate
from ..endpoint_counter_contract import _load_p256_key
from ..endpoint_peer_registry import resolve_endpoint_peer
from ..identity import LocalPrincipal, _canonical_uuid
from .errors import DanieRuntimeError

_DOMAIN = b"DrishtiNet/endpoint-counter-permission/v1\0"
_COUNTER_AND_RETENTION = b"\x05"
_LIFETIME_MS = 30_000
_MAX_CONTEXTS = 256
_MAX_PER_ENDPOINT = 8
_MAX_TIMESTAMP_MS = (1 << 53) - 1
_FORBIDDEN_STATES = {"paused", "disconnected", "permission_revoked", "source_unavailable", "runtime_retired"}


@dataclass(slots=True)
class PermissionChallenge:
    principal: LocalPrincipal
    endpoint_id: str
    fingerprint: bytes
    host_approved_at_ms: int
    session_id: str
    nonce: bytes
    runtime_generation: int
    writer_generation: int
    authorization_id: str | None
    issued_at_ms: int
    expires_at_ms: int
    committed_signature: bytes | None = None
    committed_period: str | None = None

    def transcript(self) -> bytes:
        return b"".join((
            _DOMAIN,
            UUID(self.principal.installation_id).bytes,
            UUID(self.principal.workspace_id).bytes,
            UUID(self.principal.organization_id).bytes,
            UUID(self.endpoint_id).bytes,
            UUID(self.session_id).bytes,
            UUID(self.authorization_id).bytes if self.authorization_id else bytes(16),
            self.fingerprint,
            self.nonce,
            pack("!4Q", self.runtime_generation, self.writer_generation, self.issued_at_ms, self.expires_at_ms),
            _COUNTER_AND_RETENTION,
        ))

    def receipt(self, authorization_id: str | None) -> dict:
        return {
            "version": 1, "runtime_generation": self.runtime_generation, "writer_generation": self.writer_generation,
            "authorization_id": authorization_id, "session_id": self.session_id, "endpoint_id": self.endpoint_id,
            "fingerprint": self.fingerprint.hex(),
        }


class PeerPermissions:
    """Retain challenges and exact retries only for this live runtime."""

    def __init__(self):
        self.lock = Lock()
        self.contexts: dict[str, PermissionChallenge] = {}


def _host_approval(connection, runtime, endpoint_id: str) -> tuple[bytes, int]:
    host, _, state = runtime._grant(connection, endpoint_id)
    if not host or state in _FORBIDDEN_STATES:
        raise DanieRuntimeError("monitoring_not_authorized")
    pending = connection.execute(
        """SELECT a.fingerprint, a.host_approved_at_ms FROM danie_pending_approval AS a
           JOIN endpoint_peers AS p ON p.organization_id = ? AND p.endpoint_id = a.endpoint_id
               AND p.fingerprint = a.fingerprint AND p.revoked_at_ms IS NULL
           WHERE a.workspace_id = ? AND a.endpoint_id = ? AND a.writer_generation = ?
             AND a.host_approved_at_ms IS NOT NULL""",
        (runtime.principal.organization_id, runtime.principal.workspace_id, endpoint_id, runtime.lease.generation),
    ).fetchone()
    if pending is None:
        raise DanieRuntimeError("monitoring_not_authorized")
    return pending[0], pending[1]


def issue(connection, runtime, endpoint_id: str, now_ms: int) -> dict:
    runtime._live()
    runtime._endpoint(endpoint_id)
    runtime._clock(now_ms)
    if now_ms > _MAX_TIMESTAMP_MS - _LIFETIME_MS:
        raise DanieRuntimeError("invalid_peer_permission")
    permissions = runtime.peer_permissions
    with permissions.lock:
        permissions.contexts = {
            key: context for key, context in permissions.contexts.items() if now_ms < context.expires_at_ms
        }
        if len(permissions.contexts) >= _MAX_CONTEXTS or sum(
            context.endpoint_id == endpoint_id for context in permissions.contexts.values()
        ) >= _MAX_PER_ENDPOINT:
            raise DanieRuntimeError("peer_permission_sessions_full")
        with immediate(connection, runtime.lease):
            fingerprint, approved_at = _host_approval(connection, runtime, endpoint_id)
            period = runtime._active_period(connection, endpoint_id)
            context = PermissionChallenge(
                runtime.principal, endpoint_id, fingerprint, approved_at, str(uuid4()), token_bytes(32), runtime.generation,
                runtime.lease.generation, period[0] if period else None, now_ms, now_ms + _LIFETIME_MS,
            )
        permissions.contexts[context.session_id] = context
    return {
        **context.receipt(context.authorization_id),
        "installation_id": context.principal.installation_id,
        "workspace_id": context.principal.workspace_id,
        "organization_id": context.principal.organization_id,
        "nonce": context.nonce.hex(), "issued_at_ms": context.issued_at_ms, "expires_at_ms": context.expires_at_ms,
    }


def submit(connection, runtime, session_id: str, signature: str, now_ms: int) -> dict:
    runtime._live()
    runtime._clock(now_ms)
    if not _canonical_uuid(session_id) or type(signature) is not str or not fullmatch(r"(?:[0-9a-f]{2}){8,72}", signature):
        raise DanieRuntimeError("invalid_peer_permission")
    proof = bytes.fromhex(signature)
    permissions = runtime.peer_permissions
    with permissions.lock:
        context = permissions.contexts.get(session_id)
        if (
            context is None or not context.issued_at_ms <= now_ms < context.expires_at_ms
            or context.runtime_generation != runtime.generation or context.writer_generation != runtime.lease.generation
            or context.principal != runtime.principal
        ):
            raise DanieRuntimeError("peer_permission_expired")
        with immediate(connection, runtime.lease):
            if _host_approval(connection, runtime, context.endpoint_id) != (context.fingerprint, context.host_approved_at_ms):
                raise DanieRuntimeError("peer_permission_approval_changed")
            active = runtime._active_period(connection, context.endpoint_id)
            active_id = active[0] if active else None
            if context.committed_signature is not None:
                if active_id != context.committed_period or proof != context.committed_signature:
                    raise DanieRuntimeError("peer_permission_replayed")
                return context.receipt(context.committed_period)
            if active_id != context.authorization_id:
                raise DanieRuntimeError("peer_permission_period_changed")
            peer = resolve_endpoint_peer(connection, runtime.principal, context.fingerprint)
            if peer is None or peer.endpoint_id != context.endpoint_id:
                raise DanieRuntimeError("peer_permission_credential_changed")
            try:
                _load_p256_key(peer.public_key_der).verify(proof, context.transcript(), ec.ECDSA(hashes.SHA256()))
            except InvalidSignature:
                raise DanieRuntimeError("peer_permission_signature_invalid") from None
            if active_id is None:
                runtime.persist_authorization(
                    connection, context.endpoint_id, "authorize_endpoint", os_permission="granted",
                    source_state="counter_only", now_ms=now_ms, expected_fingerprint=context.fingerprint,
                    require_host=True,
                )
                active = runtime._active_period(connection, context.endpoint_id)
                if active is None:
                    raise DanieRuntimeError("monitoring_not_authorized")
                active_id = active[0]
        context.committed_signature = proof
        context.committed_period = active_id
        return context.receipt(active_id)


def retire(connection, runtime, endpoint_id: str, authorization_id: str, fingerprint: str, now_ms: int, *, reason="disconnected") -> dict:
    runtime._live()
    runtime._endpoint(endpoint_id)
    runtime._clock(now_ms)
    if not _canonical_uuid(authorization_id) or type(fingerprint) is not str or not fullmatch(r"[0-9a-f]{64}", fingerprint):
        raise DanieRuntimeError("invalid_peer_permission")
    if type(reason) is not str or reason not in {"disconnected", "permission_revoked", "source_unavailable"}:
        raise DanieRuntimeError("invalid_peer_permission")
    fingerprint_bytes = bytes.fromhex(fingerprint)
    with immediate(connection, runtime.lease):
        prior = connection.execute(
            """SELECT retired_at_ms FROM danie_authorization_period
               WHERE workspace_id = ? AND organization_id = ? AND endpoint_id = ? AND authorization_id = ?
                 AND fingerprint = ? AND runtime_generation = ? AND writer_generation = ?""",
            (runtime.principal.workspace_id, runtime.principal.organization_id, endpoint_id, authorization_id,
             fingerprint_bytes, runtime.generation, runtime.lease.generation),
        ).fetchone()
        if prior is None:
            raise DanieRuntimeError("peer_permission_period_changed")
        if prior[0] is None:
            runtime.persist_permission_retirement(
                connection, endpoint_id, authorization_id=authorization_id,
                expected_fingerprint=fingerprint_bytes, now_ms=now_ms, reason=reason,
            )
    return {
        "version": 1, "runtime_generation": runtime.generation, "endpoint_id": endpoint_id,
        "authorization_id": authorization_id, "retired": True,
    }
