"""
[INPUT]: The leased workspace, native flow-specific host approval, and the enrolled endpoint's signed source scope.
[OUTPUT]: Short-lived permission and report challenges and exact flow timing transcripts bound to one durable flow grant and source session.
[POS]: Authorizes remote TCP and UDP metadata independently of the counter and local BPF grants.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

from dataclasses import dataclass
from re import fullmatch
from secrets import token_bytes
from struct import pack
from threading import Lock
from uuid import UUID, uuid4

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from ..danie_evidence.decisions import persist_enrolled_endpoint, persist_policy
from ..danie_evidence.schema import MAX_TIMESTAMP_MS, DanieEvidenceError, immediate, require_active_policy
from ..endpoint_counter_contract import _load_p256_key
from ..endpoint_peer_registry import resolve_endpoint_peer
from ..identity import LocalPrincipal, _canonical_uuid
from ..live_flow_history import LiveFlowStoreError, _canonical, _unicast
from .errors import DanieRuntimeError

_POLICY = "endpoint-flow-retention-v1"
_PERMISSION_DOMAIN = b"DrishtiNet/endpoint-flow-permission/v1\0"
_CLOCK_DOMAIN = b"DrishtiNet/endpoint-flow-clock/v1\0"
_REPORT_DOMAIN = b"DrishtiNet/endpoint-flow-report/v1\0"
_FLOW_AND_RETENTION = b"\x06"
_GRANT_MS = 30 * 60_000
_CHALLENGE_MS = 30_000
_MAX_CONTEXTS = 256
_MAX_PER_ENDPOINT = 20
_MAX_PERIODS = 1024
_MAX_SEQUENCE = (1 << 63) - 1
_PERIOD_FIELDS = (
    "authorization_id", "source_session_id", "fingerprint", "policy_revision",
    "endpoint_approved_at_ms", "interface_index", "local_addresses_json", "last_sequence",
    "last_end_ms", "expires_at_ms",
)
_RETIRE_REASONS = {"disconnected", "permission_revoked", "source_unavailable", "paused"}


@dataclass(frozen=True, slots=True)
class FlowPeriod:
    authorization_id: str
    source_session_id: str
    fingerprint: bytes
    policy_revision: str
    endpoint_approved_at_ms: int | None
    interface_index: int | None
    local_addresses_json: str | None
    last_sequence: int
    last_end_ms: int | None
    expires_at_ms: int


@dataclass(frozen=True, slots=True)
class FlowChallenge:
    principal: LocalPrincipal
    endpoint_id: str
    runtime_generation: int
    writer_generation: int
    period: FlowPeriod
    session_id: str
    nonce: bytes
    issued_at_ms: int
    expires_at_ms: int
    next_sequence: int | None
    lease_id: str | None = None

    def _ids(self) -> bytes:
        return b"".join(UUID(value).bytes for value in (
            self.principal.installation_id, self.principal.workspace_id, self.principal.organization_id,
            self.endpoint_id, self.session_id, self.period.authorization_id,
        ))

    def _times(self) -> bytes:
        return pack("!4Q", self.runtime_generation, self.writer_generation, self.issued_at_ms, self.expires_at_ms)

    def permission_transcript(self, interface_index: int, addresses: list[str]) -> bytes:
        encoded = b"".join(bytes((len(address),)) + address.encode("ascii") for address in addresses)
        return b"".join((
            _PERMISSION_DOMAIN, self._ids(), self.period.fingerprint, self.nonce, self._times(),
            _FLOW_AND_RETENTION, UUID(self.period.source_session_id).bytes,
            pack("!IB", interface_index, len(addresses)), encoded,
        ))

    def report_transcript(self, sequence: int, digest: bytes) -> bytes:
        return b"".join((
            _REPORT_DOMAIN, self._ids(), UUID(self.period.source_session_id).bytes,
            self.period.fingerprint, self.nonce, self._times(), pack("!Q", sequence), digest,
        ))

    def clock_transcript(self, after, nonce, sent_ms, endpoint_ms, elapsed_ms, collection_id, window_digest) -> bytes:
        return b"".join((
            _CLOCK_DOMAIN, self._ids(), UUID(self.period.source_session_id).bytes,
            self.period.fingerprint, self.nonce, self._times(),
            pack("!QB", self.next_sequence, int(after)), nonce,
            pack("!3Q", sent_ms, endpoint_ms, elapsed_ms), collection_id, window_digest,
        ))

    def receipt(self) -> dict:
        return {
            "version": 1, "runtime_generation": self.runtime_generation, "writer_generation": self.writer_generation,
            "authorization_id": self.period.authorization_id, "session_id": self.session_id,
            "source_session_id": self.period.source_session_id, "endpoint_id": self.endpoint_id,
            "fingerprint": self.period.fingerprint.hex(),
        }

    def document(self) -> dict:
        payload = {
            **self.receipt(), "installation_id": self.principal.installation_id,
            "workspace_id": self.principal.workspace_id, "organization_id": self.principal.organization_id,
            "nonce": self.nonce.hex(), "issued_at_ms": self.issued_at_ms, "expires_at_ms": self.expires_at_ms,
        }
        if self.next_sequence is not None:
            payload.update(next_sequence=self.next_sequence, last_end_ms=self.period.last_end_ms)
        return payload


class FlowChallenges:
    """Keep bounded, generation-local nonces. SQLite owns flow authority and replay state."""

    def __init__(self):
        self._lock = Lock()
        self._known: dict[str, FlowChallenge] = {}

    def issue(self, runtime, endpoint_id, period, now_ms, *, report: bool, lease_id=None, lease_expiry=None) -> FlowChallenge:
        next_sequence = period.last_sequence + 1 if report else None
        if next_sequence == _MAX_SEQUENCE + 1:
            raise DanieRuntimeError("flow_sequence_exhausted")
        with self._lock:
            self._known = {
                key: context for key, context in self._known.items()
                if context.expires_at_ms > now_ms and (
                    context.endpoint_id != endpoint_id or context.period.authorization_id == period.authorization_id
                )
            }
            exact = next((
                context for context in self._known.values()
                if context.issued_at_ms <= now_ms and context.period.authorization_id == period.authorization_id
                and context.next_sequence == next_sequence and context.lease_id == lease_id
            ), None)
            if exact is not None:
                return exact
            if len(self._known) >= _MAX_CONTEXTS or sum(
                context.endpoint_id == endpoint_id for context in self._known.values()
            ) >= _MAX_PER_ENDPOINT:
                raise DanieRuntimeError("flow_challenges_full")
            expires = min(now_ms + _CHALLENGE_MS, period.expires_at_ms)
            if lease_expiry is not None:
                expires = min(expires, lease_expiry)
            context = FlowChallenge(
                runtime.principal, endpoint_id, runtime.generation, runtime.lease.generation, period,
                str(uuid4()), token_bytes(32), now_ms, expires, next_sequence, lease_id,
            )
            self._known[context.session_id] = context
            return context

    def get(self, runtime, session_id, now_ms, *, report: bool) -> FlowChallenge:
        if not _canonical_uuid(session_id):
            raise DanieRuntimeError("invalid_flow_challenge")
        with self._lock:
            context = self._known.get(session_id)
        if (
            context is None or not context.issued_at_ms <= now_ms < context.expires_at_ms
            or context.principal != runtime.principal or context.runtime_generation != runtime.generation
            or context.writer_generation != runtime.lease.generation or (context.next_sequence is not None) != report
        ):
            raise DanieRuntimeError("flow_challenge_expired")
        return context


def _check(runtime, now_ms) -> None:
    runtime._live()
    runtime._clock(now_ms)


def _fingerprint(value) -> bytes:
    if type(value) is not str or fullmatch(r"[0-9a-f]{64}", value) is None:
        raise DanieRuntimeError("invalid_flow_credential")
    return bytes.fromhex(value)


def active_flow_period(connection, runtime, endpoint_id, now_ms) -> FlowPeriod:
    selected = ", ".join(f"a.{name}" for name in _PERIOD_FIELDS)
    row = connection.execute(
        f"""SELECT {selected}
            FROM danie_flow_period AS a
            JOIN endpoint_peers AS p USING (organization_id, endpoint_id)
            WHERE a.workspace_id = ? AND a.organization_id = ? AND a.endpoint_id = ?
              AND a.runtime_generation = ? AND a.writer_generation = ? AND a.retired_at_ms IS NULL
              AND a.host_approved_at_ms <= ? AND a.expires_at_ms > ?
              AND p.revoked_at_ms IS NULL AND p.fingerprint = a.fingerprint""",
        (runtime.principal.workspace_id, runtime.principal.organization_id, endpoint_id,
         runtime.generation, runtime.lease.generation, now_ms, now_ms),
    ).fetchone()
    if row is None:
        raise DanieRuntimeError("flow_not_authorized")
    period = FlowPeriod(*row)
    if period.endpoint_approved_at_ms is not None:
        _require_policy(connection, runtime, endpoint_id, period.policy_revision)
    return period


def _require_policy(connection, runtime, endpoint_id, revision) -> None:
    try:
        require_active_policy(connection, runtime.principal.workspace_id, endpoint_id, revision, permission="storage")
    except DanieEvidenceError:
        raise DanieRuntimeError("flow_not_authorized") from None


def approve_host(connection, runtime, endpoint_id, fingerprint, now_ms) -> dict:
    _check(runtime, now_ms)
    runtime._endpoint(endpoint_id)
    if now_ms > MAX_TIMESTAMP_MS - _GRANT_MS:
        raise DanieRuntimeError("invalid_clock")
    credential = _fingerprint(fingerprint)
    with immediate(connection, runtime.lease):
        principal = runtime.principal
        peer = resolve_endpoint_peer(connection, principal, credential)
        if peer is None or peer.endpoint_id != endpoint_id:
            raise DanieRuntimeError("flow_not_authorized")
        try:
            _load_p256_key(peer.public_key_der)
        except ValueError:
            raise DanieRuntimeError("invalid_flow_credential") from None
        connection.execute(
            """UPDATE danie_flow_period SET retired_at_ms = MAX(host_approved_at_ms, MIN(expires_at_ms, ?))
               WHERE workspace_id = ? AND retired_at_ms IS NULL
                 AND (expires_at_ms <= ? OR writer_generation != ? OR runtime_generation != ?)""",
            (now_ms, principal.workspace_id, now_ms, runtime.lease.generation, runtime.generation),
        )
        prior = connection.execute(
            """SELECT 1 FROM danie_flow_period
               WHERE workspace_id = ? AND endpoint_id = ? AND retired_at_ms IS NULL""",
            (principal.workspace_id, endpoint_id),
        ).fetchone()
        if prior is None:
            _reserve_period(connection, principal.workspace_id, now_ms)
            connection.execute(
                """INSERT INTO danie_flow_period (
                       authorization_id, workspace_id, organization_id, endpoint_id, fingerprint,
                       runtime_generation, writer_generation, source_session_id, policy_revision,
                       host_approved_at_ms, expires_at_ms
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (str(uuid4()), principal.workspace_id, principal.organization_id, endpoint_id, credential,
                 runtime.generation, runtime.lease.generation, str(uuid4()), _POLICY, now_ms, now_ms + _GRANT_MS),
            )
        period = active_flow_period(connection, runtime, endpoint_id, now_ms)
    return runtime.flow_challenges.issue(runtime, endpoint_id, period, now_ms, report=False).document()


def _reserve_period(connection, workspace_id, now_ms) -> None:
    connection.execute(
        """DELETE FROM danie_flow_period
           WHERE workspace_id = ? AND retired_at_ms <= ? AND NOT EXISTS (
               SELECT 1 FROM danie_authorized_flow WHERE authorization_id = danie_flow_period.authorization_id
           )""",
        (workspace_id, now_ms - _GRANT_MS),
    )
    total = connection.execute(
        "SELECT COUNT(*) FROM danie_flow_period WHERE workspace_id = ?", (workspace_id,),
    ).fetchone()[0]
    if total >= _MAX_PERIODS:
        raise DanieRuntimeError("flow_storage_full")


def issue(connection, runtime, endpoint_id, now_ms, *, report: bool, lease_id=None) -> dict:
    from .monitoring_renewal import require_lease

    _check(runtime, now_ms)
    runtime._endpoint(endpoint_id)
    with immediate(connection, runtime.lease):
        period = active_flow_period(connection, runtime, endpoint_id, now_ms)
        expiry = None
        if report:
            if period.endpoint_approved_at_ms is None:
                raise DanieRuntimeError("flow_not_authorized")
            expiry = require_lease(connection, runtime, "flow", period.authorization_id, lease_id, now_ms)
        return runtime.flow_challenges.issue(runtime, endpoint_id, period, now_ms, report=report,
                                             lease_id=lease_id, lease_expiry=expiry).document()


def require_challenged_period(connection, runtime, context: FlowChallenge, now_ms: int) -> FlowPeriod:
    period = active_flow_period(connection, runtime, context.endpoint_id, now_ms)
    if (
        period.authorization_id != context.period.authorization_id
        or period.fingerprint != context.period.fingerprint or period.source_session_id != context.period.source_session_id
    ):
        raise DanieRuntimeError("flow_not_authorized")
    return period


def verify_flow_proof(connection, context: FlowChallenge, signature, transcript: bytes) -> bytes:
    if type(signature) is not str or fullmatch(r"(?:[0-9a-f]{2}){8,72}", signature) is None:
        raise DanieRuntimeError("invalid_flow_signature")
    proof = bytes.fromhex(signature)
    peer = resolve_endpoint_peer(connection, context.principal, context.period.fingerprint)
    if peer is None or peer.endpoint_id != context.endpoint_id:
        raise DanieRuntimeError("flow_not_authorized")
    try:
        _load_p256_key(peer.public_key_der).verify(proof, transcript, ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError):
        raise DanieRuntimeError("invalid_flow_signature") from None
    return proof


def approve_endpoint(connection, runtime, session_id, signature, interface_index, local_addresses, now_ms) -> dict:
    _check(runtime, now_ms)
    context = runtime.flow_challenges.get(runtime, session_id, now_ms, report=False)
    if (
        type(interface_index) is not int or not 1 <= interface_index <= 0xFFFFFFFF
        or type(local_addresses) is not list or not 1 <= len(local_addresses) <= 64
    ):
        raise DanieRuntimeError("invalid_flow_scope")
    try:
        addresses = sorted({str(_unicast(address)) for address in local_addresses})
    except LiveFlowStoreError:
        raise DanieRuntimeError("invalid_flow_scope") from None
    if len(addresses) != len(local_addresses):
        raise DanieRuntimeError("invalid_flow_scope")
    addresses_json = _canonical(addresses)
    with immediate(connection, runtime.lease):
        period = require_challenged_period(connection, runtime, context, now_ms)
        verify_flow_proof(connection, context, signature, context.permission_transcript(interface_index, addresses))
        if period.endpoint_approved_at_ms is not None:
            if (period.interface_index, period.local_addresses_json) != (interface_index, addresses_json):
                raise DanieRuntimeError("flow_scope_changed")
        else:
            persist_enrolled_endpoint(connection, runtime.lease, context.endpoint_id)
            persist_policy(
                connection, runtime.lease, endpoint_id=context.endpoint_id, revision=period.policy_revision,
                storage_permitted=True, export_permitted=False, delete_permitted=True, retention_days=30,
            )
            _require_policy(connection, runtime, context.endpoint_id, period.policy_revision)
            connection.execute(
                """UPDATE danie_flow_period
                   SET endpoint_approved_at_ms = ?, interface_index = ?, local_addresses_json = ?
                   WHERE authorization_id = ?""",
                (now_ms, interface_index, addresses_json, period.authorization_id),
            )
    return context.receipt()


def retire(connection, runtime, endpoint_id, authorization_id, fingerprint, reason, now_ms) -> dict:
    _check(runtime, now_ms)
    runtime._endpoint(endpoint_id)
    if not _canonical_uuid(authorization_id) or type(reason) is not str or reason not in _RETIRE_REASONS:
        raise DanieRuntimeError("invalid_flow_scope")
    credential = _fingerprint(fingerprint)
    with immediate(connection, runtime.lease):
        result = connection.execute(
            """UPDATE danie_flow_period
               SET retired_at_ms = COALESCE(retired_at_ms, MAX(host_approved_at_ms, MIN(expires_at_ms, ?)))
               WHERE workspace_id = ? AND organization_id = ? AND endpoint_id = ? AND authorization_id = ?
                 AND fingerprint = ? AND runtime_generation = ? AND writer_generation = ?""",
            (now_ms, runtime.principal.workspace_id, runtime.principal.organization_id, endpoint_id, authorization_id,
             credential, runtime.generation, runtime.lease.generation),
        )
        if result.rowcount != 1:
            raise DanieRuntimeError("flow_not_authorized")
    return {"version": 1, "runtime_generation": runtime.generation, "endpoint_id": endpoint_id,
            "authorization_id": authorization_id, "retired": True}


def retire_flow_grants(connection, workspace_id: str, now_ms: int) -> None:
    connection.execute(
        """UPDATE danie_flow_period
           SET retired_at_ms = MAX(host_approved_at_ms, MIN(expires_at_ms, ?))
           WHERE workspace_id = ? AND retired_at_ms IS NULL""",
        (now_ms, workspace_id),
    )
