"""
[INPUT]: Native-reviewed renewal scope, leased monitoring authorization and an enrolled endpoint signature.
[OUTPUT]: A versioned proof offer, durable exact-retry receipt, and report admission fence.
[POS]: Replaces one counter or flow lease atomically under the original evidence authorization.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from dataclasses import dataclass
from hashlib import sha256
from ipaddress import ip_address
from re import fullmatch
from secrets import token_bytes
from struct import pack
from uuid import UUID, uuid4
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from ..danie_evidence.schema import DanieEvidenceError, immediate, require_active_policy
from ..endpoint_counter_contract import _load_p256_key
from ..endpoint_peer_registry import resolve_endpoint_peer
from ..identity import _canonical_uuid
from ..live_flow_history import LiveFlowStoreError, _canonical, _unicast
from .errors import DanieRuntimeError

_DOMAIN = b"DrishtiNet/monitoring-lease/v1\0"
_SOURCE = {"counter": 1, "flow": 2}
_MIN_LEASE_MS = 60_000
_MAX_LEASE_MS = 1_800_000
_MAX_APPROVAL_MS = 7_200_000
_PROOF_LIFETIME_MS = 20_000
_MAX_PROOF_FAILURES = 3
_MAX_GENERATION_ATTEMPTS = 3
_MAX_POLICIES = 128
_HISTORY_MS = 30 * 86_400_000

TRANSPORT_FIELDS = {
    "renewal_offer": {
        "operation", "source", "endpoint_id", "authorization_id", "prior_lease_id", "approval_id",
        "absolute_deadline_ms", "lease_ms", "interface_index", "local_addresses", "host_address",
    },
    "renewal_commit": {"operation", "offer_id", "signature"},
}
_POLICY_COLUMNS = """
    source, endpoint_id, authorization_id, approval_id, absolute_deadline_ms, lease_ms, interface_index,
    local_addresses_json, host_address, fingerprint, runtime_generation, writer_generation, policy_revision,
    host_approved_at_ms, endpoint_approved_at_ms
"""
_LEASE_COLUMNS = """
    offer_id, prior_lease_id, lease_id, renewal_generation, nonce, issued_at_ms, proof_expires_at_ms,
    prior_lease_expires_at_ms, lease_expires_at_ms, valid_from_ms, proof_digest, retired_at_ms, failures
"""


@dataclass(frozen=True, slots=True)
class Scope:
    source: str
    endpoint_id: str
    authorization_id: str
    approval_id: str
    absolute_deadline_ms: int
    lease_ms: int
    interface_index: int
    local_addresses_json: str
    host_address: str


@dataclass(frozen=True, slots=True)
class Policy:
    scope: Scope
    fingerprint: bytes
    runtime_generation: int
    writer_generation: int
    policy_revision: str
    host_approved_at_ms: int
    endpoint_approved_at_ms: int

    @classmethod
    def read(cls, connection, runtime, authorization_id):
        row = connection.execute(
            f"""SELECT {_POLICY_COLUMNS} FROM danie_monitor_renewal
                WHERE workspace_id = ? AND authorization_id = ?""",
            (runtime.principal.workspace_id, authorization_id),
        ).fetchone()
        return cls(Scope(*row[:9]), *row[9:]) if row is not None else None


@dataclass(frozen=True, slots=True)
class Lease:
    offer_id: str
    prior_lease_id: str | None
    lease_id: str
    renewal_generation: int
    nonce: bytes
    issued_at_ms: int
    proof_expires_at_ms: int
    prior_lease_expires_at_ms: int
    lease_expires_at_ms: int
    valid_from_ms: int | None = None
    proof_digest: bytes | None = None
    retired_at_ms: int | None = None
    failures: int = 0

    @classmethod
    def current(cls, connection, authorization_id):
        row = connection.execute(
            f"""SELECT {_LEASE_COLUMNS} FROM danie_monitor_lease
                WHERE authorization_id = ? AND valid_from_ms IS NOT NULL AND retired_at_ms IS NULL""",
            (authorization_id,),
        ).fetchone()
        return cls(*row) if row is not None else None

    def active_at(self, now_ms):
        return (
            self.valid_from_ms is not None and self.retired_at_ms is None
            and self.valid_from_ms <= now_ms < self.lease_expires_at_ms
        )

    def receipt(self, policy: Policy):
        scope = policy.scope
        return {
            "version": 1, "source": scope.source, "endpoint_id": scope.endpoint_id,
            "authorization_id": scope.authorization_id, "approval_id": scope.approval_id,
            "offer_id": self.offer_id, "prior_lease_id": self.prior_lease_id, "lease_id": self.lease_id,
            "renewal_generation": self.renewal_generation, "lease_expires_at_ms": self.lease_expires_at_ms,
            "runtime_generation": policy.runtime_generation, "writer_generation": policy.writer_generation,
            "fingerprint": policy.fingerprint.hex(),
        }

    def document(self, principal, policy: Policy):
        scope = policy.scope
        return {
            **self.receipt(policy), "installation_id": principal.installation_id,
            "workspace_id": principal.workspace_id, "organization_id": principal.organization_id,
            "issued_at_ms": self.issued_at_ms, "proof_expires_at_ms": self.proof_expires_at_ms,
            "prior_lease_expires_at_ms": self.prior_lease_expires_at_ms, "nonce": self.nonce.hex(),
            "interface_index": scope.interface_index, "local_addresses": json.loads(scope.local_addresses_json),
            "host_address": scope.host_address, "absolute_deadline_ms": scope.absolute_deadline_ms,
            "lease_ms": scope.lease_ms, "policy_revision": policy.policy_revision,
        }

    def transcript(self, principal, policy: Policy) -> bytes:
        scope = policy.scope
        identities = (
            principal.installation_id, principal.workspace_id, principal.organization_id, scope.endpoint_id,
            scope.authorization_id, scope.approval_id, self.prior_lease_id, self.offer_id, self.lease_id,
        )
        addresses = json.loads(scope.local_addresses_json)
        return b"".join((
            _DOMAIN, *(UUID(value).bytes if value is not None else bytes(16) for value in identities),
            policy.fingerprint, self.nonce, bytes((_SOURCE[scope.source],)),
            pack("!9QI", policy.runtime_generation, policy.writer_generation, self.renewal_generation,
                 self.issued_at_ms, self.proof_expires_at_ms, self.prior_lease_expires_at_ms,
                 self.lease_expires_at_ms, scope.absolute_deadline_ms, scope.lease_ms, scope.interface_index),
            _encoded_text(scope.host_address), bytes((len(addresses),)),
            *(_encoded_text(address) for address in addresses), _encoded_text(policy.policy_revision),
        ))


def _encoded_text(value):
    raw = value.encode("ascii")
    return bytes((len(raw),)) + raw


def _scope(payload) -> Scope:
    source = payload["source"]
    endpoint = payload["endpoint_id"]
    authorization = payload["authorization_id"]
    approval = payload["approval_id"]
    prior = payload["prior_lease_id"]
    deadline = payload["absolute_deadline_ms"]
    lease_ms = payload["lease_ms"]
    interface = payload["interface_index"]
    offered = payload["local_addresses"]
    host = payload["host_address"]
    if (
        type(source) is not str or source not in _SOURCE
        or not all(_canonical_uuid(value) for value in (endpoint, authorization, approval))
        or (prior is not None and not _canonical_uuid(prior))
        or type(deadline) is not int or not 0 < deadline < (1 << 53)
        or type(lease_ms) is not int or not _MIN_LEASE_MS <= lease_ms <= _MAX_LEASE_MS
        or type(interface) is not int or not 1 <= interface <= 0xFFFFFFFF
        or type(offered) is not list or not 1 <= len(offered) <= 64
    ):
        raise DanieRuntimeError("invalid_monitoring_renewal")
    try:
        canonical = sorted({str(_unicast(address)) for address in offered})
        if type(host) is not str or not 2 <= len(host) <= 39 or "%" in host:
            raise ValueError
        listen_address = ip_address(host)
        if listen_address.is_unspecified or listen_address.is_multicast:
            raise ValueError
        host_canonical = str(listen_address)
    except (LiveFlowStoreError, ValueError):
        raise DanieRuntimeError("invalid_monitoring_renewal") from None
    if offered != canonical or host != host_canonical:
        raise DanieRuntimeError("invalid_monitoring_renewal")
    return Scope(source, endpoint, authorization, approval, deadline, lease_ms, interface, _canonical(canonical), host)


def _live_grant(connection, runtime, scope: Scope, now_ms):
    principal = runtime.principal
    common_args = (
        scope.authorization_id, principal.workspace_id, principal.organization_id,
        scope.endpoint_id, runtime.generation, runtime.lease.generation,
    )
    if scope.source == "counter":
        root = connection.execute(
            """SELECT fingerprint, policy_revision, host_approved_at_ms, endpoint_approved_at_ms
               FROM danie_authorization_period WHERE authorization_id = ? AND workspace_id = ?
                 AND organization_id = ? AND endpoint_id = ? AND runtime_generation = ?
                 AND writer_generation = ? AND retired_at_ms IS NULL AND started_at_ms <= ?
                 AND counter_permitted = 1 AND storage_permitted = 1""",
            (*common_args, now_ms),
        ).fetchone()
        active = runtime._active_period(connection, scope.endpoint_id)
        if active is None or active[0] != scope.authorization_id:
            raise DanieRuntimeError("monitoring_lease_inactive")
    else:
        flow = connection.execute(
            """SELECT fingerprint, policy_revision, host_approved_at_ms, endpoint_approved_at_ms,
                      interface_index, local_addresses_json
               FROM danie_flow_period WHERE authorization_id = ? AND workspace_id = ?
                 AND organization_id = ? AND endpoint_id = ? AND runtime_generation = ?
                 AND writer_generation = ? AND retired_at_ms IS NULL
                 AND endpoint_approved_at_ms <= ? AND expires_at_ms > ?""",
            (*common_args, now_ms, now_ms),
        ).fetchone()
        if flow is None:
            raise DanieRuntimeError("monitoring_lease_inactive")
        if (flow[4], flow[5]) != (scope.interface_index, scope.local_addresses_json):
            raise DanieRuntimeError("monitoring_scope_changed")
        root = flow[:4]
    if root is None or root[2] > now_ms or root[3] > now_ms:
        raise DanieRuntimeError("monitoring_lease_inactive")
    try:
        require_active_policy(connection, principal.workspace_id, scope.endpoint_id, root[1], permission="storage")
    except DanieEvidenceError:
        raise DanieRuntimeError("monitoring_lease_inactive") from None
    peer = resolve_endpoint_peer(connection, principal, root[0])
    if peer is None or peer.endpoint_id != scope.endpoint_id:
        raise DanieRuntimeError("monitoring_lease_inactive")
    return Policy(scope, root[0], runtime.generation, runtime.lease.generation, root[1], root[2], root[3]), peer


def _reserve(connection, runtime, now_ms):
    workspace = runtime.principal.workspace_id
    connection.execute(
        """DELETE FROM danie_monitor_renewal AS m
           WHERE m.workspace_id = ? AND m.absolute_deadline_ms < ? AND NOT EXISTS (
               SELECT 1 FROM danie_authorization_period AS c
               WHERE c.authorization_id = m.authorization_id AND c.retired_at_ms IS NULL
           ) AND NOT EXISTS (
               SELECT 1 FROM danie_flow_period AS f
               WHERE f.authorization_id = m.authorization_id AND f.retired_at_ms IS NULL
           )""",
        (workspace, now_ms - _HISTORY_MS),
    )
    if connection.execute(
        "SELECT COUNT(*) FROM danie_monitor_renewal WHERE workspace_id = ?", (workspace,),
    ).fetchone()[0] >= _MAX_POLICIES:
        raise DanieRuntimeError("monitoring_renewal_storage_full")


def _persist_policy(connection, runtime, policy: Policy, now_ms):
    _reserve(connection, runtime, now_ms)
    scope = policy.scope
    if connection.execute("SELECT 1 FROM danie_monitor_renewal WHERE approval_id = ?", (scope.approval_id,)).fetchone():
        raise DanieRuntimeError("monitoring_scope_changed")
    connection.execute(
        f"""INSERT INTO danie_monitor_renewal ({_POLICY_COLUMNS}, workspace_id, consent_observed_at_ms)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (scope.source, scope.endpoint_id, scope.authorization_id, scope.approval_id, scope.absolute_deadline_ms,
         scope.lease_ms, scope.interface_index, scope.local_addresses_json, scope.host_address, policy.fingerprint,
         policy.runtime_generation, policy.writer_generation, policy.policy_revision, policy.host_approved_at_ms,
         policy.endpoint_approved_at_ms, runtime.principal.workspace_id, now_ms),
    )


def _offer(connection, runtime, payload, now_ms):
    scope = _scope(payload)
    prior_id = payload["prior_lease_id"]
    live, _ = _live_grant(connection, runtime, scope, now_ms)
    policy = Policy.read(connection, runtime, scope.authorization_id)
    if not now_ms < scope.absolute_deadline_ms <= now_ms + _MAX_APPROVAL_MS:
        raise DanieRuntimeError("monitoring_lease_inactive")
    if policy is not None and live != policy:
        raise DanieRuntimeError("monitoring_scope_changed")
    active = Lease.current(connection, scope.authorization_id)
    if prior_id is None:
        if active is not None:
            raise DanieRuntimeError("monitoring_stale_lease")
        generation, prior_expiry = 0, 0
    else:
        if active is None or active.lease_id != prior_id or not active.active_at(now_ms):
            raise DanieRuntimeError("monitoring_stale_lease")
        generation, prior_expiry = active.renewal_generation + 1, active.lease_expires_at_ms
        if prior_expiry - now_ms > min(scope.lease_ms // 2, 60_000):
            raise DanieRuntimeError("monitoring_renewal_too_early")
    expiry = min(scope.absolute_deadline_ms, now_ms + scope.lease_ms)
    if expiry <= prior_expiry:
        raise DanieRuntimeError("monitoring_lease_inactive")
    if policy is None:
        _persist_policy(connection, runtime, live, now_ms)
    offers = connection.execute(
        f"""SELECT {_LEASE_COLUMNS} FROM danie_monitor_lease
            WHERE authorization_id = ? AND renewal_generation = ?
            ORDER BY rowid DESC LIMIT ?""",
        (scope.authorization_id, generation, _MAX_GENERATION_ATTEMPTS),
    ).fetchall()
    if offers:
        previous = Lease(*offers[0])
        if (previous.valid_from_ms is None and previous.failures < _MAX_PROOF_FAILURES
                and previous.issued_at_ms <= now_ms < previous.proof_expires_at_ms):
            return previous.document(runtime.principal, live)
    if len(offers) >= _MAX_GENERATION_ATTEMPTS or generation > 240:
        raise DanieRuntimeError("monitoring_renewal_attempts_exhausted")
    proof_expires = min(expiry, prior_expiry or expiry, now_ms + _PROOF_LIFETIME_MS)
    lease = Lease(str(uuid4()), prior_id, str(uuid4()), generation, token_bytes(32), now_ms, proof_expires,
                  prior_expiry, expiry)
    connection.execute(
        """INSERT INTO danie_monitor_lease
           (authorization_id, offer_id, prior_lease_id, lease_id, renewal_generation, nonce, issued_at_ms,
            proof_expires_at_ms, prior_lease_expires_at_ms, lease_expires_at_ms)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (scope.authorization_id, lease.offer_id, lease.prior_lease_id, lease.lease_id, generation, lease.nonce,
         now_ms, proof_expires, prior_expiry, expiry),
    )
    return lease.document(runtime.principal, live)


def _commit(connection, runtime, offer_id, signature, now_ms):
    if (not _canonical_uuid(offer_id) or type(signature) is not str
            or not fullmatch(r"(?:[0-9a-f]{2}){8,72}", signature)):
        raise DanieRuntimeError("invalid_monitoring_renewal")
    row = connection.execute(
        f"""SELECT {_LEASE_COLUMNS}, authorization_id
            FROM danie_monitor_lease WHERE offer_id = ?""", (offer_id,),
    ).fetchone()
    if row is None:
        raise DanieRuntimeError("monitoring_stale_lease")
    offer, authorization = Lease(*row[:-1]), row[-1]
    policy = Policy.read(connection, runtime, authorization)
    if policy is None:
        raise DanieRuntimeError("monitoring_lease_inactive")
    live, peer = _live_grant(connection, runtime, policy.scope, now_ms)
    if live != policy:
        raise DanieRuntimeError("monitoring_scope_changed")
    raw_signature = bytes.fromhex(signature)
    proof_digest = sha256(raw_signature).digest()
    if offer.valid_from_ms is not None:
        if offer.active_at(now_ms) and proof_digest == offer.proof_digest:
            return offer.receipt(policy)
        raise DanieRuntimeError("monitoring_stale_lease")
    if not offer.issued_at_ms <= now_ms < offer.proof_expires_at_ms or offer.failures >= _MAX_PROOF_FAILURES:
        raise DanieRuntimeError("monitoring_renewal_expired")
    current = Lease.current(connection, authorization)
    if (current is None) != (offer.prior_lease_id is None) or (
        current is not None and (
            current.lease_id != offer.prior_lease_id or not current.active_at(now_ms)
            or current.lease_expires_at_ms != offer.prior_lease_expires_at_ms
        )
    ):
        raise DanieRuntimeError("monitoring_stale_lease")
    try:
        _load_p256_key(peer.public_key_der).verify(
            raw_signature, offer.transcript(runtime.principal, policy), ec.ECDSA(hashes.SHA256()),
        )
    except (InvalidSignature, ValueError):
        connection.execute("UPDATE danie_monitor_lease SET failures = failures + 1 WHERE offer_id = ?", (offer_id,))
        return None
    if current is not None:
        connection.execute("UPDATE danie_monitor_lease SET retired_at_ms = ? WHERE lease_id = ?", (now_ms, current.lease_id))
    if offer.prior_lease_id is None and policy.scope.source == "flow":
        connection.execute(
            """UPDATE danie_flow_period SET expires_at_ms = ?
               WHERE authorization_id = ? AND retired_at_ms IS NULL AND expires_at_ms > ?""",
            (policy.scope.absolute_deadline_ms, authorization, now_ms),
        )
    connection.execute(
        "UPDATE danie_monitor_lease SET valid_from_ms = ?, proof_digest = ? WHERE offer_id = ?",
        (now_ms, proof_digest, offer_id),
    )
    return offer.receipt(policy)


def run(connection, runtime, payload, now_ms):
    """Bridge the two fixed private renewal operations into the workspace lease transaction."""
    runtime._live()
    runtime._clock(now_ms)
    operation = payload.get("operation")
    if type(operation) is not str or payload.keys() != TRANSPORT_FIELDS.get(operation):
        raise DanieRuntimeError("invalid_monitoring_renewal")
    with immediate(connection, runtime.lease):
        if operation == "renewal_offer":
            return _offer(connection, runtime, payload, now_ms)
        result = _commit(connection, runtime, payload["offer_id"], payload["signature"], now_ms)
    if result is None:
        raise DanieRuntimeError("monitoring_renewal_signature_invalid")
    return result


def require_lease(connection, runtime, source, authorization_id, lease_id, now_ms, *,
                  challenge_issued_at_ms=None, observation_start_ms=None):
    """Apply the enhanced lease fence inside the caller's evidence transaction."""
    policy = Policy.read(connection, runtime, authorization_id)
    if policy is None:
        if lease_id is not None:
            raise DanieRuntimeError("monitoring_lease_inactive")
        return None
    if not _canonical_uuid(lease_id):
        raise DanieRuntimeError("monitoring_lease_required")
    active = Lease.current(connection, authorization_id)
    if (
        policy.scope.source != source
        or policy.runtime_generation != runtime.generation or policy.writer_generation != runtime.lease.generation
        or active is None or active.lease_id != lease_id or not active.active_at(now_ms)
        or (challenge_issued_at_ms is not None and challenge_issued_at_ms < active.valid_from_ms)
        or (observation_start_ms is not None and (
            type(observation_start_ms) is not int or observation_start_ms < active.valid_from_ms
        ))
    ):
        raise DanieRuntimeError("monitoring_lease_inactive")
    return active.lease_expires_at_ms
