"""
[INPUT]: An active signed-counter session, two broker clock readings, and a native P-256 clock proof.
[OUTPUT]: A fresh, single-use time observation or an explicit clock abstention.
[POS]: Measures bounds in the counter broker before prospective scheduling or matching.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from dataclasses import dataclass
from hashlib import sha256
from re import fullmatch
from secrets import token_bytes
from struct import pack
from threading import Lock
from uuid import UUID

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from ..danie_evidence.schema import MAX_TIMESTAMP_MS, immediate
from ..endpoint_counter_contract import _load_p256_key
from ..endpoint_peer_registry import resolve_endpoint_peer
from ..identity import _canonical_uuid
from .authorization import BoundCounterChallenge, COUNTER_CLOCK_PROOF_LIFETIME_MS
from .counter_cadence import BOUNDARY_TOLERANCE_MS, CADENCE_MS, BrokerClock, EndpointClockBound, MAX_OFFSET_WIDTH_MS, TARGET_ARRIVAL_GRACE_MS
from .errors import DanieRuntimeError

_DOMAIN = b"DrishtiNet/counter-clock/v1\0"
_MAX_PENDING = 256
_CLOCK_MARGIN_MS = 6
_PROBE_DIVERGENCE_MS = 3
_MAX_MONOTONIC_MS = (1 << 53) - 1
_MAX_DISAGREEMENT_MS = 10


@dataclass(frozen=True, slots=True)
class ClockProbe:
    counter: BoundCounterChallenge
    runtime_generation: int
    writer_generation: int
    sent: BrokerClock
    nonce: bytes

    def transcript(self, endpoint_ms: int, elapsed_ms: int, collection_session_id: str) -> bytes:
        challenge = self.counter.challenge
        principal = challenge.principal
        ids = (
            principal.installation_id, principal.workspace_id, principal.organization_id,
            challenge.endpoint_id, self.counter.authorization_id, self.counter.source_session_id,
        )
        return b"".join((
            _DOMAIN, *(UUID(value).bytes for value in ids), challenge.key_fingerprint, self.nonce,
            bytes.fromhex(collection_session_id),
            pack("!5Q", self.runtime_generation, self.writer_generation, self.sent.utc_ms, endpoint_ms, elapsed_ms),
        ))

    def offer(self) -> dict[str, object]:
        return {"version": 1, "nonce": self.nonce.hex(), "issued_at_ms": self.sent.utc_ms,
                "writer_generation": self.writer_generation}


@dataclass(frozen=True, slots=True)
class ClockObservation:
    proof_digest: str
    collection_session_id: str
    endpoint_ms: int
    elapsed_ms: int
    received: BrokerClock
    lower_ms: int
    upper_ms: int

    def connects(self, following: "ClockObservation") -> bool:
        endpoint_elapsed = following.endpoint_ms - self.endpoint_ms
        native_elapsed = following.elapsed_ms - self.elapsed_ms
        return (
            abs(native_elapsed - CADENCE_MS) <= BOUNDARY_TOLERANCE_MS
            and abs(endpoint_elapsed - native_elapsed) <= _MAX_DISAGREEMENT_MS
            and self.received.consistent_with(following.received)
            and max(self.lower_ms, following.lower_ms) <= min(self.upper_ms, following.upper_ms)
        )

    def certify(self, preceding: "ClockObservation | None", start_ms: int, end_ms: int) -> EndpointClockBound | None:
        if preceding is None or (preceding.endpoint_ms, self.endpoint_ms) != (start_ms, end_ms):
            return None
        if preceding.collection_session_id != self.collection_session_id or not preceding.connects(self):
            return None
        lower = min(preceding.lower_ms, self.lower_ms)
        upper = max(preceding.upper_ms, self.upper_ms)
        valid_from = start_ms + lower
        valid_through = end_ms + upper
        if upper - lower > MAX_OFFSET_WIDTH_MS or not 0 <= valid_from < valid_through <= MAX_TIMESTAMP_MS:
            return None
        return EndpointClockBound(lower, upper, valid_from, valid_through)


class CounterClocks:
    """One pending nonce and two recent observations per live counter source session."""

    def __init__(self) -> None:
        self.lock = Lock()
        self.probes: dict[str, ClockProbe] = {}
        self.observations: dict[tuple[str, str], tuple[ClockObservation | None, ClockObservation]] = {}

    def offer(self, context: BoundCounterChallenge, runtime, sent: BrokerClock) -> dict[str, object] | None:
        with self.lock:
            self.probes = {key: value for key, value in self.probes.items()
                           if sent.monotonic_ns - value.sent.monotonic_ns <= COUNTER_CLOCK_PROOF_LIFETIME_MS * 1_000_000}
            if len(self.probes) >= _MAX_PENDING:
                return None
            session = context.source_session_id
            probe = ClockProbe(context, runtime.generation, runtime.lease.generation, sent, token_bytes(32))
            self.probes[session] = probe
            return probe.offer()

    def observe(
        self, connection, runtime, session: str, payload: object, received: BrokerClock,
    ) -> tuple[ClockObservation | None, ClockObservation | None]:
        if not _canonical_uuid(session) or type(payload) is not dict or set(payload) != {
            "nonce", "endpoint_ms", "elapsed_ms", "signature", "collection_session_id",
        }:
            raise DanieRuntimeError("invalid_counter_clock_proof")
        endpoint_ms, elapsed_ms = payload["endpoint_ms"], payload["elapsed_ms"]
        nonce, signature = payload["nonce"], payload["signature"]
        collection_session_id = payload["collection_session_id"]
        if (
            type(endpoint_ms) is not int or not 0 <= endpoint_ms <= MAX_TIMESTAMP_MS
            or type(elapsed_ms) is not int or not 0 <= elapsed_ms <= _MAX_MONOTONIC_MS
            or type(nonce) is not str or not fullmatch(r"[0-9a-f]{64}", nonce)
            or type(collection_session_id) is not str or not fullmatch(r"[0-9a-f]{32}", collection_session_id)
            or type(signature) is not str or not fullmatch(r"(?:[0-9a-f]{2}){8,72}", signature)
        ):
            raise DanieRuntimeError("invalid_counter_clock_proof")
        with self.lock:
            probe = self.probes.get(session)
            if probe is None or probe.nonce.hex() != nonce:
                return None, None
            del self.probes[session]
        challenge = probe.counter.challenge
        if (
            not probe.sent.consistent_with(received)
            or received.monotonic_ns - probe.sent.monotonic_ns > COUNTER_CLOCK_PROOF_LIFETIME_MS * 1_000_000
            or abs((received.utc_ms - probe.sent.utc_ms) * 1_000_000
                   - (received.monotonic_ns - probe.sent.monotonic_ns)) > _PROBE_DIVERGENCE_MS * 1_000_000
            or received.utc_ms >= challenge.expires_at_ms
        ):
            return None, None
        transcript = probe.transcript(endpoint_ms, elapsed_ms, collection_session_id)
        signature_bytes = bytes.fromhex(signature)
        with immediate(connection, runtime.lease):
            period = runtime._active_period(connection, challenge.endpoint_id)
            peer = resolve_endpoint_peer(connection, runtime.principal, challenge.key_fingerprint)
            if (
                period is None or period[:2] != (probe.counter.authorization_id, challenge.key_fingerprint)
                or peer is None or peer.endpoint_id != challenge.endpoint_id
                or probe.runtime_generation != runtime.generation or probe.writer_generation != runtime.lease.generation
            ):
                raise DanieRuntimeError("counter_authorization_mismatch")
            try:
                _load_p256_key(peer.public_key_der).verify(
                    signature_bytes, transcript, ec.ECDSA(hashes.SHA256()),
                )
            except InvalidSignature:
                raise DanieRuntimeError("counter_clock_signature_invalid") from None
        lower = probe.sent.utc_ms - endpoint_ms - _CLOCK_MARGIN_MS
        upper = received.utc_ms - endpoint_ms + _CLOCK_MARGIN_MS
        if upper - lower > MAX_OFFSET_WIDTH_MS:
            return None, None
        proof_digest = sha256(transcript + signature_bytes).hexdigest()
        observation = ClockObservation(proof_digest, collection_session_id, endpoint_ms, elapsed_ms, received, lower, upper)
        collection = (probe.counter.authorization_id, collection_session_id)
        with self.lock:
            self.observations = {
                key: pair for key, pair in self.observations.items()
                if received.monotonic_ns - pair[1].received.monotonic_ns < TARGET_ARRIVAL_GRACE_MS * 1_000_000
            }
            _, last = self.observations.get(collection, (None, None))
            if last is not None and received.monotonic_ns <= last.received.monotonic_ns:
                return None, None
            if len(self.observations) >= _MAX_PENDING and collection not in self.observations:
                return None, None
            pair = (last if last and last.connects(observation) else None, observation)
            self.observations[collection] = pair
        return pair
