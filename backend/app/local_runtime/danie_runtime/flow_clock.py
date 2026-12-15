"""
[INPUT]: The active flow report challenge and two independently nonce-signed endpoint clock samples.
[OUTPUT]: An optional numerical offset bound tied to the exact authenticated flow bytes.
[POS]: Keeps short-lived flow timing probes separate from counter time and consent.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from dataclasses import dataclass
from hashlib import sha256
from re import fullmatch
from secrets import token_bytes
from threading import Lock

from ..danie_evidence.schema import MAX_TIMESTAMP_MS, immediate
from .counter_cadence import BrokerClock, MAX_OFFSET_WIDTH_MS
from .errors import DanieRuntimeError
from .flow_grants import FlowChallenge, require_challenged_period, verify_flow_proof
from .monitoring_renewal import require_lease

_SAFETY_MS = 16
_MAX_SAMPLE_NS = 100_000_000
_MAX_CLOCK_DISAGREEMENT_NS = 4_000_000
_MAX_WINDOW_CLOCK_DISAGREEMENT_MS = 10
_MAX_SPAN_MS = 13_000
_MAX_CONTEXTS = 256
_EMPTY_DIGEST = bytes(32)


@dataclass(frozen=True, slots=True)
class _Probe:
    context: FlowChallenge
    after: bool
    nonce: bytes
    sent: BrokerClock

    def transcript(self, endpoint_ms: int, elapsed_ms: int, collection_id: bytes, window_digest: bytes) -> bytes:
        return self.context.clock_transcript(self.after, self.nonce, self.sent.utc_ms, endpoint_ms,
                                             elapsed_ms, collection_id, window_digest)


@dataclass(frozen=True, slots=True)
class _Sample:
    endpoint_ms: int
    elapsed_ms: int
    lower_ms: int
    upper_ms: int
    proof_digest: str
    sent: BrokerClock
    received: BrokerClock


@dataclass(frozen=True, slots=True)
class FlowClockBound:
    collection_session_id: str
    lower_ms: int
    upper_ms: int
    before_digest: str
    after_digest: str
    attested: BrokerClock


@dataclass(slots=True)
class _Exchange:
    expires_at_ms: int
    probe: _Probe | None = None
    anchors: tuple[_Sample, ...] = ()
    after: _Sample | None = None
    window_digest: bytes | None = None
    collection_id: bytes | None = None


class FlowClocks:
    def __init__(self) -> None:
        self._lock = Lock()
        self._exchanges: dict[str, _Exchange] = {}
        self._anchors: dict[tuple[str, bytes], tuple[_Sample, ...]] = {}

    def offer(self, connection, runtime, session_id, stage, sent: BrokerClock) -> dict:
        runtime._live()
        if stage not in ("before", "after"):
            raise DanieRuntimeError("invalid_flow_clock_proof")
        context = runtime.flow_challenges.get(runtime, session_id, sent.utc_ms, report=True)
        with immediate(connection, runtime.lease):
            period = require_challenged_period(connection, runtime, context, sent.utc_ms)
            require_lease(connection, runtime, "flow", period.authorization_id, context.lease_id, sent.utc_ms,
                          challenge_issued_at_ms=context.issued_at_ms)
            if period.endpoint_approved_at_ms is None or period.last_sequence + 1 != context.next_sequence:
                return {"offer": None}
        with self._lock:
            self._exchanges = {
                key: state for key, state in self._exchanges.items() if sent.utc_ms < state.expires_at_ms
            }
            state = self._exchanges.get(session_id)
            if stage == "before":
                if state is None and len(self._exchanges) >= _MAX_CONTEXTS:
                    return {"offer": None}
                state = _Exchange(context.expires_at_ms)
                self._exchanges[session_id] = state
            elif state is None or state.after is not None:
                return {"offer": None}
            # Time spent authorizing and dispatching the offer remains inside the measured round trip.
            probe = _Probe(context, stage == "after", token_bytes(32), sent)
            state.probe = probe
        return {"offer": {"nonce": probe.nonce.hex(), "issued_at_ms": sent.utc_ms}}

    def observe(self, connection, runtime, session_id, proof, received: BrokerClock) -> dict:
        runtime._live()
        context = runtime.flow_challenges.get(runtime, session_id, received.utc_ms, report=True)
        if type(proof) is not dict or proof.keys() != {
            "nonce", "endpoint_ms", "elapsed_ms", "collection_id", "window_digest", "signature",
        }:
            raise DanieRuntimeError("invalid_flow_clock_proof")
        nonce = _hex(proof["nonce"], 32)
        collection_id = _hex(proof["collection_id"], 16)
        digest = _hex(proof["window_digest"], 32)
        endpoint_ms, elapsed_ms = proof["endpoint_ms"], proof["elapsed_ms"]
        if any(type(value) is not int or not 0 <= value <= MAX_TIMESTAMP_MS for value in (endpoint_ms, elapsed_ms)):
            raise DanieRuntimeError("invalid_flow_clock_proof")
        with self._lock:
            state = self._exchanges.get(session_id)
            probe = state.probe if state else None
            if probe is None or probe.nonce != nonce:
                return {"accepted": False}
            state.probe = None
        if (probe.context != context or probe.after == (digest == _EMPTY_DIGEST)
                or not _valid_round_trip(probe.sent, received)):
            return {"accepted": False}
        transcript = probe.transcript(endpoint_ms, elapsed_ms, collection_id, digest)
        with immediate(connection, runtime.lease):
            period = require_challenged_period(connection, runtime, context, received.utc_ms)
            require_lease(connection, runtime, "flow", period.authorization_id, context.lease_id, received.utc_ms,
                          challenge_issued_at_ms=context.issued_at_ms)
            if period.endpoint_approved_at_ms is None or period.last_sequence + 1 != context.next_sequence:
                return {"accepted": False}
            signature = verify_flow_proof(connection, context, proof["signature"], transcript)
        lower = probe.sent.utc_ms - endpoint_ms - _SAFETY_MS
        upper = received.utc_ms - endpoint_ms + _SAFETY_MS
        if upper - lower > MAX_OFFSET_WIDTH_MS:
            return {"accepted": False}
        sample = _Sample(endpoint_ms, elapsed_ms, lower, upper, sha256(transcript + signature).hexdigest(),
                         probe.sent, received)
        with self._lock:
            if state is not self._exchanges.get(session_id) or state.probe is not None:
                return {"accepted": False}
            key = context.period.authorization_id, collection_id
            if probe.after:
                state.anchors = self._anchors.get(key, ())
                if not state.anchors:
                    return {"accepted": False}
                state.after, state.window_digest, state.collection_id = sample, digest, collection_id
            else:
                self._anchors = {
                    scope: samples for scope, samples in self._anchors.items()
                    if received.monotonic_ns - samples[-1].received.monotonic_ns <= _MAX_SPAN_MS * 1_000_000
                }
                prior = self._anchors.get(key, ())
                if (not prior and len(self._anchors) >= _MAX_CONTEXTS) or (
                    prior and (sample.elapsed_ms <= prior[-1].elapsed_ms
                               or sample.received.monotonic_ns <= prior[-1].received.monotonic_ns)
                ):
                    return {"accepted": False}
                self._anchors[key] = (*prior[-1:], sample)
        return {"accepted": True}

    def certify(self, session_id, digest, start_ms, end_ms) -> FlowClockBound | None:
        with self._lock:
            state = self._exchanges.get(session_id)
            if state is None or state.window_digest != digest or state.after is None:
                return None
            before = next((sample for sample in reversed(state.anchors) if sample.endpoint_ms <= start_ms), None)
            if before is None:
                return None
            after = state.after
            collection_id = state.collection_id
        elapsed = after.elapsed_ms - before.elapsed_ms
        endpoint_span = after.endpoint_ms - before.endpoint_ms
        broker_elapsed_ns = after.received.monotonic_ns - before.sent.monotonic_ns
        if not (
            before.endpoint_ms <= start_ms < end_ms <= after.endpoint_ms
            and 0 < elapsed <= _MAX_SPAN_MS
            and abs(endpoint_span - elapsed) <= _MAX_WINDOW_CLOCK_DISAGREEMENT_MS
            and abs(broker_elapsed_ns - elapsed * 1_000_000) <= 2 * _MAX_SAMPLE_NS
            and before.sent.consistent_with(after.received)
            and max(before.lower_ms, after.lower_ms) <= min(before.upper_ms, after.upper_ms)
        ):
            return None
        lower = min(before.lower_ms, after.lower_ms)
        upper = max(before.upper_ms, after.upper_ms)
        if upper - lower > MAX_OFFSET_WIDTH_MS or not 0 <= start_ms + lower < end_ms + upper <= MAX_TIMESTAMP_MS:
            return None
        return FlowClockBound(collection_id.hex(), lower, upper, before.proof_digest, after.proof_digest,
                              after.received)


def _hex(value, size: int) -> bytes:
    if type(value) is not str or not fullmatch(rf"[0-9a-f]{{{size * 2}}}", value):
        raise DanieRuntimeError("invalid_flow_clock_proof")
    return bytes.fromhex(value)


def _valid_round_trip(sent: BrokerClock, received: BrokerClock) -> bool:
    elapsed_ns = received.monotonic_ns - sent.monotonic_ns
    return (
        sent.consistent_with(received)
        and elapsed_ns <= _MAX_SAMPLE_NS
        and abs((received.utc_ms - sent.utc_ms) * 1_000_000 - elapsed_ns) <= _MAX_CLOCK_DISAGREEMENT_NS
    )
