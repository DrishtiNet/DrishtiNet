"""
[INPUT]: An authenticated Rust broker request and the current workspace writer lease.
[OUTPUT]: A short-lived signing or clock challenge, or a receipt for committed signed counters.
[POS]: The private broker returns durable admission independently of shadow forecast storage.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from base64 import b64decode, b64encode
from binascii import Error
from json import JSONDecodeError
from time import monotonic_ns, time_ns

from ml_engine.adaptive_network.features import FeatureRejection

from ..danie_evidence.schema import DanieEvidenceError
from ..endpoint_counter_contract import MAX_ENDPOINT_COUNTER_REPORT_BYTES, InvalidEndpointCounterReport
from ..endpoint_counter_store import EndpointCounterStoreError
from ..endpoint_peer_registry import EndpointPeerStoreError
from ..identity import _canonical_uuid
from .counter_cadence import BrokerClock
from .coordinator import DanieRuntimeError
from .deferred_counter_admission import submit_deferred_counter
from .prospective import advance

_FORECAST_STORAGE_FAILURES = frozenset({"storage_failed", "storage_full", "lease_rejected", "lease_retired"})


def issue(connection, runtime, endpoint_id, now_ms, *, with_clock=False, lease_id=None, protocol_version=1,
          consent_expires_at_ms=None):
    context = runtime.issue_counter_challenge(
        connection, endpoint_id, now_ms, lease_id=lease_id, with_clock=with_clock, protocol_version=protocol_version,
        consent_expires_at_ms=consent_expires_at_ms,
    )
    challenge = context.challenge
    principal = challenge.principal
    checkpoint = connection.execute(
        """SELECT committed_through_seq FROM endpoint_counter_checkpoint
           WHERE organization_id = ? AND endpoint_id = ? AND fingerprint = ?""",
        (principal.organization_id, endpoint_id, challenge.key_fingerprint),
    ).fetchone()
    reply = {
        "version": 1, "runtime_generation": runtime.generation,
        "authorization_id": context.authorization_id, "session_id": context.source_session_id,
        "installation_id": principal.installation_id, "workspace_id": principal.workspace_id,
        "organization_id": principal.organization_id, "endpoint_id": endpoint_id,
        "fingerprint": challenge.key_fingerprint.hex(), "nonce": challenge.nonce.hex(),
        "issued_at_ms": challenge.issued_at_ms, "expires_at_ms": challenge.expires_at_ms,
        "committed_through_seq": checkpoint[0] if checkpoint else 0,
    }
    if with_clock:
        offer = runtime.counter_clocks.offer(context, runtime, BrokerClock.read())
        if offer is not None:
            reply["clock"] = offer
    return reply


def submit(connection, runtime, session_id, frame, now_ms, *, clock=None, received=None, lease_id=None,
           live_scoring=False, protocol_version=1):
    ingress = received
    received = received or BrokerClock.read() if clock is not None else None
    max_encoded = 4 * ((MAX_ENDPOINT_COUNTER_REPORT_BYTES + 2) // 3)
    if not _canonical_uuid(session_id) or type(frame) is not str or not 1 <= len(frame) <= max_encoded:
        raise DanieRuntimeError("invalid_counter_submission")
    try:
        raw = b64decode(frame, validate=True)
    except (Error, ValueError):
        raise DanieRuntimeError("invalid_counter_submission") from None
    if b64encode(raw).decode("ascii") != frame or len(raw) > MAX_ENDPOINT_COUNTER_REPORT_BYTES:
        raise DanieRuntimeError("invalid_counter_submission")
    context = runtime.counter_challenges.get(session_id, now_ms)
    if context is None:
        raise DanieRuntimeError("counter_session_expired")
    started = monotonic_ns()

    def scoring_clock():
        monotonic = monotonic_ns()
        elapsed_ms = (monotonic - started) // 1_000_000
        ingress_now = now_ms if ingress is None else ingress.utc_ms + (monotonic - ingress.monotonic_ns) // 1_000_000
        return max(now_ms + elapsed_ms, ingress_now, time_ns() // 1_000_000)

    try:
        if protocol_version == 2:
            submission = runtime.verify_signed_counter(
                connection, raw, context, now_ms=now_ms, clock=clock, received=received, lease_id=lease_id,
                scoring_clock=scoring_clock, protocol_version=2,
            )
            return submit_deferred_counter(connection, runtime, submission)
        result = runtime.ingest_signed_counter(connection, raw, context, now_ms=now_ms, clock=clock,
                                               received=received, lease_id=lease_id,
                                               scoring_clock=scoring_clock if live_scoring else None)
    except (InvalidEndpointCounterReport, EndpointCounterStoreError, EndpointPeerStoreError):
        raise DanieRuntimeError("counter_submission_rejected") from None
    if clock is not None or result["duplicated"]:
        # Counter admission has committed. A failed shadow write cannot revoke its receipt.
        try:
            advance(connection, runtime, result["evidence_id"])
        except DanieEvidenceError as error:
            if error.code not in _FORECAST_STORAGE_FAILURES:
                raise
        except (JSONDecodeError, FeatureRejection):
            pass
    return {
        "version": 1, "runtime_generation": runtime.generation,
        "authorization_id": context.authorization_id, "session_id": session_id,
        "sequence": result["sequence"], "evidence_id": result["evidence_id"], "duplicated": result["duplicated"],
    }
