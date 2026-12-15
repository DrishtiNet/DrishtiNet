"""
[INPUT]: An authenticated private broker, an active flow challenge, and a signed native metadata window.
[OUTPUT]: A durable flow evidence receipt and retained directional metadata for later scoped reads.
[POS]: Authenticates the exact metadata bytes and commits replay, evidence, clock certification, and the grant link before acknowledging.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

from base64 import b64decode, b64encode
from hashlib import sha256
import json

from ..danie_evidence.mapping import map_admitted_endpoint_flow, persist_records
from ..danie_evidence.schema import DanieEvidenceError, immediate, quota_limits, used_bytes
from ..live_flow_history import (
    LiveFlowApproval,
    LiveFlowStoreError,
    MAX_LIVE_FLOW_WINDOW_BYTES,
    _canonical,
    _validate_window,
)
from .counter_cadence import BrokerClock
from .errors import DanieRuntimeError
from .flow_grants import require_challenged_period, verify_flow_proof
from .monitoring_renewal import require_lease

MAX_ENCODED_WINDOW = ((MAX_LIVE_FLOW_WINDOW_BYTES + 2) // 3) * 4
MAX_BROKER_BODY = MAX_ENCODED_WINDOW + 1024
_SQLITE_MAX = (1 << 63) - 1


def strict_object(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate field")
    return fields


def _wire_window(encoded: str) -> tuple[dict, bytes]:
    if type(encoded) is not str or not 1 <= len(encoded) <= MAX_ENCODED_WINDOW:
        raise DanieRuntimeError("invalid_flow_window")
    try:
        raw = b64decode(encoded, validate=True)
        if not 1 <= len(raw) <= MAX_LIVE_FLOW_WINDOW_BYTES or b64encode(raw).decode("ascii") != encoded:
            raise ValueError
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=strict_object)
    except (ValueError, RecursionError):
        raise DanieRuntimeError("invalid_flow_window") from None
    if type(value) is not dict or type(value.get("seq")) is not int or not 1 <= value["seq"] <= _SQLITE_MAX:
        raise DanieRuntimeError("invalid_flow_window")
    return value, sha256(raw).digest()


def submit(connection, runtime, session_id, signature, encoded_window, now_ms, *,
           received: BrokerClock | None = None, lease_id=None) -> dict:
    runtime._live()
    runtime._clock(now_ms)
    context = runtime.flow_challenges.get(runtime, session_id, now_ms, report=True)
    window, digest = _wire_window(encoded_window)
    sequence = window["seq"]
    if sequence != context.next_sequence:
        raise DanieRuntimeError("flow_sequence_conflict")
    if context.lease_id != lease_id:
        raise DanieRuntimeError("monitoring_lease_inactive")
    with immediate(connection, runtime.lease):
        period = require_challenged_period(connection, runtime, context, now_ms)
        if period.endpoint_approved_at_ms is None:
            raise DanieRuntimeError("flow_not_authorized")
        require_lease(
            connection, runtime, "flow", period.authorization_id, lease_id, now_ms,
            challenge_issued_at_ms=context.issued_at_ms, observation_start_ms=window.get("start_ms"),
        )
        proof = verify_flow_proof(connection, context, signature, context.report_transcript(sequence, digest))
        retry_digest = sha256(context.session_id.encode("ascii") + digest + proof).digest()
        duplicate = sequence <= period.last_sequence
        evidence_id = (_retry(connection, period, sequence, retry_digest) if duplicate else
                       _admit(connection, runtime, context, period, window, digest, retry_digest, now_ms))
        anchor = None if received is None else connection.execute(
            """SELECT attested_at_ms, attested_monotonic_ns FROM danie_flow_timing
               WHERE evidence_id = ? AND committed_at_ms IS NULL""", (evidence_id,),
        ).fetchone()

    if anchor is not None:
        attest = BrokerClock(*anchor)
        committed = BrokerClock.read()
        if attest.consistent_with(received) and received.consistent_with(committed) and (
            abs((committed.utc_ms - attest.utc_ms) * 1_000_000
                - (committed.monotonic_ns - attest.monotonic_ns)) <= 8_000_000
        ):
            with immediate(connection, runtime.lease):
                connection.execute(
                    """UPDATE danie_flow_timing SET committed_at_ms = ?
                       WHERE evidence_id = ? AND committed_at_ms IS NULL""", (committed.utc_ms, evidence_id),
                )
    return {**context.receipt(), "sequence": sequence, "evidence_id": evidence_id, "duplicated": duplicate}


def _admit(connection, runtime, context, period, window, digest, retry_digest, now_ms):
    scope = LiveFlowApproval(
        period.source_session_id, runtime.generation, period.interface_index,
        frozenset(json.loads(period.local_addresses_json)),
    )
    try:
        validated = _validate_window(window, scope)
    except LiveFlowStoreError as error:
        raise DanieRuntimeError(error.code) from None
    if validated["seq"] != period.last_sequence + 1:
        raise DanieRuntimeError("flow_sequence_conflict")
    if (
        validated["start_ms"] < period.endpoint_approved_at_ms
        or validated["start_ms"] < (period.last_end_ms or 0)
        or validated["end_ms"] > now_ms
    ):
        raise DanieRuntimeError("flow_interval_out_of_scope")
    bound = runtime.flow_clocks.certify(context.session_id, digest, validated["start_ms"], validated["end_ms"])
    evidence_id = _persist(connection, runtime, context.endpoint_id, period, validated, digest, retry_digest, now_ms)
    if (bound is not None and validated["start_ms"] + bound.lower_ms >= period.endpoint_approved_at_ms
            and validated["end_ms"] + bound.upper_ms <= period.expires_at_ms
            and bound.attested.utc_ms <= now_ms):
        connection.execute(
            """INSERT INTO danie_flow_timing
               (evidence_id, collection_session_id, lower_ms, upper_ms, before_proof, after_proof,
                attested_at_ms, attested_monotonic_ns)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (evidence_id, bound.collection_session_id, bound.lower_ms, bound.upper_ms, bound.before_digest,
             bound.after_digest, bound.attested.utc_ms, bound.attested.monotonic_ns),
        )
        if used_bytes(connection) > quota_limits(connection)[2]:
            raise DanieRuntimeError("flow_storage_full")
    return evidence_id


def _retry(connection, period, sequence: int, retry_digest: bytes) -> str:
    row = connection.execute(
        """SELECT evidence_id, retry_digest FROM danie_authorized_flow
           WHERE authorization_id = ? AND sequence = ?""",
        (period.authorization_id, sequence),
    ).fetchone()
    if row is None:
        raise DanieRuntimeError("flow_retry_expired")
    if row[1] != retry_digest:
        raise DanieRuntimeError("flow_sequence_conflict")
    return row[0]


def _persist(connection, runtime, endpoint_id, period, window, source_digest, retry_digest, now_ms) -> str:
    content = _canonical(window)
    if len(content.encode("ascii")) > MAX_LIVE_FLOW_WINDOW_BYTES:
        raise DanieRuntimeError("invalid_flow_window")
    _decisions, _rows, bytes_limit = quota_limits(connection)
    try:
        mapped = map_admitted_endpoint_flow(
            workspace_id=runtime.principal.workspace_id, endpoint_id=endpoint_id, fingerprint=period.fingerprint,
            policy_revision=period.policy_revision, window=window, source_digest=source_digest,
            authorization_id=period.authorization_id, writer_generation=runtime.lease.generation, now_ms=now_ms,
        )
        persist_records(connection, (mapped,))
    except DanieEvidenceError as error:
        if str(error) == "storage_full":
            raise DanieRuntimeError("flow_storage_full") from None
        raise DanieRuntimeError("invalid_flow_window") from None
    evidence_id = mapped["commit_evidence_id"]
    connection.execute(
        """INSERT INTO danie_authorized_flow (evidence_id, authorization_id, sequence, retry_digest, window_json)
           VALUES (?, ?, ?, ?, ?)""",
        (evidence_id, period.authorization_id, window["seq"], retry_digest, content),
    )
    connection.execute(
        """UPDATE danie_flow_period SET last_sequence = ?, last_end_ms = ?
           WHERE authorization_id = ?""",
        (window["seq"], window["end_ms"], period.authorization_id),
    )
    if used_bytes(connection) > bytes_limit:
        raise DanieRuntimeError("flow_storage_full")
    return evidence_id
