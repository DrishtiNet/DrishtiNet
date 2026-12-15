"""
[INPUT]: A durable counter job, a current leased runtime, and a trusted completion clock.
[OUTPUT]: An ordered durable D decision or an exact terminal unavailability receipt.
[POS]: Computes built-in D outside SQLite and atomically publishes its decision, inbox effects, and queue receipt.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from collections.abc import Callable
from dataclasses import asdict, dataclass
from hashlib import sha256
import sqlite3

from ml_engine.adaptive_network.contract import contract_sha256
from ml_engine.adaptive_network.features import CounterObservation, FeatureRejection
from ml_engine.adaptive_network.jsonutil import canonical_json
from ml_engine.adaptive_network.memory import MemoryConfig
from ml_engine.adaptive_network.score import FixturePolicy, PolicyCursor

from ..danie_evidence.mapping import load_evidence
from ..danie_evidence.schema import DanieEvidenceError, immediate
from ..endpoint_counter_store import EndpointCounterReport, EndpointCounterStoreError, _check_endpoint_counter_report
from . import deferred_counter_queue as queue
from .counter_scoring import POLICY, _publish, _score
from .errors import DanieRuntimeError
from .model_activation import model_pointer
from .reference import math_observation, memory_from_documents, read_scoring_reference

_STALE = {
    "deferred_counter_authority_stale": "authority_changed",
    "deferred_counter_evidence_missing": "authority_changed",
    "deferred_counter_model_stale": "model_changed",
}


@dataclass(frozen=True, slots=True)
class _Predecessor:
    cursor: PolicyCursor
    job: queue.DeferredCounterJob | None
    interval_end_ms: int | None


@dataclass(frozen=True, slots=True)
class _Inputs:
    observation: CounterObservation
    config: MemoryConfig
    documents: tuple[str, ...]
    predecessor: _Predecessor
    certified_timing: bool


@dataclass(frozen=True, slots=True)
class _Publication:
    authorization_id: str
    now_ms: int


class _Unavailable(Exception):
    """An exact pending job lost a required scoring input."""


def deferred_scoring_digests(config: MemoryConfig, documents: tuple[str, ...]) -> tuple[str, str]:
    """Bind the built-in policy and config separately from ordered retained reference bytes."""
    configuration = sha256(canonical_json({
        "schema": "danie-deferred-counter-configuration-v1",
        "contract_digest": contract_sha256(),
        "storage_policy": POLICY,
        "detector_policy": asdict(FixturePolicy()),
        "reference_memory": asdict(config),
    })).hexdigest()
    references = sha256(b"danie-deferred-counter-references-v1\0")
    for document in documents:
        raw = document.encode("ascii")
        references.update(len(raw).to_bytes(4, "big"))
        references.update(raw)
    return configuration, references.hexdigest()


def score_deferred_counter(
    connection: sqlite3.Connection, runtime, job: queue.DeferredCounterJob, *, clock_ms: Callable[[], int],
) -> queue.DeferredCounterJob | None:
    """Compute one head once. Recheck its exact inputs before atomically publishing D."""
    runtime._live()
    lease = runtime.lease
    if connection.in_transaction:
        raise DanieRuntimeError("workspace_transaction_required")
    if type(job) is not queue.DeferredCounterJob or not callable(clock_ms):
        raise DanieRuntimeError("invalid_deferred_counter")

    try:
        connection.execute("BEGIN")
        try:
            current = _current_job(connection, runtime, lease, job)
            if current is None or current.outcome != "pending":
                return current
            read_at = _clock(runtime, clock_ms, current)
            inputs = _load_inputs(connection, runtime, lease, current, read_at)
        finally:
            connection.rollback()

        try:
            memory = memory_from_documents(inputs.documents, inputs.config)
        except FeatureRejection:
            raise _Unavailable("reference_changed") from None
        scored = _score(inputs.observation, memory, inputs.predecessor.cursor, job.binding.model_digest,
                        timing=inputs.certified_timing)

        with immediate(connection, lease):
            current = _current_job(connection, runtime, lease, job)
            if current is None or current.outcome != "pending":
                return current
            started = _clock(runtime, clock_ms, current)
            if started < read_at:
                raise DanieRuntimeError("invalid_clock")
            checked = _load_inputs(connection, runtime, lease, current, started)
            if checked.predecessor != inputs.predecessor:
                raise _Unavailable("predecessor_missing")
            if checked.documents != inputs.documents or checked.config != inputs.config:
                raise _Unavailable("reference_changed")
            if checked.observation != inputs.observation or checked.certified_timing != inputs.certified_timing:
                raise _Unavailable("authority_changed")

            row_factory = connection.row_factory
            try:
                decision = _publish(connection, runtime, scored, _Publication(job.binding.authorization_id, started))
            finally:
                connection.row_factory = row_factory
            _require_runtime(runtime, lease)
            finished = _clock(runtime, clock_ms, current)
            if finished < started:
                raise DanieRuntimeError("invalid_clock")
            return _finish_decision(connection, runtime, lease, current, decision["decision_id"], finished)
    except _Unavailable as error:
        # Publication errors leave its transaction before recording an unavailable receipt.
        with immediate(connection, lease):
            current = _current_job(connection, runtime, lease, job)
            if current is None or current.outcome != "pending":
                return current
            return queue.finish_deferred_counter(
                connection, runtime.principal, lease, current.binding, now_ms=_clock(runtime, clock_ms, current),
                unavailable_reason=str(error),
            )


def _current_job(connection, runtime, lease, expected):
    _require_runtime(runtime, lease)
    current = queue.read_deferred_counter(connection, runtime.principal, lease, expected.binding.evidence_id)
    if current is None:
        return None
    if (current.binding, current.endpoint_id, current.fingerprint, current.sequence, current.queued_at_ms) != (
        expected.binding, expected.endpoint_id, expected.fingerprint, expected.sequence, expected.queued_at_ms,
    ):
        raise DanieRuntimeError("deferred_counter_conflict")
    if current.outcome == "pending" and current not in queue.pending_deferred_counter_heads(connection, runtime.principal, lease):
        raise DanieRuntimeError("deferred_counter_not_head")
    return current


def _require_runtime(runtime, lease):
    runtime._live()
    if runtime.lease != lease:
        raise DanieRuntimeError("runtime_retired")


def _clock(runtime, clock_ms, job):
    now = clock_ms()
    runtime._clock(now)
    if now < job.queued_at_ms:
        raise DanieRuntimeError("invalid_clock")
    return now


def _load_inputs(connection, runtime, lease, job, now_ms):
    binding = job.binding
    if binding.runtime_generation != runtime.generation or binding.writer_generation != lease.generation:
        raise _Unavailable("authority_changed")
    if binding.model_digest != contract_sha256() or model_pointer(connection, runtime.principal.workspace_id) != (
        None, binding.model_revision,
    ):
        raise _Unavailable("model_changed")
    try:
        retained = queue._retained_counter(connection, runtime.principal, binding, now_ms)
        if tuple(retained[:4]) != (job.endpoint_id, job.fingerprint, job.sequence, job.queued_at_ms):
            raise _Unavailable("authority_changed")
        queue._require_active_inputs(connection, runtime.principal, lease, binding, job.endpoint_id, job.fingerprint,
                                     *retained[4:], now_ms)
    except DanieRuntimeError as error:
        _raise_stale(error)

    observation = _counter_observation(connection, runtime, job, now_ms)
    config = runtime.memory.config
    documents = read_scoring_reference(connection, runtime.principal.workspace_id, job.endpoint_id, job.fingerprint.hex())
    try:
        configuration_digest, reference_digest = deferred_scoring_digests(config, documents)
    except UnicodeEncodeError:
        raise _Unavailable("reference_changed") from None
    if (configuration_digest, reference_digest) != (binding.configuration_digest, binding.reference_digest):
        raise _Unavailable("reference_changed")
    predecessor = _predecessor(connection, runtime, lease, job, observation, now_ms)
    timing = connection.execute(
        "SELECT 1 FROM main.danie_counter_timing WHERE evidence_id = ?", (binding.evidence_id,),
    ).fetchone() is not None
    return _Inputs(observation, config, documents, predecessor, timing)


def _counter_observation(connection, runtime, job, now_ms):
    binding = job.binding
    row = connection.execute(
        """SELECT start_ms, end_ms, rx_packets, tx_packets, rx_bytes, tx_bytes
           FROM main.endpoint_counter_intervals
           WHERE organization_id = ? AND endpoint_id = ? AND fingerprint = ? AND seq = ?""",
        (runtime.principal.organization_id, job.endpoint_id, job.fingerprint, job.sequence),
    ).fetchone()
    if row is None:
        raise _Unavailable("authority_changed")
    try:
        counters = tuple(map(int, row[2:]))
    except (ValueError, TypeError):
        raise _Unavailable("authority_changed") from None
    if tuple(map(str, counters)) != tuple(row[2:]):
        raise _Unavailable("authority_changed")
    report = EndpointCounterReport(job.endpoint_id, job.fingerprint, job.sequence, *row[:2], *counters)
    try:
        replay, inserted, _ = _check_endpoint_counter_report(
            connection, runtime.principal, report, binding.frame_digest, now_ms,
        )
        if inserted or replay != binding.replay_digest:
            raise _Unavailable("authority_changed")
        expected = runtime._map_counter(report, replay, binding.source_session_id, job.queued_at_ms)
        stored = load_evidence(connection, runtime.principal.workspace_id, binding.evidence_id)
        if expected["commit_evidence_id"] != binding.evidence_id or expected != stored:
            raise _Unavailable("authority_changed")
        return math_observation(expected, POLICY)
    except (DanieEvidenceError, EndpointCounterStoreError, FeatureRejection):
        raise _Unavailable("authority_changed") from None


def _predecessor(connection, runtime, lease, job, observation, now_ms):
    binding = job.binding
    start_sequence = queue.deferred_grant_start(connection, binding.authorization_id)
    if start_sequence is None or job.sequence < start_sequence:
        raise _Unavailable("predecessor_missing")

    cursor, cursor_decision = runtime._cursor(connection, observation, binding.model_digest, binding.authorization_id)
    if job.sequence == start_sequence:
        if cursor_decision is not None:
            raise _Unavailable("predecessor_missing")
        return _Predecessor(PolicyCursor((), cursor.incident_open), None, None)

    linked = connection.execute(
        """SELECT evidence_id FROM main.danie_authorized_counter WHERE authorization_id = ? AND sequence = ?""",
        (binding.authorization_id, job.sequence - 1),
    ).fetchone()
    if linked is None:
        raise _Unavailable("predecessor_missing")
    prior = queue.read_deferred_counter(connection, runtime.principal, lease, linked[0])
    if (
        prior is None or prior.outcome not in {"decided", "unavailable"}
        or (prior.endpoint_id, prior.fingerprint, prior.sequence, prior.binding.authorization_id) != (
            job.endpoint_id, job.fingerprint, job.sequence - 1, binding.authorization_id,
        )
    ):
        raise _Unavailable("predecessor_missing")
    try:
        queue._retained_counter(connection, runtime.principal, prior.binding, now_ms)
    except DanieRuntimeError as error:
        if error.code == "deferred_counter_evidence_missing":
            raise _Unavailable("predecessor_missing") from None
        raise
    previous_end = connection.execute(
        "SELECT interval_end_ms FROM main.danie_evidence WHERE commit_evidence_id = ?", (linked[0],),
    ).fetchone()[0]
    decision = queue._decision(connection, runtime.principal.workspace_id, prior.endpoint_id, prior.fingerprint, prior.sequence)
    if previous_end > observation.interval_start_ms:
        raise _Unavailable("predecessor_missing")
    if prior.outcome == "decided":
        if decision is None or tuple(decision) != (prior.decision_id, linked[0], prior.binding.model_digest):
            raise _Unavailable("predecessor_missing")
    elif decision is not None:
        raise _Unavailable("predecessor_missing")

    continuous = (
        prior.outcome == "decided" and previous_end == observation.interval_start_ms
        and prior.binding.model_digest == binding.model_digest
    )
    if cursor_decision != (prior.decision_id if continuous else None):
        raise _Unavailable("predecessor_missing")
    if (
        not continuous or prior.binding.model_revision != binding.model_revision
        or prior.binding.configuration_digest != binding.configuration_digest
    ):
        cursor = PolicyCursor((), cursor.incident_open)
    return _Predecessor(cursor, prior, previous_end)


def _finish_decision(connection, runtime, lease, job, decision_id, now_ms):
    try:
        return queue.finish_deferred_counter(
            connection, runtime.principal, lease, job.binding, now_ms=now_ms, decision_id=decision_id,
        )
    except DanieRuntimeError as error:
        _raise_stale(error)


def _raise_stale(error):
    if error.code not in _STALE:
        raise error
    raise _Unavailable(_STALE[error.code]) from None
