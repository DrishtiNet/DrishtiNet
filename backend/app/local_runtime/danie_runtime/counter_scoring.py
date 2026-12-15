"""
[INPUT]: Verified counter data, a live writer lease, and built-in references or a verified custom artifact.
[OUTPUT]: A committed v1 counter receipt with its D decision and any incident and outbox.
[POS]: Scores signed v1 counters outside SQLite transactions and rechecks the snapshot before atomic publication.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from collections.abc import Callable
from dataclasses import dataclass
import hashlib

from ml_engine.adaptive_network.bundle import memory_from_bundle
from ml_engine.adaptive_network.features import CounterObservation
from ml_engine.adaptive_network.memory import MemoryConfig
from ml_engine.adaptive_network.score import DetectionDecision, PolicyCursor, evaluate

from ..danie_evidence.schema import _require_lease, immediate
from ..endpoint_counter_store import (
    EndpointCounterReport,
    _check_endpoint_counter_report,
    persist_endpoint_counter_report,
)
from ..endpoint_peer_registry import _require_scope
from ..identity import _canonical_uuid
from . import monitoring_renewal
from .counter_coverage import persist_counter_gap
from .deferred_counter_queue import claim_counter_protocol, require_counter_protocol
from .errors import DanieRuntimeError
from .model_activation import model_pointer, served_bundle
from .reference import load_reference, math_observation, memory_from_documents, read_scoring_reference

POLICY = "lab-counter-retention-v2"
PROFILE = "d_only_lab_fixture"


@dataclass(frozen=True, slots=True)
class CounterSubmission:
    report: EndpointCounterReport
    digest: bytes
    authorization_id: str
    source_session_id: str
    now_ms: int
    anchors: tuple | None
    lease_id: str | None
    challenge_issued_at_ms: int | None
    challenge_expires_at_ms: int | None
    scoring_clock: Callable[[], int] | None


@dataclass(frozen=True, slots=True)
class ScoredCounter:
    observation: CounterObservation
    decision: DetectionDecision
    cursor: PolicyCursor
    reference_proof: tuple[str, int, int] | None


@dataclass(frozen=True, slots=True)
class ScorePlan:
    model: tuple[str | None, int]
    predecessor: tuple[PolicyCursor, str | None]
    scored: ScoredCounter
    artifact: bytes | None = None
    config: MemoryConfig | None = None
    reference: tuple[str, ...] = ()


class _SnapshotChanged(Exception):
    """A mutable scoring input changed before the writer could publish it."""


def submit_counter(connection, runtime, submission):
    runtime._live()
    runtime._clock(submission.now_ms)
    report = submission.report
    if type(report) is not EndpointCounterReport or not _canonical_uuid(report.endpoint_id):
        raise DanieRuntimeError("invalid_report")
    lease = runtime.lease
    if lease is None:
        raise DanieRuntimeError("runtime_retired")
    if submission.scoring_clock is None:
        return _commit(connection, runtime, lease, submission, None)
    # At most one resnapshot. A continuously changing baseline must not occupy the capture slot indefinitely.
    for _ in range(2):
        plan = _prepare(connection, runtime, lease, submission)
        try:
            return _commit(connection, runtime, lease, submission, plan)
        except _SnapshotChanged:
            continue
    raise DanieRuntimeError("counter_admission_timeout")


def _prepare(connection, runtime, lease, submission):
    report = submission.report
    config = runtime.memory.config
    if connection.in_transaction:
        raise DanieRuntimeError("workspace_transaction_required")
    connection.execute("BEGIN")
    try:
        _require_lease(connection, lease, allow_retired=False)
        _require_admission(connection, runtime, lease, submission)
        require_counter_protocol(connection, submission.authorization_id, version=1)
        replay, new, _ = _check_endpoint_counter_report(
            connection, runtime.principal, report, submission.digest, submission.now_ms,
        )
        if not new:
            return None
        digest, bundle, revision = served_bundle(connection, runtime.principal.workspace_id)
        mapped = runtime._map_counter(report, replay, submission.source_session_id, submission.now_ms)
        observation = math_observation(mapped, POLICY)
        predecessor = runtime._cursor(connection, observation, digest, submission.authorization_id)
        documents = _read_reference(connection, runtime, submission) if bundle is None else ()
    finally:
        connection.rollback()
    if bundle is not None:
        scored = _score(observation, memory_from_bundle(bundle), predecessor[0], digest,
                        timing=submission.anchors is not None, policy=bundle.policy)
        return ScorePlan((digest, revision), predecessor, scored, artifact=bundle.raw)
    scored = _score(observation, memory_from_documents(documents, config), predecessor[0], digest,
                    timing=submission.anchors is not None)
    return ScorePlan((None, revision), predecessor, scored, config=config, reference=documents)


def _commit(connection, runtime, lease, submission, plan):
    report = submission.report
    with immediate(connection, lease):
        deadline = _require_admission(connection, runtime, lease, submission)
        claim_counter_protocol(connection, submission.authorization_id, version=1, sequence=report.seq)
        replay, inserted = persist_endpoint_counter_report(
            connection, runtime.principal, report, digest=submission.digest, now_ms=submission.now_ms,
        )
        if not inserted:
            stored = _retry(connection, runtime, submission)
            _check_deadline(runtime, submission, deadline)
            return stored
        scored = _check_plan(connection, runtime, submission, plan) if submission.scoring_clock is not None else None
        mapped = runtime._record_counter_evidence(connection, submission, replay)
        if scored is None:
            scored = _score_in_transaction(connection, runtime, mapped, submission)
        if scored.observation.evidence_id != mapped["commit_evidence_id"]:
            raise DanieRuntimeError("invalid_counter_submission")
        stored = _publish(connection, runtime, scored, submission)
        # Compare the fresh time against the lease read under this writer lock.
        _check_deadline(runtime, submission, deadline)
    return {**stored, "duplicated": False}


def _require_admission(connection, runtime, lease, submission):
    if runtime.retired or runtime.lease != lease:
        raise DanieRuntimeError("runtime_retired")
    _require_scope(connection, runtime.principal)
    report = submission.report
    period = runtime._active_period(connection, report.endpoint_id)
    if period is None:
        raise DanieRuntimeError("monitoring_not_authorized")
    if (
        period[0] != submission.authorization_id or period[1] != report.fingerprint
        or not _canonical_uuid(submission.source_session_id)
        or type(report.start_ms) is not int or report.start_ms < period[2]
    ):
        raise DanieRuntimeError("counter_authorization_mismatch")
    now_ms = _check_deadline(runtime, submission, None)
    return monitoring_renewal.require_lease(
        connection, runtime, "counter", submission.authorization_id, submission.lease_id, now_ms,
        challenge_issued_at_ms=submission.challenge_issued_at_ms, observation_start_ms=report.start_ms,
    )


def _check_deadline(runtime, submission, lease_expires_at_ms):
    now_ms = submission.now_ms if submission.scoring_clock is None else submission.scoring_clock()
    runtime._clock(now_ms)
    if submission.challenge_expires_at_ms is not None and now_ms >= submission.challenge_expires_at_ms:
        raise DanieRuntimeError("counter_session_expired")
    if lease_expires_at_ms is not None and now_ms >= lease_expires_at_ms:
        raise DanieRuntimeError("monitoring_lease_inactive")
    return now_ms


def _read_reference(connection, runtime, submission):
    report = submission.report
    return read_scoring_reference(
        connection, runtime.principal.workspace_id, report.endpoint_id, report.fingerprint.hex(),
    )


def _check_plan(connection, runtime, submission, plan):
    workspace = runtime.principal.workspace_id
    if plan is None or model_pointer(connection, workspace) != plan.model:
        raise _SnapshotChanged
    if plan.artifact is None:
        if runtime.memory.config != plan.config or _read_reference(connection, runtime, submission) != plan.reference:
            raise _SnapshotChanged
    else:
        _, bundle, _ = served_bundle(connection, workspace)
        if bundle is None or bundle.raw != plan.artifact:
            raise _SnapshotChanged
    scored = plan.scored
    predecessor = runtime._cursor(
        connection, scored.observation, scored.decision.model_digest, submission.authorization_id,
    )
    if predecessor != plan.predecessor:
        raise _SnapshotChanged
    return scored


def _retry(connection, runtime, submission):
    report = submission.report
    existing = runtime._read_decision(connection, report.endpoint_id, report.fingerprint.hex(), report.seq)
    if existing is not None and connection.execute(
        """SELECT 1 FROM danie_authorized_counter
           WHERE evidence_id = ? AND authorization_id = ? AND source_session_id = ?""",
        (existing["evidence_id"], submission.authorization_id, submission.source_session_id),
    ).fetchone() is not None:
        return {**existing, "duplicated": True}
    raise DanieRuntimeError("counter_authorization_mismatch")


def _score_in_transaction(connection, runtime, mapped, submission):
    report = submission.report
    observation = math_observation(mapped, POLICY)
    digest, bundle, _ = served_bundle(connection, runtime.principal.workspace_id)
    reference = memory_from_bundle(bundle) if bundle else load_reference(
        connection, runtime.principal.workspace_id, runtime.memory.config,
        endpoint_id=report.endpoint_id, credential_revision=report.fingerprint.hex(),
    )
    cursor, _ = runtime._cursor(connection, observation, digest, submission.authorization_id)
    return _score(observation, reference, cursor, digest, timing=submission.anchors is not None,
                  policy=bundle.policy if bundle else None)


def _score(observation, reference, cursor, digest, *, timing, policy=None):
    before = reference.state_token()
    decision, updated = evaluate(observation, reference, cursor, policy=policy, model_digest=digest)
    if reference.state_token() != before:
        raise DanieRuntimeError("reference_mutated")
    proof = None
    if decision.score is not None and timing:
        used = reference.snapshot(observation.context, observation.available_at_ms)
        proof = (hashlib.sha256("".join(used.evidence_ids).encode("ascii")).hexdigest(), used.sample_count, used.cutoff_ms)
    return ScoredCounter(observation, decision, updated, proof)


def _publish(connection, runtime, scored, submission):
    observation, decision = scored.observation, scored.decision
    stored = runtime._persist_decision(connection, observation, decision, scored.cursor)
    if scored.reference_proof is not None:
        connection.execute(
            """UPDATE danie_counter_timing
               SET decision_reference_digest = ?, decision_reference_count = ?, decision_reference_cutoff_ms = ?
               WHERE evidence_id = ?""", (*scored.reference_proof, observation.evidence_id),
        )
    if decision.notification == "open":
        incident = runtime._open_incident(connection, observation, decision, submission.now_ms)
        runtime._attach_incident(connection, stored["decision_id"], incident)
        stored["incident_id"] = incident
    persist_counter_gap(connection, observation, workspace_id=runtime.principal.workspace_id,
                        authorization_id=submission.authorization_id, generation=runtime.generation,
                        model_profile=PROFILE, now_ms=submission.now_ms)
    return stored
