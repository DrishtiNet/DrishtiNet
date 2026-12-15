"""
[INPUT]: A live writer lease, native opt-in for an exact candidate, and an independently authorized laboratory pool.
[OUTPUT]: One bounded candidate-evaluation schedule with redacted cycle status.
[POS]: Dispatches the existing one-use laboratory evaluator. The owner supplies every tick and the approved pool.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from hashlib import sha256
from threading import Event, Lock
from uuid import uuid4

from ml_engine.adaptive_network.jsonutil import canonical_json

from ..danie_evidence.schema import MAX_TIMESTAMP_MS, DanieEvidenceError, WriterLease, immediate
from ..identity import _canonical_uuid
from .errors import DanieRuntimeError
from .model_activation import (
    EvaluationBaseline, EvaluationScheduleBinding, LaboratoryCohort, ModelActivation, _digest, _evaluation_baseline,
    _pin_evaluation_baseline,
    _previous_evaluation, _validate_cohort,
)
from .training import _current, _read_manifest, _require_candidate

MIN_CADENCE_MS = 30_000
MAX_CADENCE_MS = 300_000
MAX_CYCLES = 4
_OPEN = {"scheduled", "running"}


@dataclass(frozen=True, slots=True)
class CandidateEvaluation:
    endpoint_id: str
    consent_id: str
    manifest_id: str
    candidate_digest: str


@dataclass(frozen=True, slots=True)
class AuthorizedEvaluationPool:
    """Internal handoff from the independent laboratory custodian."""

    selection: CandidateEvaluation
    plan_sha256: str
    cohorts: tuple[LaboratoryCohort, ...]


@dataclass(frozen=True, slots=True)
class _Slot:
    cohort: LaboratoryCohort
    digest: str


@dataclass(frozen=True, slots=True)
class _Cycle:
    cohort_digest: str
    started_at_ms: int
    finished_at_ms: int
    outcome: str
    reason: str | None


@dataclass(slots=True)
class _Plan:
    schedule_id: str
    selection: CandidateEvaluation
    plan_sha256: str
    runtime_generation: int
    lease: WriterLease
    cutoff_ms: int
    baseline: EvaluationBaseline
    expires_at_ms: int
    cadence_ms: int
    operation_count: int
    slots: list[_Slot]
    next_at_ms: int
    last_clock_ms: int
    state: str = "scheduled"
    reason: str | None = None
    started_count: int = 0
    cycles: list[_Cycle] = field(default_factory=list)
    cancelled: Event = field(default_factory=Event)


class EvaluationSchedule:
    """Run one in-memory opt-in plan. A replacement runtime begins with no plan."""

    def __init__(self, *, clock_ms: Callable[[], int]):
        self._clock_ms = clock_ms
        self._lock = Lock()
        self._plan: _Plan | None = None

    def arm(self, connection, runtime, selection, pool, *, cadence_ms: int, expires_at_ms: int,
            baseline_sha256: str | None = None) -> dict:
        runtime._live()
        now = self._now()
        _require_pool(selection, pool)
        if (type(cadence_ms) is not int or not MIN_CADENCE_MS <= cadence_ms <= MAX_CADENCE_MS
                or type(expires_at_ms) is not int or expires_at_ms > MAX_TIMESTAMP_MS
                or now + cadence_ms * len(pool.cohorts) >= expires_at_ms):
            raise DanieRuntimeError("invalid_evaluation_schedule_window")

        lease = runtime.lease
        if lease is None or runtime.retired:
            raise DanieRuntimeError("runtime_retired")
        with immediate(connection, lease):
            consent, artifact = _ready_candidate(connection, runtime, selection, now)
            if expires_at_ms > consent[2]:
                raise DanieRuntimeError("invalid_evaluation_schedule_window")
            baseline, slots = _freeze_plan(connection, runtime, artifact, pool.cohorts, now, selection.manifest_id)
            if baseline_sha256 is not None and _baseline_sha256(baseline) != baseline_sha256:
                raise DanieRuntimeError("stale_evaluation_schedule")
        with self._lock:
            if runtime.lease != lease or runtime.retired:
                raise DanieRuntimeError("runtime_retired")
            armed_at = self._now()
            if armed_at < now or armed_at + cadence_ms * len(slots) >= expires_at_ms:
                raise DanieRuntimeError("invalid_evaluation_schedule_window")
            current = self._plan
            if current is not None:
                _observe_clock(current, armed_at)
                if current.state in _OPEN or current.started_count != len(current.cycles):
                    raise DanieRuntimeError("evaluation_schedule_busy")
            self._plan = _Plan(
                str(uuid4()), selection, pool.plan_sha256, runtime.generation, lease, consent[1], baseline, expires_at_ms,
                cadence_ms, len(slots), slots, armed_at + cadence_ms, armed_at,
            )
            return _status(self._plan)

    def status(self) -> dict:
        with self._lock:
            if self._plan is not None:
                _observe_clock(self._plan, self._now())
            return _status(self._plan)

    def stop(self, *, schedule_id: str | None = None) -> dict:
        with self._lock:
            plan = self._plan
            if schedule_id is not None and (type(schedule_id) is not str or plan is None or plan.schedule_id != schedule_id):
                raise DanieRuntimeError("stale_evaluation_schedule")
            if plan is not None and plan.state in _OPEN:
                _stop(plan, "stopped", "operator_stopped")
            return _status(plan)

    def tick(self, connection, runtime) -> dict:
        with self._lock:
            plan = self._plan
            if plan is None:
                return _status(None)
            now = self._now()
            _observe_clock(plan, now)
            if plan.state in _OPEN and (
                runtime.retired or runtime.generation != plan.runtime_generation or runtime.lease != plan.lease
            ):
                _stop(plan, "failed", "evaluation_schedule_scope_changed")
            if plan.state != "scheduled" or now < plan.next_at_ms:
                return _status(plan)
            slot = plan.slots.pop(0)
            plan.started_count += 1
            plan.state = "running"

        try:
            outcome, reason = self._evaluate(connection, runtime, plan, slot, now)
        except BaseException:
            self._finish(plan, slot, now, "interrupted", "evaluation_interrupted")
            raise
        return self._finish(plan, slot, now, outcome, reason)

    def _now(self) -> int:
        value = self._clock_ms()
        if type(value) is not int or not 0 <= value <= MAX_TIMESTAMP_MS:
            raise DanieRuntimeError("invalid_clock")
        return value

    def _cancelled(self, plan: _Plan) -> bool:
        with self._lock:
            _observe_clock(plan, self._now())
            return plan.cancelled.is_set()

    def _evaluate(self, connection, runtime, plan: _Plan, slot: _Slot, now: int) -> tuple[str, str | None]:
        try:
            with immediate(connection, plan.lease):
                consent, artifact = _ready_candidate(connection, runtime, plan.selection, now)
                if consent[1] != plan.cutoff_ms or consent[2] < plan.expires_at_ms:
                    raise DanieRuntimeError("evaluation_schedule_scope_changed")
            ModelActivation(slot.cohort).stage(
                connection, runtime, artifact.raw, now, training_manifest_id=plan.selection.manifest_id,
                expected_baseline=plan.baseline, cancelled=lambda: self._cancelled(plan), require_fresh=True,
                schedule=EvaluationScheduleBinding(plan.schedule_id, plan.plan_sha256, plan.started_count),
            )
        except DanieRuntimeError as error:
            if error.code == "candidate_evaluation_rejected":
                return "rejected", None
            if error.code == "candidate_evaluation_cancelled":
                return "cancelled", error.code
            return "blocked", error.code
        except DanieEvidenceError as error:
            return "blocked", error.code
        return "accepted", None

    def _finish(self, plan: _Plan, slot: _Slot, started: int, outcome: str, reason: str | None) -> dict:
        with self._lock:
            finished = self._now()
            _observe_clock(plan, finished)
            plan.cycles.append(_Cycle(slot.digest, started, max(started, finished), outcome, reason))
            if plan.state != "running":
                return _status(plan)
            if reason is not None:
                _stop(plan, "failed", reason)
            elif not plan.slots:
                _stop(plan, "complete", None)
            else:
                plan.next_at_ms = max(started + plan.cadence_ms, finished)
                if plan.next_at_ms >= plan.expires_at_ms:
                    _stop(plan, "expired", "evaluation_schedule_expired")
                else:
                    plan.state = "scheduled"
            return _status(plan)


def _require_pool(selection, pool):
    if (type(selection) is not CandidateEvaluation
            or any(type(value) is not str or not _canonical_uuid(value)
                   for value in (selection.endpoint_id, selection.consent_id))
            or not _digest(selection.manifest_id) or not _digest(selection.candidate_digest)):
        raise DanieRuntimeError("invalid_evaluation_schedule_candidate")
    if pool is None:
        raise DanieRuntimeError("independent_evaluation_pool_required")
    if (type(pool) is not AuthorizedEvaluationPool or pool.selection != selection or not _digest(pool.plan_sha256)
            or type(pool.cohorts) is not tuple or not 2 <= len(pool.cohorts) <= MAX_CYCLES
            or any(type(cohort) is not LaboratoryCohort or type(cohort.validation) is not tuple
                   or type(cohort.heldout) is not tuple for cohort in pool.cohorts)):
        raise DanieRuntimeError("invalid_evaluation_schedule_pool")


def _ready_candidate(connection, runtime, selection, now):
    consent = _current(connection, runtime, selection.endpoint_id, now)
    if consent is None or consent[0] != selection.consent_id:
        raise DanieRuntimeError("training_not_authorized")
    manifest_id, _ = _read_manifest(connection, runtime, selection.endpoint_id, selection.consent_id, now)
    if manifest_id != selection.manifest_id:
        raise DanieRuntimeError("stale_training_manifest")
    artifact = _require_candidate(connection, runtime, manifest_id, now, selection.candidate_digest)
    return consent, artifact


def _freeze_plan(connection, runtime, artifact, cohorts, now, manifest_id):
    workspace = runtime.principal.workspace_id
    active, bundle, revision, reference = _evaluation_baseline(connection, workspace, artifact.config)
    if active == artifact.digest:
        raise DanieRuntimeError("model_already_active")
    built_at, = connection.execute(
        "SELECT built_at_ms FROM danie_training_artifact WHERE manifest_id = ?", (manifest_id,),
    ).fetchone()
    seen = set()
    slots = []
    first_pin = None
    for cohort in cohorts:
        inputs = _validate_cohort(artifact, reference, cohort, now)
        baseline = _pin_evaluation_baseline(connection, active, bundle, revision, reference, inputs.cutoff_ms)
        if baseline is None or inputs.cutoff_ms <= built_at:
            raise DanieRuntimeError("invalid_evaluation_cohort")
        if first_pin is None:
            first_pin = baseline
        elif first_pin != baseline:
            raise DanieRuntimeError("stale_model_evaluation")
        ids = {row.evidence_id for row, _ in cohort.validation + cohort.heldout}
        if seen & ids or _previous_evaluation(connection, workspace, inputs) is not None:
            raise DanieRuntimeError("evaluation_cohort_already_used")
        seen.update(ids)
        slots.append(_Slot(cohort, inputs.cohort_digest))
    return first_pin, slots


def _observe_clock(plan: _Plan, now: int):
    if plan.state in _OPEN:
        if now < plan.last_clock_ms:
            _stop(plan, "failed", "evaluation_schedule_clock_regressed")
        elif now >= plan.expires_at_ms:
            _stop(plan, "expired", "evaluation_schedule_expired")
        else:
            plan.last_clock_ms = now


def _stop(plan: _Plan, state: str, reason: str | None):
    plan.state = state
    plan.reason = reason
    plan.slots.clear()
    plan.cancelled.set()


def _status(plan: _Plan | None) -> dict:
    if plan is None:
        return {"state": "off", "reason": None, "plan": None, "next_at_ms": None, "started_count": 0, "cycles": []}
    return {
        "state": plan.state, "reason": plan.reason,
        "plan": {"schedule_id": plan.schedule_id, "endpoint_id": plan.selection.endpoint_id,
                 "runtime_generation": plan.runtime_generation, "cutoff_ms": plan.cutoff_ms,
                 "baseline": asdict(plan.baseline), "offer": {
                     "consent_id": plan.selection.consent_id, "manifest_id": plan.selection.manifest_id,
                     "candidate_digest": plan.selection.candidate_digest, "plan_sha256": plan.plan_sha256,
                     "baseline_sha256": _baseline_sha256(plan.baseline), "expires_at_ms": plan.expires_at_ms,
                     "cadence_ms": plan.cadence_ms, "operation_count": plan.operation_count,
                 }},
        "next_at_ms": plan.next_at_ms if plan.state == "scheduled" else None,
        "started_count": plan.started_count, "cycles": [asdict(cycle) for cycle in plan.cycles],
    }


def _baseline_sha256(baseline: EvaluationBaseline) -> str:
    return sha256(canonical_json(asdict(baseline))).hexdigest()
