"""
[INPUT]: A leased workspace, canonical D-profile bundles, witnessed reference approvals, and labeled laboratory observations.
[OUTPUT]: Verified served reference memory, durable evaluation claims and seals, and seal-bound activation and rollback offers.
[POS]: A claim spends the holdout before unlocked scoring. Publication rechecks the leased baseline and consent.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from base64 import b64decode, b64encode, urlsafe_b64encode
from binascii import Error as Base64Error
from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import asdict, dataclass
from hashlib import sha256
from re import fullmatch
from threading import Lock
from time import monotonic
from uuid import uuid4
import json

from ml_engine.adaptive_network.bundle import BundleError, load_bundle, memory_from_bundle
from ml_engine.adaptive_network.contract import CONTRACT_ID, FIXTURE_POLICY_NAME, MAX_BUNDLE_BYTES, contract_sha256
from ml_engine.adaptive_network.features import CounterObservation
from ml_engine.adaptive_network.jsonutil import canonical_json as json_bytes
from ml_engine.adaptive_network.memory import MemoryConfig
from ml_engine.adaptive_network.score import evaluate

from ..danie_evidence.schema import MAX_TIMESTAMP_MS, canonical_json, immediate
from ..danie_model_receipts import insert_model_receipt, read_model_receipt
from ..identity import _canonical_uuid
from .errors import DanieRuntimeError
from .reference import load_reference
from .training import _require_candidate

_ARTIFACT = "danie-reference-artifact-v1"
_CHUNK = "danie-reference-chunk-v1"
_CHUNK_BYTES = 2700
_EVALUATOR = "danie-independent-lab-v1"
_EVALUATION_CLAIM = "danie-independent-lab-claim-v1"
_EVALUATION_SECONDS = 3
_APPROVAL_MS = 120_000
_MAX_APPROVALS = 8
_BRANCH_ROLLBACK_PREFIX = "r2"


@dataclass(frozen=True, slots=True)
class LaboratoryCohort:
    """Provision labeled observations through the laboratory harness outside IPC."""

    validation: tuple[tuple[CounterObservation, str], ...]
    heldout: tuple[tuple[CounterObservation, str], ...]


@dataclass(frozen=True, slots=True)
class _EvaluationInputs:
    cutoff_ms: int
    cohort_digest: str
    holdout_digest: str
    holdout_tags: list[str]
    offered_tags: list[str]
    dataset_digest: str


@dataclass(frozen=True, slots=True)
class EvaluationBaseline:
    digest: str
    revision: int
    reference_digest: str
    witness_digest: str


@dataclass(frozen=True, slots=True)
class EvaluationScheduleBinding:
    schedule_id: str
    plan_sha256: str
    cycle: int


@dataclass(frozen=True, slots=True)
class _EvaluationTraining:
    consent_id: str
    built_at_ms: int
    expires_at_ms: int


@dataclass(frozen=True, slots=True)
class Approval:
    action: str
    active: str
    target: str
    revision: int
    writer_generation: int
    expires_at_ms: int
    evaluation_seal: str | None


@dataclass(frozen=True, slots=True)
class _Activation:
    digest: str
    parent: int


class ModelActivation:
    """Keep exact operator offers per live runtime and commit the pointer under its lease."""

    def __init__(self, cohort: LaboratoryCohort | None):
        self._cohort = cohort
        self._approvals: dict[str, Approval] = {}
        self._lock = Lock()

    def stage(
        self, connection, runtime, raw: bytes, now_ms: int, *, training_manifest_id=None,
        expected_baseline: EvaluationBaseline | None = None, cancelled: Callable[[], bool] | None = None,
        require_fresh: bool = False, schedule: EvaluationScheduleBinding | None = None,
    ) -> str:
        """Spend a laboratory holdout, score outside the writer, then verify and publish the result."""
        runtime._live()
        runtime._clock(now_ms)
        self._require_laboratory()
        cohort = self._cohort
        started = monotonic()
        lease = runtime.lease
        if lease is None:
            raise DanieRuntimeError("runtime_retired")
        workspace = runtime.principal.workspace_id
        bundle = _checked_bundle(raw)
        candidate = memory_from_bundle(bundle)
        with ExitStack() as operation:
            cancel = None
            with immediate(connection, lease):
                baseline, active_bundle, revision, reference = _evaluation_baseline(connection, workspace, candidate.config)
                if baseline == bundle.digest:
                    raise DanieRuntimeError("model_already_active")
                inputs = _validate_cohort(bundle, reference, cohort, now_ms)
                training = _evaluation_training(connection, runtime, bundle, training_manifest_id, now_ms)
                pin = _pin_evaluation_baseline(connection, baseline, active_bundle, revision, reference, inputs.cutoff_ms)
                if pin is None or (training is not None and training.built_at_ms >= inputs.cutoff_ms):
                    raise DanieRuntimeError("invalid_evaluation_cohort")
                if expected_baseline is not None and expected_baseline != pin:
                    raise DanieRuntimeError("stale_model_evaluation")
                context = {
                    "workspace_id": workspace, "candidate_digest": bundle.digest, "baseline_digest": baseline,
                    "active_revision": revision, "baseline_reference_digest": pin.reference_digest,
                    "baseline_witness_digest": pin.witness_digest, "baseline_cutoff_ms": inputs.cutoff_ms,
                    "cohort_digest": inputs.cohort_digest, "holdout_digest": inputs.holdout_digest,
                    "holdout_tags": inputs.holdout_tags, "dataset_digest": inputs.dataset_digest,
                }
                if schedule is not None:
                    context["schedule"] = asdict(schedule)
                prior = _previous_evaluation(connection, workspace, inputs)
                if prior is not None:
                    if require_fresh:
                        raise DanieRuntimeError("evaluation_cohort_already_used")
                    return _evaluation_retry(prior, context, training_manifest_id)
                if training is not None:
                    cancel = operation.enter_context(runtime.training_builds.start(training.consent_id))
                claim = {
                    **context, "evaluator": _EVALUATION_CLAIM, "accepted": False,
                    "writer_generation": lease.generation, "candidate_manifest_id": training_manifest_id,
                }
                if cancelled is not None and cancelled():
                    raise DanieRuntimeError("candidate_evaluation_cancelled")
                claim_id, claim_payload = _record_evaluation(connection, claim, now_ms, _EVALUATION_CLAIM)

            deadline = monotonic() + _EVALUATION_SECONDS

            def checkpoint():
                runtime._live()
                if runtime.lease != lease:
                    raise DanieRuntimeError("stale_model_evaluation")
                if (monotonic() >= deadline or (cancel is not None and cancel.is_set())
                        or (cancelled is not None and cancelled())):
                    raise DanieRuntimeError("candidate_evaluation_cancelled")

            checkpoint()
            result = _evaluate(bundle, reference, candidate, cohort, checkpoint)
            checkpoint()
            with immediate(connection, lease):
                checkpoint()
                completed_at = now_ms + int((monotonic() - started) * 1000)
                runtime._clock(completed_at)
                current, current_bundle, current_revision, current_reference = _evaluation_baseline(
                    connection, workspace, candidate.config,
                )
                current_pin = _pin_evaluation_baseline(
                    connection, current, current_bundle, current_revision, current_reference, inputs.cutoff_ms,
                )
                if (
                    current_pin != pin
                    or _evaluation_training(connection, runtime, bundle, training_manifest_id, completed_at) != training
                ):
                    raise DanieRuntimeError("stale_model_evaluation")
                if connection.execute(
                    """SELECT 1 FROM danie_evaluation_seal
                       WHERE seal_id = ? AND implementation_version = ? AND accepted = 0 AND report_json = ?""",
                    (claim_id, _EVALUATION_CLAIM, claim_payload),
                ).fetchone() is None:
                    raise DanieRuntimeError("evaluation_cohort_already_used")
                report = {**result, **context, "claim_id": claim_id}
                if training_manifest_id is not None:
                    report["training_manifest_id"] = training_manifest_id
                accepted = report["accepted"]
                if accepted:
                    _persist_artifact(connection, bundle)
                _record_evaluation(connection, report, completed_at, _EVALUATOR)
                checkpoint()
                if training is not None and now_ms + int((monotonic() - started) * 1000) >= training.expires_at_ms:
                    raise DanieRuntimeError("training_not_authorized")
        if not accepted:
            raise DanieRuntimeError("candidate_evaluation_rejected")
        return bundle.digest

    def prepare(self, connection, runtime, action, candidate_digest, now_ms):
        runtime._live()
        runtime._clock(now_ms)
        if action not in ("activate", "rollback") or (action == "rollback" and candidate_digest is not None):
            raise DanieRuntimeError("invalid_model_action")
        if action == "activate":
            self._require_laboratory()
        workspace = runtime.principal.workspace_id
        with self._lock:
            self._approvals = {key: value for key, value in self._approvals.items() if now_ms < value.expires_at_ms}
            if len(self._approvals) >= _MAX_APPROVALS:
                raise DanieRuntimeError("model_approvals_full")
            evaluation_seal = None
            with immediate(connection, runtime.lease):
                active, active_bundle, revision = served_bundle(connection, workspace)
                if action == "activate":
                    if not _digest(candidate_digest) or candidate_digest == active:
                        raise DanieRuntimeError("invalid_model_candidate")
                    target = candidate_digest
                    evaluation_seal = _require_seal(connection, runtime, active, revision, target, active_bundle, now_ms)
                    _load_artifact(connection, target)
                else:
                    target = _prior_bundle(connection, workspace, active)
                    if target != contract_sha256():
                        _load_served_artifact(connection, workspace, target)
            approval_id = str(uuid4())
            expires = now_ms + _APPROVAL_MS
            self._approvals[approval_id] = Approval(
                action, active, target, revision, runtime.lease.generation, expires, evaluation_seal,
            )
        return {
            "approval_id": approval_id, "action": action, "active_digest": active, "target_digest": target,
            "runtime_generation": runtime.generation, "expires_at_ms": expires,
        }

    def commit(self, connection, runtime, approval_id, now_ms):
        runtime._live()
        runtime._clock(now_ms)
        if not _canonical_uuid(approval_id):
            raise DanieRuntimeError("invalid_model_approval")
        with self._lock, immediate(connection, runtime.lease):
            previous_receipt = read_model_receipt(connection, runtime.principal, approval_id, runtime.generation)
            if previous_receipt is not None:
                return previous_receipt
            approval = self._approvals.get(approval_id)
            if (
                approval is None or now_ms >= approval.expires_at_ms
                or approval.writer_generation != runtime.lease.generation
            ):
                raise DanieRuntimeError("stale_model_approval")
            workspace = runtime.principal.workspace_id
            active, active_bundle, revision = served_bundle(connection, workspace)
            if (active, revision) != (approval.active, approval.revision):
                raise DanieRuntimeError("stale_model_approval")
            if approval.action == "activate":
                self._require_laboratory()
                _require_seal(
                    connection, runtime, active, revision, approval.target, active_bundle, now_ms,
                    expected_seal=approval.evaluation_seal,
                )
                _load_artifact(connection, approval.target)
                connection.execute(
                    "INSERT INTO danie_model_lineage (workspace_id, generation, digest) VALUES (?, ?, ?)",
                    (workspace, revision + 1, approval.target),
                )
            else:
                if _prior_bundle(connection, workspace, active) != approval.target:
                    raise DanieRuntimeError("stale_model_approval")
                if approval.target != contract_sha256():
                    _load_served_artifact(connection, workspace, approval.target)
                connection.execute(
                    """INSERT INTO danie_model_rollback (
                           rollback_id, workspace_id, from_digest, to_digest, created_at_ms, reactivated_training
                       ) VALUES (?, ?, ?, ?, ?, 0)""",
                    (_branch_rollback_id(approval_id), workspace, active, approval.target, now_ms),
                )
            if approval.action == "rollback":
                connection.execute(
                    """UPDATE danie_training_consent SET retired_at_ms = MAX(approved_at_ms, ?)
                       WHERE workspace_id = ? AND retired_at_ms IS NULL""", (now_ms, workspace),
                )
            if approval.action == "rollback" and approval.target == contract_sha256():
                connection.execute("DELETE FROM danie_active_model WHERE workspace_id = ?", (workspace,))
            else:
                connection.execute(
                    """INSERT INTO danie_active_model (workspace_id, digest) VALUES (?, ?)
                       ON CONFLICT (workspace_id) DO UPDATE SET digest = excluded.digest""",
                    (workspace, approval.target),
                )
            insert_model_receipt(
                connection, runtime.principal, approval_id, approval.action, approval.target, active,
                runtime.generation, runtime.lease.generation, now_ms,
            )
            receipt = read_model_receipt(connection, runtime.principal, approval_id, runtime.generation)
            if receipt is None:
                raise DanieRuntimeError("missing_model_receipt")
        return receipt

    def receipt(self, connection, runtime, approval_id, now_ms):
        runtime._live()
        runtime._clock(now_ms)
        if not _canonical_uuid(approval_id):
            raise DanieRuntimeError("invalid_model_approval")
        with immediate(connection, runtime.lease):
            receipt = read_model_receipt(connection, runtime.principal, approval_id, runtime.generation)
            if receipt is None:
                raise DanieRuntimeError("missing_model_receipt")
            return receipt

    def has_independent_cohort(self):
        return type(self._cohort) is LaboratoryCohort

    def _require_laboratory(self):
        if not self.has_independent_cohort():
            raise DanieRuntimeError("independent_model_evaluation_unavailable")


def served_bundle(connection, workspace):
    """Verify the persisted pointer and immutable bytes from one workspace snapshot."""
    active, revision = model_pointer(connection, workspace)
    if active is None:
        return contract_sha256(), None, revision
    return active, _load_served_artifact(connection, workspace, active), revision


def model_pointer(connection, workspace):
    """Read the current digest and activation lineage without loading the artifact."""
    row = connection.execute("SELECT digest FROM danie_active_model WHERE workspace_id = ?", (workspace,)).fetchone()
    revision = connection.execute(
        """SELECT COALESCE(MAX(generation), 0) +
                  (SELECT COUNT(*) FROM danie_model_rollback WHERE workspace_id = ?)
           FROM danie_model_lineage WHERE workspace_id = ?""",
        (workspace, workspace),
    ).fetchone()[0]
    return (None if row is None else row[0]), revision


def _load_served_artifact(connection, workspace, digest):
    bundle = _load_artifact(connection, digest)
    if connection.execute(
        """SELECT 1 FROM danie_model_lineage AS l JOIN danie_evaluation_seal AS s
               ON s.workspace_id = l.workspace_id AND s.candidate_digest = l.digest
           WHERE l.workspace_id = ? AND l.digest = ? AND s.implementation_version = ? AND s.accepted = 1
           LIMIT 1""",
        (workspace, digest, _EVALUATOR),
    ).fetchone() is None:
        raise DanieRuntimeError("model_artifact_unavailable")
    return bundle


def _evaluation_baseline(connection, workspace, config):
    active, bundle, revision = served_bundle(connection, workspace)
    reference = memory_from_bundle(bundle) if bundle else load_reference(connection, workspace, config)
    return active, bundle, revision, reference


def _pin_evaluation_baseline(connection, active, bundle, revision, reference, cutoff_ms):
    witness = _baseline_witness_digest(connection, reference, bundle, cutoff_ms)
    return None if witness is None else EvaluationBaseline(active, revision, _reference_digest(reference), witness)


def _evaluation_training(connection, runtime, bundle, manifest_id, now_ms):
    if manifest_id is None:
        return None
    _require_candidate(connection, runtime, manifest_id, now_ms, bundle.digest)
    row = connection.execute(
        """SELECT c.consent_id, a.built_at_ms, c.expires_at_ms FROM danie_training_artifact AS a
           JOIN danie_training_manifest AS m USING (manifest_id)
           JOIN danie_training_consent AS c USING (consent_id) WHERE a.manifest_id = ?""",
        (manifest_id,),
    ).fetchone()
    return _EvaluationTraining(*row)


def _previous_evaluation(connection, workspace, inputs):
    return connection.execute(
        """SELECT candidate_digest, baseline_digest, cohort_digest, dataset_digest, accepted, report_json,
                  implementation_version, seal_id
           FROM danie_evaluation_seal WHERE workspace_id = ? AND implementation_version IN (?, ?)
           AND (cohort_digest = ? OR CASE WHEN json_valid(report_json) THEN
               json_extract(report_json, '$.holdout_digest') = ?
               OR EXISTS (
                   SELECT 1 FROM json_each(report_json, '$.holdout_tags') AS saved
                   WHERE saved.value IN (SELECT value FROM json_each(?))
               ) END)
           ORDER BY (cohort_digest = ?) DESC, (implementation_version = ?) DESC, created_at_ms, seal_id LIMIT 1""",
        (workspace, _EVALUATOR, _EVALUATION_CLAIM, inputs.cohort_digest, inputs.holdout_digest,
         json_bytes(inputs.offered_tags).decode("ascii"), inputs.cohort_digest, _EVALUATOR),
    ).fetchone()


def _evaluation_retry(prior, context, training_manifest_id):
    candidate, baseline, cohort, dataset, accepted, payload, version, seal_id = prior
    if version != _EVALUATOR or sha256(payload.encode("ascii")).hexdigest() != seal_id:
        raise DanieRuntimeError("evaluation_cohort_already_used")
    previous = json.loads(payload)
    if (
        (candidate, baseline, cohort, dataset) != (
            context["candidate_digest"], context["baseline_digest"], context["cohort_digest"], context["dataset_digest"],
        )
        or previous.get("active_revision") != context["active_revision"]
        or previous.get("baseline_reference_digest") != context["baseline_reference_digest"]
        or previous.get("baseline_cutoff_ms", context["baseline_cutoff_ms"]) != context["baseline_cutoff_ms"]
        or previous.get("baseline_witness_digest", context["baseline_witness_digest"]) != context["baseline_witness_digest"]
        or previous.get("training_manifest_id") != training_manifest_id
        or previous.get("accepted") is not (accepted == 1)
    ):
        raise DanieRuntimeError("evaluation_cohort_already_used")
    if accepted != 1:
        raise DanieRuntimeError("candidate_evaluation_rejected")
    return candidate


def _record_evaluation(connection, report, now_ms, version):
    payload = json_bytes(report).decode("ascii")
    seal_id = sha256(payload.encode("ascii")).hexdigest()
    connection.execute(
        """INSERT INTO danie_evaluation_seal (
               seal_id, workspace_id, candidate_digest, baseline_digest, dataset_digest, cohort_digest,
               feature_contract, implementation_version, policy_revision, accepted, report_json, created_at_ms
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (seal_id, report["workspace_id"], report["candidate_digest"], report["baseline_digest"],
         report["dataset_digest"], report["cohort_digest"], CONTRACT_ID, version, FIXTURE_POLICY_NAME,
         int(report["accepted"]), payload, now_ms),
    )
    return seal_id, payload


def _validate_cohort(bundle, baseline, cohort, now_ms):
    training = {row.evidence_id for row in bundle.observations}
    validation, heldout = cohort.validation, cohort.heldout
    if not 30 <= len(validation) <= 256 or not 10 <= len(heldout) <= 256 or not training:
        raise DanieRuntimeError("invalid_evaluation_cohort")
    rows = validation + heldout
    if any(type(row) is not CounterObservation or not _digest(row.evidence_id)
           or label not in ("benign", "event") for row, label in rows):
        raise DanieRuntimeError("invalid_evaluation_cohort")
    cohort_ids = {row.evidence_id for row, _ in rows}
    baseline_ids = set(_baseline_evidence(baseline))
    if len(cohort_ids) != len(rows) or (training | baseline_ids) & cohort_ids:
        raise DanieRuntimeError("evaluation_cohort_overlap")
    cutoff = min(row.interval_start_ms for row, _ in validation)
    if not (
        max(row.available_at_ms for row in bundle.observations) < cutoff
        and max(row.available_at_ms for row, _ in validation) < min(row.interval_start_ms for row, _ in heldout)
        and max(row.available_at_ms for row, _ in heldout) <= now_ms
    ) or {label for _, label in heldout} != {"benign", "event"}:
        raise DanieRuntimeError("invalid_evaluation_cohort")
    dataset = [{"input": _row_digest(row), "label": label} for row, label in rows]
    heldout_ids = sorted(row.evidence_id for row, _ in heldout)
    return _EvaluationInputs(
        cutoff, sha256(json_bytes(sorted(cohort_ids))).hexdigest(), sha256(json_bytes(heldout_ids)).hexdigest(),
        _evidence_tags(heldout_ids), _evidence_tags(sorted(training | baseline_ids | cohort_ids)),
        sha256(json_bytes(dataset)).hexdigest(),
    )


def _evidence_tags(evidence_ids):
    # 128-bit comparison tags fit all 256 holdout IDs in the frozen seal row limit.
    return [urlsafe_b64encode(sha256(value.encode("ascii")).digest()[:16]).decode("ascii").rstrip("=")
            for value in evidence_ids]


def _baseline_witness_digest(connection, reference, active_bundle, cutoff_ms):
    if any(reference.snapshot(context, cutoff_ms - 1).evidence_ids != reference.evidence_ids(context)
           for context in reference.contexts()):
        return None
    if active_bundle is not None:
        return active_bundle.digest
    # Dynamic D includes legacy approvals. Evaluation requires a post-commit witness for each used row.
    evidence_ids = list(_baseline_evidence(reference))
    witnessed = connection.execute(
        """SELECT a.evidence_id, a.approval_id, a.approval_started_at_ms, a.commit_observed_at_ms,
                  a.commit_observed_monotonic_ns, e.available_at_ms, b.canonical_json
           FROM json_each(?) AS baseline
           JOIN danie_reference_approval AS a ON a.evidence_id = baseline.value
           JOIN danie_evidence AS e ON e.commit_evidence_id = a.evidence_id
           JOIN danie_behaviour_sample AS b ON b.evidence_id = a.evidence_id
               AND b.workspace_id = e.workspace_id AND b.endpoint_id = e.endpoint_id
               AND b.credential_revision = e.credential_revision AND b.scope_revision = e.policy_revision
               AND b.source_contract = ?
           WHERE e.available_at_ms <= a.approval_started_at_ms AND a.commit_observed_at_ms < ?
           ORDER BY a.evidence_id""",
        (json_bytes(evidence_ids).decode("ascii"), CONTRACT_ID, cutoff_ms),
    ).fetchall()
    return sha256(json_bytes(witnessed)).hexdigest() if len(witnessed) == len(evidence_ids) else None


def _evaluate(bundle, baseline, candidate, cohort, checkpoint):
    validation, heldout = cohort.validation, cohort.heldout
    rows = validation + heldout
    outcomes = {}
    for name, reference in (("baseline", baseline), ("candidate", candidate)):
        evaluated = []
        for row, label in rows:
            checkpoint()
            evaluated.append((evaluate(row, reference)[0], label))
        test = evaluated[len(validation):]
        outcomes[name] = {
            "validation_eligible": sum(decision.eligible for decision, _ in evaluated[:len(validation)]),
            "heldout_eligible": sum(decision.eligible for decision, _ in test),
            "false_alerts": sum(decision.above_threshold is True and label == "benign" for decision, label in test),
            "event_hits": sum(decision.above_threshold is True and label == "event" for decision, label in test),
        }
    former, latter = outcomes["baseline"], outcomes["candidate"]
    return {
        "evaluator": _EVALUATOR, "candidate_digest": bundle.digest,
        "outcomes": outcomes, "calibration_claim": "lab_only", "accepted": (
            all(metrics["validation_eligible"] * 10 >= len(validation) * 9
                and metrics["heldout_eligible"] * 10 >= len(heldout) * 9 for metrics in outcomes.values())
            and latter["false_alerts"] <= former["false_alerts"] and latter["event_hits"] >= former["event_hits"]
        ),
    }


def _baseline_evidence(reference):
    return (evidence_id for context in reference.contexts() for evidence_id in reference.evidence_ids(context))


def _row_digest(observation):
    """Hash the exact input fields, including integer counters and source bounds."""
    return sha256(json_bytes(asdict(observation))).hexdigest()


def _reference_digest(reference):
    vectors = [reference.snapshot(context, MAX_TIMESTAMP_MS).values for context in reference.contexts()]
    return sha256(json_bytes({
        "evidence": reference.state_token(), "config": asdict(reference.config), "vectors": vectors,
    })).hexdigest()


def _require_seal(connection, runtime, active, revision, target, active_bundle, now_ms, *, expected_seal=None):
    workspace = runtime.principal.workspace_id
    baseline_reference = (
        memory_from_bundle(active_bundle) if active_bundle
        else load_reference(connection, workspace, MemoryConfig())
    )
    reference_digest = _reference_digest(baseline_reference)
    rows = connection.execute(
        """SELECT seal_id, report_json FROM danie_evaluation_seal
           WHERE workspace_id = ? AND candidate_digest = ? AND baseline_digest = ? AND accepted = 1
             AND feature_contract = ? AND implementation_version = ? AND policy_revision = ?
             AND (? IS NULL OR seal_id = ?)
           ORDER BY created_at_ms DESC, seal_id""",
        (workspace, target, active, CONTRACT_ID, _EVALUATOR, FIXTURE_POLICY_NAME, expected_seal, expected_seal),
    )
    for seal, payload in rows:
        if sha256(payload.encode("ascii")).hexdigest() != seal:
            continue
        report = json.loads(payload)
        cutoff_ms = report.get("baseline_cutoff_ms")
        if type(cutoff_ms) is not int or not 0 < cutoff_ms <= now_ms:
            continue
        witness_digest = _baseline_witness_digest(connection, baseline_reference, active_bundle, cutoff_ms)
        if (
            report.get("active_revision") == revision and report.get("baseline_digest") == active
            and report.get("baseline_reference_digest") == reference_digest
            and report.get("candidate_digest") == target and report.get("workspace_id") == workspace
            and report.get("accepted") is True and report.get("evaluator") == _EVALUATOR
            and witness_digest is not None and report.get("baseline_witness_digest", witness_digest) == witness_digest
        ):
            manifest = report.get("training_manifest_id")
            if manifest is not None:
                _require_candidate(connection, runtime, manifest, now_ms, target)
            return seal
    raise DanieRuntimeError("stale_model_evaluation")


def _prior_bundle(connection, workspace, active):
    baseline = contract_sha256()
    if active == baseline:
        raise DanieRuntimeError("nothing_to_restore")
    activations = connection.execute(
        "SELECT generation, digest FROM danie_model_lineage WHERE workspace_id = ? ORDER BY generation", (workspace,),
    )
    # Rollback audit rows have always been append-only. Timestamps can tie or move backward.
    rollbacks = connection.execute(
        "SELECT rollback_id, from_digest, to_digest FROM danie_model_rollback WHERE workspace_id = ? ORDER BY rowid",
        (workspace,),
    )
    history = [_Activation(baseline, 0)]
    legacy_parents = {}
    tip = 0
    generation = 0
    consumed = 0
    for next_generation, digest in activations:
        # Each activation generation includes the total number of preceding rollbacks.
        preceding = next_generation - generation - 1
        if preceding < consumed:
            raise DanieRuntimeError("invalid_model_history")
        for _ in range(consumed, preceding):
            tip = _replay_rollback(next(rollbacks, None), history, legacy_parents, tip)
        consumed = preceding
        generation = next_generation
        if history[-1].digest != digest:
            legacy_parents[digest] = len(history) - 1
        history.append(_Activation(digest, tip))
        tip = len(history) - 1
    for row in rollbacks:
        tip = _replay_rollback(row, history, legacy_parents, tip)
    if history[tip].digest != active:
        raise DanieRuntimeError("invalid_model_history")
    return history[history[tip].parent].digest


def _replay_rollback(row, history, legacy_parents, tip):
    if row is None or tip == 0:
        raise DanieRuntimeError("invalid_model_history")
    rollback_id, previous, restored = row
    if rollback_id.startswith(_BRANCH_ROLLBACK_PREFIX):
        parent = history[tip].parent
    else:
        # Older commits chose the prior distinct activation in chronological order.
        parent = legacy_parents[history[tip].digest]
    if previous != history[tip].digest or restored != history[parent].digest:
        raise DanieRuntimeError("invalid_model_history")
    return parent


def _branch_rollback_id(approval_id):
    # A non-hex prefix distinguishes exact branch rollback from historical SHA-256 IDs.
    return _BRANCH_ROLLBACK_PREFIX + sha256(approval_id.encode("ascii")).hexdigest()[2:]


def _checked_bundle(raw):
    try:
        return load_bundle(raw)
    except BundleError:
        raise DanieRuntimeError("invalid_model_artifact") from None


def _persist_artifact(connection, bundle):
    # Chunk storage keeps the frozen revision-12 row limit and includes artifacts in normal SQLite backups.
    raw = bundle.raw
    following = None
    for offset in range((len(raw) - 1) // _CHUNK_BYTES * _CHUNK_BYTES, -1, -_CHUNK_BYTES):
        payload = canonical_json({
            "schema": _CHUNK, "next": following, "data": b64encode(raw[offset:offset + _CHUNK_BYTES]).decode("ascii"),
        })
        following = sha256(payload.encode("ascii")).hexdigest()
        _insert_blob(connection, following, payload)
    _insert_blob(connection, bundle.digest, canonical_json({
        "schema": _ARTIFACT, "head": following, "length": len(raw), "file_sha256": sha256(raw).hexdigest(),
    }))


def _insert_blob(connection, digest, payload):
    connection.execute(
        "INSERT INTO danie_model_bundle (digest, canonical_json) VALUES (?, ?) ON CONFLICT DO NOTHING",
        (digest, payload),
    )
    if _read_blob(connection, digest) != payload:
        raise DanieRuntimeError("model_artifact_conflict")


def _read_blob(connection, digest):
    row = connection.execute("SELECT canonical_json FROM danie_model_bundle WHERE digest = ?", (digest,)).fetchone()
    if row is None:
        raise DanieRuntimeError("model_artifact_unavailable")
    return row[0]


def _load_artifact(connection, digest):
    try:
        root = json.loads(_read_blob(connection, digest))
        if set(root) != {"schema", "head", "length", "file_sha256"} or root["schema"] != _ARTIFACT:
            raise ValueError
        length = root["length"]
        if type(length) is not int or not 1 <= length <= MAX_BUNDLE_BYTES or not _digest(root["file_sha256"]):
            raise ValueError
        raw = bytearray()
        following = root["head"]
        while len(raw) < length:
            if not _digest(following):
                raise ValueError
            payload = _read_blob(connection, following)
            if sha256(payload.encode("ascii")).hexdigest() != following:
                raise ValueError
            chunk = json.loads(payload)
            if set(chunk) != {"schema", "data", "next"} or chunk["schema"] != _CHUNK:
                raise ValueError
            data = b64decode(chunk["data"], validate=True)
            if len(data) != min(_CHUNK_BYTES, length - len(raw)):
                raise ValueError
            raw.extend(data)
            following = chunk["next"]
        if following is not None or sha256(raw).hexdigest() != root["file_sha256"]:
            raise ValueError
        bundle = _checked_bundle(bytes(raw))
        if bundle.digest != digest:
            raise ValueError
        return bundle
    except (ValueError, TypeError, Base64Error):
        raise DanieRuntimeError("invalid_model_artifact") from None


def _digest(value):
    return type(value) is str and fullmatch(r"[a-f0-9]{64}", value) is not None
