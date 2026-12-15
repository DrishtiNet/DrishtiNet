"""Independent acceptance gate for one candidate artifact.

[INPUT]: Candidate bytes, disjoint cohort ids, fixture false-alert counts, and resource counters.
[OUTPUT]: A report bound to the candidate digest. Acceptance does not promote.
[POS]: DN-R03. Thresholds are module constants. The caller cannot supply an alert threshold.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

from .canonical import CanonicalError, canonical_bytes, load_object, sha256_hex
from .drift import SCHEMA

MIN_VALIDATION = 30
MIN_COVERAGE = 0.8
MAX_CPU_MS = 1000
MAX_MEMORY_BYTES = 64 * 1024 * 1024


class GateError(ValueError):
    """A gate failure before a report can be sealed. The message is a stable code."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


class Seal:
    """Remembers the first candidate scored against a test-id set."""

    def __init__(self) -> None:
        self._reports: dict[str, tuple[str, dict[str, object]]] = {}

    @staticmethod
    def key(test_ids: list[str]) -> str:
        return sha256_hex(("\n".join(sorted(test_ids))).encode("utf-8"))

    def lookup(self, test_ids: list[str]) -> tuple[str, dict[str, object]] | None:
        return self._reports.get(self.key(test_ids))

    def store(self, test_ids: list[str], digest: str, report: dict[str, object]) -> None:
        self._reports[self.key(test_ids)] = (digest, report)


def _identifier_list(values: object, code: str) -> list[str]:
    if type(values) is not list or not values:
        raise GateError(code)
    if any(type(item) is not str or not item for item in values):
        raise GateError(code)
    if len(set(values)) != len(values):
        raise GateError(code)
    return list(values)


def _overlap_reasons(train: list[str], validation: list[str], calibration: list[str], heldout: list[str]) -> list[str]:
    """Every pairwise cohort intersection is a separate failure."""
    named = {
        "train": set(train),
        "validation": set(validation),
        "calibration": set(calibration),
        "test": set(heldout),
    }
    reasons: list[str] = []
    if named["validation"] & named["train"] or named["test"] & named["train"]:
        reasons.append("contamination")
    if named["calibration"] & named["train"]:
        reasons.append("calibration_overlap")
    if named["validation"] & named["calibration"]:
        reasons.append("validation_calibration_overlap")
    if named["validation"] & named["test"]:
        reasons.append("validation_test_overlap")
    if named["calibration"] & named["test"]:
        reasons.append("calibration_test_overlap")
    return reasons


def evaluate(
    candidate: bytes,
    *,
    train_ids: list[str],
    validation_ids: list[str],
    calibration_ids: list[str],
    test_ids: list[str],
    frozen_false_alerts: int,
    candidate_false_alerts: int,
    coverage: float,
    cpu_ms: int,
    memory_bytes: int,
    seal: Seal,
) -> dict[str, object]:
    """Score a candidate once per test-id set. A later different digest is a retune."""
    try:
        body = load_object(candidate)
    except CanonicalError as error:
        raise GateError(error.code) from None
    if body.get("schema") != SCHEMA or "threshold" in body:
        raise GateError("invalid_candidate")
    digest = sha256_hex(candidate)
    train = _identifier_list(train_ids, "invalid_train")
    validation = _identifier_list(validation_ids, "invalid_validation")
    calibration = _identifier_list(calibration_ids, "invalid_calibration")
    heldout = _identifier_list(test_ids, "invalid_test")
    prior = seal.lookup(heldout)
    if prior is not None:
        if prior[0] != digest:
            raise GateError("retune")
        return prior[1]

    reasons = _overlap_reasons(train, validation, calibration, heldout)
    if len(validation) < MIN_VALIDATION:
        reasons.append("insufficient_validation")
    if type(coverage) is not float or not 0.0 <= coverage <= 1.0 or coverage < MIN_COVERAGE:
        reasons.append("low_coverage")
    if (
        type(frozen_false_alerts) is not int
        or type(candidate_false_alerts) is not int
        or frozen_false_alerts < 0
        or candidate_false_alerts < 0
    ):
        reasons.append("invalid_metric")
    elif candidate_false_alerts > frozen_false_alerts:
        reasons.append("regression")
    if type(cpu_ms) is not int or type(memory_bytes) is not int or cpu_ms < 0 or memory_bytes < 0:
        reasons.append("invalid_budget")
    elif cpu_ms > MAX_CPU_MS or memory_bytes > MAX_MEMORY_BYTES:
        reasons.append("over_budget")
    report: dict[str, object] = {
        "accepted": not reasons,
        "digest": digest,
        "reasons": sorted(reasons),
        "false_alerts": {
            "frozen": frozen_false_alerts if type(frozen_false_alerts) is int else None,
            "candidate": candidate_false_alerts if type(candidate_false_alerts) is int else None,
        },
    }
    seal.store(heldout, digest, report)
    return report


IMPLEMENTATION_VERSION = "danie-gate-v2"
_ROW_FIELDS = frozenset({
    "id", "device", "scenario", "observed_at_ms", "label", "frozen_prediction", "candidate_prediction",
})
_LABELS = frozenset({"benign", "event"})
_PREDICTIONS = frozenset({"alert", "clear", "abstain"})


def _false_alerts(by_id: dict[str, dict[str, object]], identifiers: list[str], field: str) -> int:
    return sum(
        1 for item in identifiers if by_id[item]["label"] == "benign" and by_id[item][field] == "alert"
    )


def evaluate_sealed(
    candidate: bytes,
    *,
    rows: list[dict[str, object]],
    train_ids: list[str],
    validation_ids: list[str],
    calibration_ids: list[str],
    test_ids: list[str],
    baseline_digest: str,
    feature_contract: str,
    policy_revision: str,
    workspace_id: str,
    seal: Seal,
) -> dict[str, object]:
    """Score cohorts from row labels. Caller-supplied alert counts are not an argument."""
    try:
        body = load_object(candidate)
    except CanonicalError as error:
        raise GateError(error.code) from None
    if body.get("schema") != SCHEMA or "threshold" in body:
        raise GateError("invalid_candidate")
    if type(baseline_digest) is not str or len(baseline_digest) != 64 or type(workspace_id) is not str or not workspace_id:
        raise GateError("invalid_binding")
    if type(feature_contract) is not str or not feature_contract or type(policy_revision) is not str or not policy_revision:
        raise GateError("invalid_binding")
    digest = sha256_hex(candidate)
    train = _identifier_list(train_ids, "invalid_train")
    validation = _identifier_list(validation_ids, "invalid_validation")
    calibration = _identifier_list(calibration_ids, "invalid_calibration")
    heldout = _identifier_list(test_ids, "invalid_test")
    prior = seal.lookup(heldout)
    if prior is not None:
        if prior[0] != digest:
            raise GateError("retune")
        return prior[1]
    if type(rows) is not list:
        raise GateError("invalid_rows")
    by_id: dict[str, dict[str, object]] = {}
    expected = set(train) | set(validation) | set(calibration) | set(heldout)
    for row in rows:
        if type(row) is not dict or set(row) != _ROW_FIELDS or type(row["id"]) is not str or row["id"] in by_id:
            raise GateError("invalid_rows")
        if type(row["device"]) is not str or not row["device"] or type(row["scenario"]) is not str or not row["scenario"]:
            raise GateError("missing_context")
        if type(row["observed_at_ms"]) is not int or row["observed_at_ms"] < 0:
            raise GateError("missing_context")
        if row["label"] not in _LABELS or row["frozen_prediction"] not in _PREDICTIONS or row["candidate_prediction"] not in _PREDICTIONS:
            raise GateError("invalid_rows")
        by_id[row["id"]] = row
    if set(by_id) != expected:
        raise GateError("invalid_rows")
    reasons = _overlap_reasons(train, validation, calibration, heldout)
    groups = {"train": train, "validation": validation, "calibration": calibration, "test": heldout}
    keys = tuple(groups)
    for index, left in enumerate(keys):
        for right in keys[index + 1 :]:
            left_devices = {by_id[item]["device"] for item in groups[left]}
            right_devices = {by_id[item]["device"] for item in groups[right]}
            if left_devices & right_devices:
                reasons.append("device_overlap")
            left_scenarios = {by_id[item]["scenario"] for item in groups[left]}
            right_scenarios = {by_id[item]["scenario"] for item in groups[right]}
            if left_scenarios & right_scenarios:
                reasons.append("scenario_overlap")
    spans = {
        name: (
            min(int(by_id[item]["observed_at_ms"]) for item in identifiers),
            max(int(by_id[item]["observed_at_ms"]) for item in identifiers),
        )
        for name, identifiers in groups.items()
    }
    if not (
        spans["train"][1] < spans["validation"][0]
        and spans["validation"][1] < spans["calibration"][0]
        and spans["calibration"][1] < spans["test"][0]
    ):
        reasons.append("chronological_overlap")
    if len(validation) < MIN_VALIDATION:
        reasons.append("insufficient_validation")
    frozen_alerts = _false_alerts(by_id, heldout, "frozen_prediction")
    candidate_alerts = _false_alerts(by_id, heldout, "candidate_prediction")
    if candidate_alerts > frozen_alerts:
        reasons.append("regression")
    eligible = sum(1 for item in heldout if by_id[item]["candidate_prediction"] != "abstain")
    coverage = eligible / len(heldout)
    if coverage < MIN_COVERAGE:
        reasons.append("low_coverage")
    ordered = sorted(rows, key=lambda item: str(item["id"]))
    report: dict[str, object] = {
        "accepted": not reasons,
        "digest": digest,
        "reasons": sorted(set(reasons)),
        "evaluator": "controlled",
        "caller_metrics_accepted": False,
        "implementation_version": IMPLEMENTATION_VERSION,
        "workspace_id": workspace_id,
        "baseline_digest": baseline_digest,
        "dataset_digest": sha256_hex(canonical_bytes(ordered)),
        "cohort_digest": sha256_hex(canonical_bytes({name: sorted(identifiers) for name, identifiers in groups.items()})),
        "feature_contract": feature_contract,
        "policy_revision": policy_revision,
        "false_alerts": {"frozen": frozen_alerts, "candidate": candidate_alerts},
        "resource_measurement": "not_measured",
    }
    seal.store(heldout, digest, report)
    return report
