"""Decide whether an offline evaluation can go to maintainer review.

[INPUT]: Uses the L14 artifact pin, feature contract, frozen splits and caller-declared evaluation evidence and limits.
[OUTPUT]: Validates frozen acceptance limits and produces the versioned PromotionDecision.
[POS]: Checks offline evidence for the bundled CPU forecast before maintainer review.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

from collections.abc import Mapping
from operator import gt, lt
from typing import Any, Literal, TypedDict

from .artifact_integrity import BASELINE_SHA256
from .evaluation_split import (
    CHRONOLOGICAL_SPLIT_VERSION,
    SPLIT_ALGORITHM_VERSION,
    split_captures,
    split_chronologically,
    split_report_digest,
)
from .forecast_contract import make_model_contract


class PromotionDecision(TypedDict):
    schema_version: Literal[1]
    status: Literal["blocked", "eligible_for_maintainer_review"]
    reasons: list[str]


_FEATURE_SCHEMA = make_model_contract(BASELINE_SHA256, topology_available=False)["feature_schema"]
_REQUIRED_STEPS = range(1, 6)
_STEP_LIMITS = (
    ("auroc", "min_auroc", lt),
    ("average_precision", "min_average_precision", lt),
    ("brier_score", "max_brier_score", gt),
    ("expected_calibration_error", "max_expected_calibration_error", gt),
)


def _mapping(value: object) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _nonblank(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _unit_interval(value: Any) -> bool:
    return type(value) in (int, float) and 0 <= value <= 1


def _positive_integer(value: Any) -> bool:
    return type(value) is int and value > 0


def _wall_seconds(value: Any) -> bool:
    return type(value) in (int, float) and 0 < value < float("inf")


def _cpu_seconds(value: Any) -> bool:
    return type(value) in (int, float) and 0 <= value < float("inf")


_RESOURCE_LIMITS = (
    ("wall_seconds", "max_wall_seconds", _wall_seconds),
    ("cpu_seconds", "max_cpu_seconds", _cpu_seconds),
    ("peak_rss_bytes", "max_peak_rss_bytes", _positive_integer),
)
_THRESHOLD_KEYS = (
    {"declaration_ref"}
    | {limit for _, limit, _ in _STEP_LIMITS}
    | {limit for _, limit, _ in _RESOURCE_LIMITS}
)


def _split_reasons(value: object, *, chronological: bool = False) -> list[str]:
    report = _mapping(value)
    partitions = {"development": set(), "calibration": set(), "holdout": set()}
    seen_captures: dict[str, str] = {}
    assignments = report.get("assignments")
    valid = (
        report.get("algorithm_version") == (CHRONOLOGICAL_SPLIT_VERSION if chronological else SPLIT_ALGORITHM_VERSION)
        and type(report.get("seed")) is int
        and isinstance(assignments, list)
    )
    capture_overlap = False
    for item in assignments if isinstance(assignments, list) else ():
        row = _mapping(item)
        capture, group, split = (row.get(key) for key in ("capture_id", "leakage_group_id", "split"))
        if not (_nonblank(capture) and _nonblank(group) and isinstance(split, str) and split in partitions):
            valid = False
            continue
        if capture in seen_captures:
            valid = False
            capture_overlap |= {seen_captures[capture], split} == {"holdout", "calibration"}
        else:
            seen_captures[capture] = split
        partitions[split].add(group)

    if valid:
        try:
            if chronological:
                expected = split_chronologically(
                    ((row["capture_id"], row["leakage_group_id"], row["first_observed_ms"], row["last_available_ms"])
                     for row in assignments), report["seed"], report.get("chronology"),
                )
            else:
                expected = split_captures(
                    ((row["capture_id"], row["leakage_group_id"]) for row in assignments), report["seed"],
                )
            valid = expected == report
        except (KeyError, ValueError):
            valid = False

    reasons = []
    if not valid:
        reasons.append("split_report_invalid_or_missing")
    if not partitions["holdout"]:
        reasons.append("holdout_missing")
    if not partitions["calibration"]:
        reasons.append("calibration_partition_missing")
    if capture_overlap or partitions["holdout"] & partitions["calibration"]:
        reasons.append("holdout_calibration_overlap")
    if partitions["development"] & (partitions["holdout"] | partitions["calibration"]):
        reasons.append("development_partition_overlap")
    return reasons


def _ranking_usable(metrics: Mapping[str, Any]) -> bool:
    count = metrics.get("count")
    positives = metrics.get("positives")
    return (
        metrics.get("status") == "ok"
        and _positive_integer(count)
        and _positive_integer(positives)
        and positives < count
        and _unit_interval(metrics.get("auroc"))
        and _unit_interval(metrics.get("average_precision"))
    )


def acceptance_thresholds_valid(value: object) -> bool:
    thresholds = _mapping(value)
    return (
        thresholds.keys() == _THRESHOLD_KEYS
        and _nonblank(thresholds.get("declaration_ref"))
        and all(_unit_interval(thresholds[limit]) for _, limit, _ in _STEP_LIMITS)
        and all(validate(thresholds[limit]) for _, limit, validate in _RESOURCE_LIMITS)
    )


def evaluate_promotion(
    record: Mapping[str, object],
    *,
    acceptance_thresholds: Mapping[str, object] | None = None,
) -> PromotionDecision:
    """Return a version-1 status and stable, ordered reason codes.

    The JSON record has schema_version 1, artifact_sha256, feature_schema,
    dataset_rights {approved, evidence_ref} and training_overlap_review
    {overlap_found, evidence_ref}. References identify documented rights
    covering the datasets and a training overlap review for this evaluation.
    Require runtime "packaged_cpu" and packaged_qualification {approved,
    evidence_ref} for the independent release checks outside this evaluator.
    Version 1 uses the seeded SplitReport from split_captures. Version 2
    requires the chronological split and an explicit review of its timing
    evidence and sealed split digest in addition to the other review records.

    The steps object is keyed by the strings "1" through "5". Each step
    contains calibrated, baseline and ablation reports from
    compute_step_metrics on the same holdout labels. Calibrated scores come
    from a fit on the calibration partition. calibration_evidence_ref
    identifies that fit and its provenance. The comparison reports use
    development prevalence and last-window ablation, respectively.

    The resources object contains hardware, batch_size, wall_seconds,
    cpu_seconds and peak_rss_bytes for the evaluated CPU path.
    acceptance_thresholds comes from the caller's frozen pre-holdout
    declaration. Supply declaration_ref, min_auroc, min_average_precision,
    max_brier_score, max_expected_calibration_error, max_wall_seconds,
    max_cpu_seconds and max_peak_rss_bytes. Quality limits are inclusive
    and apply to each step. Resource limits are inclusive and in the same
    units as the measurements.

    An empty reasons list means the record is eligible for maintainer review.
    The maintainer verifies the evidence references and declaration timing.
    """
    reasons: list[str] = []
    record = _mapping(record)
    version = record.get("schema_version")
    if type(version) is not int or version not in (1, 2):
        return {
            "schema_version": 1,
            "status": "blocked",
            "reasons": ["evaluation_record_version_unsupported"],
        }

    if record.get("artifact_sha256") != BASELINE_SHA256:
        reasons.append("checkpoint_mismatch")
    if record.get("feature_schema") != _FEATURE_SCHEMA:
        reasons.append("feature_schema_mismatch")

    rights = _mapping(record.get("dataset_rights"))
    if rights.get("approved") is not True or not _nonblank(rights.get("evidence_ref")):
        reasons.append("dataset_rights_unconfirmed")
    overlap = _mapping(record.get("training_overlap_review"))
    if not _nonblank(overlap.get("evidence_ref")) or overlap.get("overlap_found") is not False:
        reasons.append("training_overlap_not_cleared")
    qualification = _mapping(record.get("packaged_qualification"))
    if (
        record.get("runtime") != "packaged_cpu"
        or qualification.get("approved") is not True
        or not _nonblank(qualification.get("evidence_ref"))
    ):
        reasons.append("packaged_qualification_unconfirmed")
    split = _mapping(record.get("split"))
    chronological = version == 2
    split_reasons = _split_reasons(split, chronological=chronological)
    reasons.extend(split_reasons)
    if chronological:
        review = _mapping(record.get("chronology_review"))
        if (review.get("approved") is not True or not _nonblank(review.get("evidence_ref")) or split_reasons
                or record.get("split_sha256") != split_report_digest(dict(split))
                or review.get("split_sha256") != record.get("split_sha256")):
            reasons.append("chronology_review_unconfirmed")
    assignments = split.get("assignments")
    holdout_count = sum(
        _mapping(row).get("split") == "holdout"
        for row in (assignments if isinstance(assignments, list) else ())
    )
    calibration_count = sum(
        _mapping(row).get("split") == "calibration"
        for row in (assignments if isinstance(assignments, list) else ())
    )

    thresholds = _mapping(acceptance_thresholds)
    thresholds_valid = acceptance_thresholds_valid(thresholds)
    if not thresholds_valid:
        if acceptance_thresholds is None or (isinstance(acceptance_thresholds, Mapping) and not thresholds):
            reasons.append("acceptance_thresholds_missing")
        else:
            reasons.append("acceptance_thresholds_invalid")

    steps = _mapping(record.get("steps"))
    for index in _REQUIRED_STEPS:
        step = _mapping(steps.get(str(index)))
        calibrated = _mapping(step.get("calibrated"))
        discrimination_usable = _ranking_usable(calibrated)
        if not holdout_count or calibrated.get("count") != holdout_count:
            reasons.append(f"step_{index}_holdout_coverage_incomplete")
        calibration_usable = (
            _nonblank(step.get("calibration_evidence_ref"))
            and calibration_count > 0
            and step.get("calibration_scored_count") == calibration_count
            and _unit_interval(calibrated.get("brier_score"))
            and _unit_interval(calibrated.get("expected_calibration_error"))
        )
        if not discrimination_usable:
            reasons.append(f"step_{index}_discrimination_unusable")
        if not calibration_usable:
            reasons.append(f"step_{index}_calibration_unusable")
        for name in ("baseline", "ablation"):
            comparison = _mapping(step.get(name))
            if not _ranking_usable(comparison) or any(
                comparison[key] != calibrated.get(key) for key in ("count", "positives")
            ):
                reasons.append(f"step_{index}_{name}_comparison_unusable")
        if thresholds_valid and discrimination_usable and calibration_usable:
            for metric, limit, fails in _STEP_LIMITS:
                if fails(calibrated[metric], thresholds[limit]):
                    reasons.append(f"step_{index}_{limit}_unmet")

    resources = _mapping(record.get("resources"))
    if not _nonblank(resources.get("hardware")) or not _positive_integer(resources.get("batch_size")):
        reasons.append("resource_measurement_context_missing")
    for metric, limit, validate in _RESOURCE_LIMITS:
        measurement = resources.get(metric)
        if not validate(measurement):
            reasons.append(f"resource_{metric}_unusable")
        elif thresholds_valid and measurement > thresholds[limit]:
            reasons.append(f"{limit}_unmet")

    return {
        "schema_version": 1,
        "status": "blocked" if reasons else "eligible_for_maintainer_review",
        "reasons": reasons,
    }
