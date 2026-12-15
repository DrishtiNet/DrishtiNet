"""Estimate paired differences on the chronological forecast holdout.

[INPUT]: Labeled holdout captures and reviewer-attested paired benign device-time.
[OUTPUT]: Whole-leakage-group paired intervals with explicit cohort and support limits.
[POS]: Reports offline evaluation uncertainty. It grants no model or evidence authority.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
from hashlib import sha256

from .evaluation_calibration import IsotonicCalibration, apply_isotonic
from .evaluation_metrics import compute_step_metrics
from .evaluation_multiclass import compute_multiclass_metrics
from .evaluation_split import split_report_digest
from .mitre_mapper.mapper import CLASS_NAMES

_RESAMPLES = 256
_MIN_DEFINED = 231
_MIN_GROUPS = 5
_MIN_SUPPORT_GROUPS = 2
_MAX_CAPTURES = 512
_MAX_RESAMPLED_CAPTURES = 2 * _RESAMPLES * _MAX_CAPTURES
_HOUR_MS = 3_600_000
_RANKING = ("auroc", "average_precision")
_PROBABILITY = (*_RANKING, "brier_score", "expected_calibration_error")
_CALIBRATED = "calibrated_served_minus_development_prevalence"
_RANKED = "raw_served_minus_last_window"
_CLASSES = "class_served_minus_last_window"


@dataclass(frozen=True, slots=True)
class HoldoutCapture:
    capture_id: str
    leakage_group_id: str
    binary_labels: tuple[int, ...]
    class_labels: tuple[str, ...]
    served_scores: tuple[float, ...] | None
    ablation_scores: tuple[float, ...] | None
    served_classes: tuple[str | None, ...]
    ablation_classes: tuple[str | None, ...]

    @property
    def scores_paired(self) -> bool:
        return self.served_scores is not None and self.ablation_scores is not None


def _cohort(captures: Sequence[HoldoutCapture]) -> dict:
    return {
        "captures": len(captures),
        "groups": len({capture.leakage_group_id for capture in captures}),
        "sha256": split_report_digest([(capture.leakage_group_id, capture.capture_id) for capture in captures]),
    }


def _draw_index(seed: str, replicate: int, slot: int, count: int) -> int:
    domain = 1 << 32
    limit = domain - domain % count
    for attempt in range(16):
        block = sha256(f"{seed}:{replicate}:{slot}:{attempt}".encode("ascii")).digest()
        value = int.from_bytes(block[:4], "big")
        if value < limit:
            return value % count
    raise ValueError("Paired resampling could not select a leakage group.")


def leakage_group_draws(seed: str, count: int) -> tuple[list[list[int]], str | None]:
    if count < _MIN_GROUPS:
        return [], None
    schedule = sha256()
    draws = []
    for replicate in range(_RESAMPLES):
        indices = [_draw_index(seed, replicate, slot, count) for slot in range(count)]
        schedule.update(b"".join(index.to_bytes(2, "big") for index in indices))
        draws.append(indices)
    return draws, schedule.hexdigest()


def _difference(left: dict, right: dict, metric: str) -> float | None:
    a, b = left[metric], right[metric]
    return a - b if a is not None and b is not None else None


def _differences(
    captures: Sequence[HoldoutCapture], step: int, calibrated_scores: dict[str, float] | None, prevalence: float,
) -> dict:
    paired = [row for row in captures if row.scores_paired]
    labels = [row.binary_labels[step] for row in paired]
    served = [row.served_scores[step] for row in paired]
    raw = compute_step_metrics(served, labels)
    ablation = compute_step_metrics((row.ablation_scores[step] for row in paired), labels)
    calibrated_differences = dict.fromkeys(_PROBABILITY)
    if calibrated_scores is not None:
        calibrated = compute_step_metrics((calibrated_scores[row.capture_id] for row in paired), labels)
        baseline = compute_step_metrics((prevalence for _ in labels), labels)
        calibrated_differences = {metric: _difference(calibrated, baseline, metric) for metric in _PROBABILITY}
    classes = [row.class_labels[step] for row in captures]
    full_classes = compute_multiclass_metrics(
        CLASS_NAMES, classes, (row.served_classes[step] for row in captures), benign_label="NORMAL",
    )
    last_classes = compute_multiclass_metrics(
        CLASS_NAMES, classes, (row.ablation_classes[step] for row in captures), benign_label="NORMAL",
    )
    return {
        _CALIBRATED: calibrated_differences,
        _RANKED: {metric: _difference(raw, ablation, metric) for metric in _RANKING},
        _CLASSES: {
            "macro_f1": _difference(full_classes, last_classes, "macro_f1") if len(set(classes)) >= 2 else None,
            "benign_capture_false_alert_rate": _difference(full_classes, last_classes, "benign_false_alert_rate"),
        },
    }


def _interval(point: float | None, samples: list[float], reason: str | None) -> dict:
    interval = None
    if reason is None and len(samples) < _MIN_DEFINED:
        reason = "insufficient_defined_resamples"
    if reason is None:
        samples.sort()
        # Nearest ranks at 2.5% and 97.5%.
        interval = [samples[(len(samples) * percent + 999) // 1000 - 1] for percent in (25, 975)]
    return {"estimate": point, "interval": interval, "defined_resamples": len(samples), "reason": reason}


def paired_device_hour_interval(
    exposure: Sequence[tuple[int, int]], draws: Sequence[Sequence[int]], draw_sha256: str | None,
    *, estimate: float | None, cohort_sha256: str | None, reason: str | None,
) -> dict:
    """Draw matched alert differences and duration from the same attested leakage groups."""
    support = sum(duration > 0 for duration, _ in exposure)
    if reason is None and support < _MIN_GROUPS:
        reason = "insufficient_paired_device_groups"
    samples = []
    if reason is None:
        for draw in draws:
            duration = net_alerts = 0
            for group in draw:
                group_duration, group_alerts = exposure[group]
                duration += group_duration
                net_alerts += group_alerts
            if duration:
                samples.append(net_alerts * _HOUR_MS / duration)
    result = _interval(estimate, samples, reason)
    return {
        "protocol": "forecast_paired_benign_device_hour_percentile_v1",
        "sampling_unit": "leakage_group_id", "confidence_level_bps": 9500, "resamples": _RESAMPLES,
        "min_groups": _MIN_GROUPS, "min_defined_resamples": _MIN_DEFINED,
        "attested_groups": len(exposure), "eligible_groups": support,
        "resampling_sha256": draw_sha256, "cohort_sha256": cohort_sha256,
        "state": "available" if result["interval"] is not None else "unavailable", **result,
    }


def paired_uncertainty(
    captures: Sequence[HoldoutCapture], steps: dict, prevalence: dict[int, float], *, seed: str,
) -> dict:
    """Resample leakage groups once for every step and comparator in the frozen split."""
    result = {
        "protocol": "forecast_leakage_group_percentile_v1", "sampling_unit": "leakage_group_id",
        "seed_sha256": seed, "confidence_level_bps": 9500, "resamples": _RESAMPLES,
        "min_groups": _MIN_GROUPS, "min_label_support_groups": _MIN_SUPPORT_GROUPS,
        "min_defined_resamples": _MIN_DEFINED, "max_captures": _MAX_CAPTURES,
        "max_resampled_captures": _MAX_RESAMPLED_CAPTURES,
        "device_hour_false_alert_rate": {"state": "unavailable", "reason": "verified_device_exposure_unavailable"},
    }
    if len(captures) > _MAX_CAPTURES:
        skipped = {**result, "state": "unavailable", "reason": "capture_work_limit_exceeded",
                   "labeled_captures": len(captures), "comparisons": {}}
        return dict.fromkeys(steps, skipped)

    ordered = sorted(captures, key=lambda row: (row.leakage_group_id, row.capture_id))
    paired = [row for row in ordered if row.scores_paired]
    groups: dict[str, list[HoldoutCapture]] = defaultdict(list)
    for row in ordered:
        groups[row.leakage_group_id].append(row)
    clusters = list(groups.values())
    draws, draw_sha256 = leakage_group_draws(seed, len(clusters))
    if sum(len(clusters[index]) for draw in draws for index in draw) > _MAX_RESAMPLED_CAPTURES:
        skipped = {**result, "state": "unavailable", "reason": "resample_work_limit_exceeded",
                   "labeled_cohort": _cohort(ordered), "paired_score_cohort": _cohort(paired), "comparisons": {}}
        return dict.fromkeys(steps, skipped)
    shared = {**result, "resampling_sha256": draw_sha256,
              "labeled_cohort": _cohort(ordered), "paired_score_cohort": _cohort(paired)}

    reports = {}
    for model_step, metrics in steps.items():
        index = int(model_step) - 1
        mapping: IsotonicCalibration | None = metrics["calibration_mapping"]
        calibrated = {
            row.capture_id: apply_isotonic(mapping, row.served_scores[index]) for row in paired
        } if mapping is not None else None
        binary_groups: dict[int, set[str]] = defaultdict(set)
        class_groups: dict[str, set[str]] = defaultdict(set)
        for row in paired:
            binary_groups[row.binary_labels[index]].add(row.leakage_group_id)
        for row in ordered:
            class_groups[row.class_labels[index]].add(row.leakage_group_id)
        binary_support = {label: len(groups) for label, groups in binary_groups.items()}
        class_support = {label: len(groups) for label, groups in class_groups.items()}
        binary_reason = None
        if shared["paired_score_cohort"]["groups"] < _MIN_GROUPS:
            binary_reason = "insufficient_paired_score_groups"
        elif any(binary_support.get(label, 0) < _MIN_SUPPORT_GROUPS for label in (0, 1)):
            binary_reason = "insufficient_binary_label_support"
        class_reason = None if draws else "insufficient_labeled_groups"
        supported_classes = sum(count >= _MIN_SUPPORT_GROUPS for count in class_support.values())
        reasons = {
            _CALIBRATED: dict.fromkeys(_PROBABILITY, "calibration_unavailable" if mapping is None else binary_reason),
            _RANKED: dict.fromkeys(_RANKING, binary_reason),
            _CLASSES: {
                "macro_f1": class_reason or ("insufficient_class_support" if supported_classes < 2 else None),
                "benign_capture_false_alert_rate": class_reason or (
                    "insufficient_benign_support" if class_support.get("NORMAL", 0) < _MIN_SUPPORT_GROUPS else None
                ),
            },
        }
        points = _differences(ordered, index, calibrated, prevalence[index + 1])
        samples = {name: {metric: [] for metric in keys} for name, keys in reasons.items()}
        supported = [(name, metric) for name, keys in reasons.items()
                     for metric, reason in keys.items() if reason is None]
        if supported:
            for indices in draws:
                draw = [row for group in indices for row in clusters[group]]
                values = _differences(draw, index, calibrated, prevalence[index + 1])
                for name, metric in supported:
                    value = values[name][metric]
                    if value is not None:
                        samples[name][metric].append(value)
        comparisons = {
            name: {
                metric: _interval(points[name][metric], values, reasons[name][metric]) for metric, values in rows.items()
            }
            for name, rows in samples.items()
        }
        available = any(report["interval"] is not None for rows in comparisons.values() for report in rows.values())
        reports[model_step] = {
            **shared, "state": "available" if available else "unavailable",
            "reason": None if available else "no_supported_metric",
            "binary_label_support_groups": {
                "benign": binary_support.get(0, 0), "non_normal": binary_support.get(1, 0),
            },
            "class_label_support_groups": dict(sorted(class_support.items())), "comparisons": comparisons,
        }
    return reports
