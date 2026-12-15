"""Estimate paired metric differences on the synthetic aligned-flow cohort.

[INPUT]: Replayed outcomes for the same eligible counter windows and frozen policies.
[OUTPUT]: Device-grouped paired intervals and explicit support limits for each metric.
[POS]: A bounded synthetic diagnostic. These intervals do not qualify model performance.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

from collections import Counter, defaultdict
from hashlib import sha256
from struct import unpack
from typing import NamedTuple

from .evaluation_input import EvaluationError
from .evaluation_metrics import Outcome, _diagnostics, _macro_f1

_BASELINE = "D"
_SEED = 20261203
_RESAMPLES = 512
_MIN_DEVICES = 5
_MIN_SUPPORT_DEVICES = 2
_MIN_DEFINED = 461
_METRICS = ("window_macro_f1", "event_recall", "false_alerts_per_benign_device_hour")


class _Totals(NamedTuple):
    tp: int
    fp: int
    tn: int
    fn: int
    events: int
    detected: int
    false_alerts: int
    benign_ms: int

    def metrics(self) -> dict[str, float | None]:
        return {
            "window_macro_f1": _macro_f1(self.tp, self.fp, self.tn, self.fn)
            if self.tp + self.fn and self.tn + self.fp else None,
            "event_recall": self.detected / self.events if self.events else None,
            "false_alerts_per_benign_device_hour": self.false_alerts * 3_600_000 / self.benign_ms
            if self.benign_ms else None,
        }


def _totals(outcomes: list[Outcome]) -> _Totals:
    diagnostics = _diagnostics(outcomes)
    confusion = diagnostics["windows"]["confusion"]
    events = diagnostics["events"]
    benign_ms = sum(
        outcome.row.observation.interval_end_ms - outcome.row.observation.interval_start_ms
        for outcome in outcomes if not outcome.row.label
    )
    return _Totals(confusion["tp"], confusion["fp"], confusion["tn"], confusion["fn"],
                   events["count"], events["detected"], events["false_alerts"], benign_ms)


def _weighted_metrics(totals: list[_Totals], weights: list[int]) -> dict[str, float | None]:
    combined = _Totals(*(sum(value * weight for value, weight in zip(values, weights, strict=True))
                         for values in zip(*totals, strict=True)))
    return combined.metrics()


def _summarize(point: float | None, values: list[float], reason: str | None) -> dict:
    if reason is None and len(values) < _MIN_DEFINED:
        reason = "insufficient_defined_resamples"
    interval = None
    if reason is None:
        values.sort()
        # Nearest ranks at 2.5% and 97.5%.
        interval = [values[(len(values) * percent + 999) // 1000 - 1] for percent in (25, 975)]
    return {"estimate": point, "interval": interval, "defined_resamples": len(values), "reason": reason}


def _draw_index(replicate: int, slot: int, size: int) -> int:
    block = sha256(f"{_SEED}:{replicate}:{slot}".encode("ascii")).digest()
    domain = 1 << 32
    limit = domain - domain % size
    for value in unpack(">8I", block):
        if value < limit:
            return value % size
    raise EvaluationError("paired_uncertainty_draw_exhausted")


def paired_uncertainty(
    outcomes: dict[str, list[Outcome]], eligible_devices: set[str], *, policies_available: bool,
) -> dict:
    """Compare every complete profile with D using the same whole-device draws."""
    devices = sorted(eligible_devices)
    result = {
        "protocol": "device_cluster_percentile_v1",
        "evidence_scope": "synthetic_matched_cohort",
        "baseline": _BASELINE,
        "seed": _SEED,
        "sampling_unit": "endpoint_id",
        "confidence_level_bps": 9500,
        "resamples": _RESAMPLES,
        "min_eligible_devices": _MIN_DEVICES,
        "min_support_devices": _MIN_SUPPORT_DEVICES,
        "min_defined_resamples": _MIN_DEFINED,
        "eligible_device_count": len(devices),
        "resampling_sha256": None,
        "metric_support_devices": None,
        "comparisons": {},
    }
    if not policies_available:
        return {**result, "state": "unavailable", "reason": "missing_profile_policy"}
    if len(devices) < _MIN_DEVICES:
        return {**result, "state": "unavailable", "reason": "insufficient_eligible_devices"}

    reference_ids = tuple(row.row.observation.evidence_id for row in outcomes[_BASELINE])
    groups = {}
    for method, rows in outcomes.items():
        if tuple(row.row.observation.evidence_id for row in rows) != reference_ids:
            raise EvaluationError("paired_uncertainty_mismatched_cohort")
        by_device = defaultdict(list)
        for row in rows:
            by_device[row.row.observation.endpoint_id].append(row)
        groups[method] = [_totals(by_device[device]) for device in devices]

    event_devices = sum(group.events > 0 for group in groups[_BASELINE])
    benign_devices = sum(group.benign_ms > 0 for group in groups[_BASELINE])
    reason_event = "insufficient_event_devices" if event_devices < _MIN_SUPPORT_DEVICES else None
    reason_benign = "insufficient_benign_devices" if benign_devices < _MIN_SUPPORT_DEVICES else None
    reasons = dict(zip(_METRICS, (reason_event or reason_benign, reason_event, reason_benign), strict=True))
    points = {method: _weighted_metrics(totals, [1] * len(devices)) for method, totals in groups.items()}
    samples: dict[str, dict[str, list[float]]] = {
        method: {metric: [] for metric in _METRICS} for method in groups if method != _BASELINE
    }
    schedule = sha256()
    for replicate in range(_RESAMPLES):
        draw = [_draw_index(replicate, slot, len(devices)) for slot in range(len(devices))]
        schedule.update(bytes(draw))
        count = Counter(draw)
        weights = [count[index] for index in range(len(devices))]
        baseline = _weighted_metrics(groups[_BASELINE], weights)
        for method, metrics in samples.items():
            scored = _weighted_metrics(groups[method], weights)
            for metric in _METRICS:
                left, right = scored[metric], baseline[metric]
                if reasons[metric] is None and left is not None and right is not None:
                    metrics[metric].append(left - right)

    comparisons = {}
    for method, metrics in samples.items():
        comparisons[method] = {}
        for metric, values in metrics.items():
            left, right = points[method][metric], points[_BASELINE][metric]
            difference = left - right if left is not None and right is not None else None
            comparisons[method][metric] = _summarize(difference, values, reasons[metric])
    available = any(metric["interval"] is not None for fields in comparisons.values() for metric in fields.values())
    return {
        **result,
        "state": "available" if available else "unavailable",
        "reason": None if available else "no_supported_metric",
        "metric_support_devices": {"event": event_devices, "benign": benign_devices},
        "resampling_sha256": schedule.hexdigest(),
        "comparisons": comparisons,
    }
