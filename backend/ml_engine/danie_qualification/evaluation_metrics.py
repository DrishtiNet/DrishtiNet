"""Compute held-out diagnostics for bounded, non-probabilistic scores.

[INPUT]: Labeled counter intervals with decisions, alert transitions, abstentions, and full test event starts for matched subsets.
[OUTPUT]: Window and event metrics, device/scenario cohorts, and shared macro F1 for paired diagnostics.
[POS]: Converts replay outputs into offline diagnostics without fitting thresholds.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Mapping
from dataclasses import dataclass
import statistics

from ml_engine.evaluation_metrics import _ranking_metrics

from .evaluation_input import LabeledWindow


@dataclass(frozen=True, slots=True)
class Outcome:
    row: LabeledWindow
    score: float | None
    anomalous: bool
    started_alert: bool
    reason: str | None
    eligible_evidence: bool
    prediction_error: tuple[float, ...] | None = None


def _rate(numerator: float, denominator: float) -> float | None:
    return numerator / denominator if denominator else None


def _macro_f1(tp: int, fp: int, tn: int, fn: int, abstain_event: int = 0, abstain_benign: int = 0) -> float | None:
    f1_event = _rate(2 * tp, 2 * tp + fp + fn + abstain_event)
    f1_benign = _rate(2 * tn, 2 * tn + fp + fn + abstain_benign)
    return (f1_event + f1_benign) / 2 if f1_event is not None and f1_benign is not None else None


def _diagnostics(outcomes: list[Outcome], *, event_starts: Mapping[str, int] | None = None) -> dict:
    confusion: Counter[str] = Counter()
    reasons: Counter[str] = Counter()
    rankings: list[tuple[float, int]] = []
    first_event_starts: dict[str, int] = {}
    first_event_alerts: dict[str, int] = {}
    false_alerts = duplicate_alerts = benign_ms = eligible = observed_ms = 0
    absolute_errors: list[tuple[float, ...]] = []
    for result in outcomes:
        row = result.row
        counter = row.observation
        if row.event_id is not None:
            start_ms = event_starts[row.event_id] if event_starts is not None else counter.interval_start_ms
            first_event_starts.setdefault(row.event_id, start_ms)
        if result.eligible_evidence:
            eligible += 1
            duration_ms = counter.interval_end_ms - counter.interval_start_ms
            observed_ms += duration_ms
            if not row.label:
                benign_ms += duration_ms
        if result.score is None:
            reasons[result.reason or "unavailable"] += 1
            confusion["abstain_event" if row.label else "abstain_benign"] += 1
            continue
        rankings.append((result.score, int(row.label)))
        if result.prediction_error is not None:
            absolute_errors.append(result.prediction_error)
        if row.label:
            confusion["tp" if result.anomalous else "fn"] += 1
        else:
            confusion["fp" if result.anomalous else "tn"] += 1
        if result.started_alert:
            if row.event_id is None:
                false_alerts += 1
            elif row.event_id in first_event_alerts:
                duplicate_alerts += 1
            else:
                first_event_alerts[row.event_id] = counter.available_at_ms

    tp, fp, tn, fn = (confusion[key] for key in ("tp", "fp", "tn", "fn"))
    abstain_event, abstain_benign = (confusion[key] for key in ("abstain_event", "abstain_benign"))
    positives = tp + fn
    negatives = tn + fp
    auroc = average_precision = None
    if positives and negatives:
        auroc, average_precision = _ranking_metrics(rankings, positives, negatives)
    delays = [(alert - first_event_starts[event]) / 1000 for event, alert in first_event_alerts.items()]
    benign_hours = benign_ms / 3_600_000
    return {
        "windows": {
            "count": len(outcomes),
            "confusion": {key: confusion[key] for key in ("tp", "fp", "tn", "fn", "abstain_event", "abstain_benign")},
            "precision": _rate(tp, tp + fp),
            "effective_recall_including_abstention": _rate(tp, positives + abstain_event),
            "macro_f1_including_abstention": _macro_f1(tp, fp, tn, fn, abstain_event, abstain_benign),
            "scored": len(rankings),
            "evidence_eligible": eligible,
            "evidence_eligible_seconds": observed_ms / 1000,
            "evidence_coverage": _rate(eligible, len(outcomes)),
            "abstention_rate": _rate(len(outcomes) - len(rankings), len(outcomes)),
            "abstention_reasons": dict(sorted(reasons.items())),
            "ranking": {
                "scored_event_windows": positives,
                "scored_benign_windows": negatives,
                "roc_auc": auroc,
                "pr_auc_average_precision": average_precision,
            },
        },
        "events": {
            "count": len(first_event_starts),
            "detected": len(delays),
            "missed": len(first_event_starts) - len(delays),
            "recall": _rate(len(delays), len(first_event_starts)),
            "alert_precision": _rate(len(delays), len(delays) + false_alerts + duplicate_alerts),
            "duplicate_alerts": duplicate_alerts,
            "false_alerts": false_alerts,
            "benign_device_hours": benign_hours,
            "false_alerts_per_benign_device_hour": _rate(false_alerts, benign_hours),
            "detection_delay_seconds": {
                "count": len(delays),
                "median": statistics.median(delays) if delays else None,
                "max": max(delays, default=None),
            },
        },
        "prediction": {
            "count": len(absolute_errors),
            "mean_absolute_error_by_feature": (
                [statistics.fmean(feature) for feature in zip(*absolute_errors, strict=True)]
                if absolute_errors else None
            ),
        },
    }


def report_metrics(
    outcomes: list[Outcome], known_devices: frozenset[str], *, event_starts: Mapping[str, int] | None = None,
) -> dict:
    by_device: dict[str, list[Outcome]] = defaultdict(list)
    by_scenario: dict[str, list[Outcome]] = defaultdict(list)
    by_cohort: dict[str, list[Outcome]] = defaultdict(list)
    for outcome in outcomes:
        device = outcome.row.observation.endpoint_id
        by_device[device].append(outcome)
        by_scenario[outcome.row.scenario].append(outcome)
        cohort = "later_known_devices" if device in known_devices else "heldout_devices"
        by_cohort[cohort].append(outcome)
    return {
        "overall": _diagnostics(outcomes, event_starts=event_starts),
        "by_device": {device: _diagnostics(items, event_starts=event_starts) for device, items in sorted(by_device.items())},
        "by_scenario": {scenario: _diagnostics(items, event_starts=event_starts) for scenario, items in sorted(by_scenario.items())},
        "by_cohort": {cohort: _diagnostics(items, event_starts=event_starts) for cohort, items in sorted(by_cohort.items())},
    }
