"""Choose an observational alert policy using a locked calibration partition.

[INPUT]: Pre-scored chronological windows and one profile's pinned candidate grid and budgets.
[OUTPUT]: An unqualified fixture policy with its measured exposure, or explicit abstention.
[POS]: Replays the same research decision policy for calibration and holdout without authorizing promotion.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

from collections.abc import Iterator, Sequence
from dataclasses import dataclass

from ml_engine.adaptive_network.score import FixturePolicy, PolicyCursor, advance_policy, reset_run

from .evaluation_input import LabeledWindow
from .evaluation_metrics import Outcome

_HOUR_MS = 3_600_000


@dataclass(frozen=True, slots=True)
class PolicyWindow:
    row: LabeledWindow
    score: float | None
    reason: str | None
    eligible_evidence: bool
    changed_context: bool
    separated: bool
    prediction_error: tuple[float, ...] | None = None


def fixture_policy(thresholds: dict) -> FixturePolicy:
    return FixturePolicy(alert_threshold=thresholds["alert_bps"] / 10_000,
                         clear_threshold=thresholds["clear_bps"] / 10_000)


def replay_policy(
    windows: Sequence[PolicyWindow], policy: FixturePolicy | None,
) -> Iterator[tuple[Outcome, bool]]:
    """Emit decisions and whether each scored row could evaluate the persistence rule."""
    cursors: dict[str, PolicyCursor] = {}
    for window in windows:
        row = window.row
        device = row.observation.endpoint_id
        cursor = PolicyCursor() if window.changed_context else cursors[device]
        if window.separated:
            cursor = reset_run(cursor)
        score, reason = window.score, window.reason
        if score is None or policy is None:
            if score is not None:
                score, reason = None, "calibration_unavailable"
            status, transition, cursor = "abstain", "none", reset_run(cursor)
        else:
            status, transition, cursor = advance_policy(cursor, score, policy)
        cursors[device] = cursor
        yield (
            Outcome(row, score, status == "anomaly_candidate", transition == "open",
                    reason, window.eligible_evidence, window.prediction_error),
            score is not None and policy is not None and len(cursor.recent_above) == policy.n,
        )


def _duration(row: LabeledWindow) -> int:
    return row.observation.interval_end_ms - row.observation.interval_start_ms


def calibrate_profile(
    windows: Sequence[PolicyWindow], candidates: list[dict], limits: dict,
) -> tuple[FixturePolicy | None, dict]:
    """Pick the lowest admissible alert threshold, breaking ties by highest clear threshold.

    The budget denominator includes benign time only when the profile has a full
    consecutive score history. The coverage denominator includes every labeled
    benign interval, including those with unavailable or unauthorized evidence.
    """
    benign = [window for window in windows if not window.row.label]
    total_ms = sum(_duration(window.row) for window in benign)
    decisions = 0
    evaluable_ms = 0
    for outcome, evaluable in replay_policy(windows, FixturePolicy()):
        if evaluable and not outcome.row.label:
            decisions += 1
            evaluable_ms += _duration(outcome.row)
    result = {
        "benign_windows": len(benign),
        "benign_device_ms": total_ms,
        "benign_policy_windows": decisions,
        "benign_policy_device_ms": evaluable_ms,
        "benign_policy_coverage": evaluable_ms / total_ms if total_ms else None,
        "candidates": [],
        "selected_policy": None,
    }
    if decisions < limits["min_benign_decisions"] or evaluable_ms < limits["min_benign_device_ms"]:
        return None, {**result, "state": "unavailable", "reason": "insufficient_benign_exposure"}
    if 10_000 * evaluable_ms < limits["min_benign_coverage_bps"] * total_ms:
        return None, {**result, "state": "unavailable", "reason": "insufficient_benign_coverage"}

    tested = result["candidates"]
    selected = None
    for candidate in sorted(candidates, key=lambda item: (item["alert_bps"], -item["clear_bps"])):
        false_alerts = sum(
            outcome.started_alert and not outcome.row.label
            for outcome, _ in replay_policy(windows, fixture_policy(candidate))
        )
        passed = false_alerts * _HOUR_MS * 1000 <= limits["max_false_alerts_per_benign_hour_milli"] * evaluable_ms
        tested.append({
            **candidate,
            "false_alerts": false_alerts,
            "false_alerts_per_benign_device_hour": false_alerts * _HOUR_MS / evaluable_ms,
            "within_budget": passed,
        })
        if passed and selected is None:
            selected = candidate
    if selected is None:
        return None, {**result, "state": "unavailable", "reason": "alert_budget_exceeded"}
    return fixture_policy(selected), {**result, "state": "selected", "reason": None, "selected_policy": selected}
