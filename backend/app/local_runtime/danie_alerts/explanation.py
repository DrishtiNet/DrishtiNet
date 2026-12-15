"""
[INPUT]: Stored window rows or an explicit explanation request. No score is recomputed here.
[OUTPUT]: Contribution order, baseline, coverage, source kind, and a classification.
[POS]: Advisory explanation. A high score is not a verified threat, a confirmed incident, or an attack probability.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

LIMITATION = "This score is not an attack probability."


class ExplanationError(Exception):
    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class StoredWindow:
    window_seq: int
    observed_at_ms: int
    contributions: tuple[tuple[str, float], ...]
    reference_count: int
    baseline_label: str
    coverage: str
    source_kind: str


@dataclass(frozen=True, slots=True)
class Explanation:
    classification: str
    top_contributions: tuple[tuple[str, float], ...]
    baseline_label: str
    coverage: str
    source_kind: str
    observed_count: int
    reference_count: int
    window_count: int
    contribution_count: int
    limitation: str


def classify(kind: str, *, verified_indicator: bool, human_confirmed: bool) -> str:
    """Keep behavioural anomalies, verified indicators, and human confirmation apart.

    Coverage wins over an indicator flag so a missing window cannot be promoted to a threat.
    """
    if kind == "coverage_warning":
        return "coverage"
    if verified_indicator and kind == "security_anomaly":
        return "verified_threat_indicator"
    if human_confirmed and kind == "security_anomaly":
        return "confirmed_incident"
    if kind == "security_anomaly":
        return "anomaly"
    if kind == "abstain":
        return "abstain"
    return "none"


def project_explanation(
    *,
    kind: str,
    verified_indicator: bool,
    human_confirmed: bool,
    contributions: Sequence[tuple[str, float]],
    baseline_label: str,
    coverage: str,
    source_kind: str,
    observed_count: int,
    reference_count: int,
    window_count: int,
) -> Explanation:
    top = tuple(sorted(contributions, key=lambda item: (-float(item[1]), item[0])))
    return Explanation(
        classification=classify(kind, verified_indicator=verified_indicator, human_confirmed=human_confirmed),
        top_contributions=top,
        baseline_label=baseline_label,
        coverage=coverage,
        source_kind=source_kind,
        observed_count=observed_count,
        reference_count=reference_count,
        window_count=window_count,
        contribution_count=len(tuple(contributions)),
        limitation=LIMITATION,
    )


def project_stored(
    *,
    kind: str,
    verified_indicator: bool,
    human_confirmed: bool,
    decisions: Sequence[StoredWindow],
    evidence: Sequence[StoredWindow] | None = None,
) -> Explanation:
    if not decisions:
        raise ExplanationError("missing_decisions")
    latest = max(evidence or decisions, key=lambda item: (item.window_seq, item.observed_at_ms))
    return project_explanation(
        kind=kind,
        verified_indicator=verified_indicator,
        human_confirmed=human_confirmed,
        contributions=latest.contributions,
        baseline_label=latest.baseline_label,
        coverage=latest.coverage,
        source_kind=latest.source_kind,
        observed_count=len(decisions),
        reference_count=latest.reference_count,
        window_count=len({item.window_seq for item in decisions}),
    )
