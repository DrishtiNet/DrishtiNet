"""
[INPUT]: Uses scoped L17 snapshot counts, omission flags, and coverage projected by the engine.
[OUTPUT]: Defines LocalSummaryEvidence and LocalSummary for project_local_summary.
[POS]: Supplies local evidence wording and a manual review checklist for desktop callers.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from typing import Literal, NotRequired, TypedDict

from .evidence_graph_coverage import EvidenceGraphCoverage


class LocalSummaryEvidence(TypedDict):
    node_count: int
    edge_count: int
    path_count: int
    nodes_truncated: bool
    edges_truncated: bool
    coverage: EvidenceGraphCoverage
    counter_interval_is_zero: NotRequired[bool]


class LocalSummary(TypedDict):
    label: Literal["Local evidence summary"]
    summary: list[str]
    checklist: list[str]


def project_local_summary(evidence: LocalSummaryEvidence | None) -> LocalSummary:
    """Render counts within L17 limits. Pass None when the L17 result is unavailable.

    Set counter_interval_is_zero from all four counters in the observed interval.
    Omit it when only the interval's presence is available.
    """
    if evidence is None:
        return {
            "label": "Local evidence summary",
            "summary": ["Stored graph and observation coverage are unavailable."],
            "checklist": ["Check for a stored graph result and committed counter intervals."],
        }

    coverage = evidence["coverage"]
    summary = [
        f"Stored topology counts are {evidence['node_count']} for assets "
        f"and {evidence['edge_count']} for directed connections.",
    ]
    if coverage["topology"] == "empty":
        summary.append("The snapshot has no stored topology records.")
    if evidence["nodes_truncated"]:
        summary.append("Asset coverage is partial because the snapshot omits asset records.")
    if evidence["edges_truncated"]:
        summary.append("Connection coverage is partial because the snapshot omits connection records.")

    summary.append(f"The bounded search returned a path count of {evidence['path_count']}.")
    if coverage["paths"] == "truncated":
        summary.append("The search reached a path limit and omitted recorded paths.")

    if coverage["counter_coverage"] == "unavailable":
        summary.append("Counter coverage is unavailable because there is no committed interval.")
        counter_review = "Check whether counter collection has committed an interval."
    else:
        if evidence.get("counter_interval_is_zero") is True:
            summary.append("The latest committed interval recorded zero bytes and zero packets.")
        else:
            summary.append("The latest committed counter interval confirms sampling coverage.")
        counter_review = "Review the latest committed counter interval and any collection gaps."

    return {
        "label": "Local evidence summary",
        "summary": summary,
        "checklist": [
            "Review the inventory for missing asset and connection records.",
            "Review returned paths against the recorded connection directions and coverage limits.",
            counter_review,
        ],
    }
