"""
[INPUT]: Uses validated snapshot and target IDs, operation, and stored-evidence comparison counts.
[OUTPUT]: Provides a typed recommendation for human review of a complete comparison with removed pairs.
[POS]: Projects comparison results into manual review prompts linked to opaque evidence IDs, including asset isolation.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

from typing import Literal, TypedDict

from .counterfactual_contract import CounterfactualPreviewOperation

_RecommendationKind = Literal["review_recorded_exposure", "review_connection_policy", "review_recorded_asset_isolation"]

_RECOMMENDATION_KINDS: dict[CounterfactualPreviewOperation, _RecommendationKind] = {
    "remove_recorded_exposure": "review_recorded_exposure",
    "block_recorded_connection": "review_connection_policy",
    "isolate_recorded_asset": "review_recorded_asset_isolation",
}


class CounterfactualRecommendation(TypedDict):
    kind: _RecommendationKind
    snapshot_id: str
    target_id: str
    removed_pairs: int


def build_counterfactual_recommendation(
    snapshot_id: str,
    operation: CounterfactualPreviewOperation,
    target_id: str,
    comparison_status: Literal["complete", "partial", "unavailable"],
    removed_pairs: int | None,
) -> CounterfactualRecommendation | None:
    if comparison_status != "complete" or removed_pairs is None or removed_pairs <= 0:
        return None

    return {
        "kind": _RECOMMENDATION_KINDS[operation],
        "snapshot_id": snapshot_id,
        "target_id": target_id,
        "removed_pairs": removed_pairs,
    }
