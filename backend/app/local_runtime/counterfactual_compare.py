"""
[INPUT]: Uses baseline and scenario paths, stored directed connections, truncation flags, and conditional USD exposure.
[OUTPUT]: Returns reachability counts, changed paths for complete projections, and comparable exposure differences.
[POS]: Compares conditional stored-evidence projections for the local runtime.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

from collections.abc import Mapping, Sequence
from typing import Any, TypedDict


class StoredPath(TypedDict):
    asset_ids: list[str]
    connection_ids: list[str]


class PathChange(TypedDict):
    before: StoredPath
    after: StoredPath | None


def _path_pairs(projection: Mapping[str, Any]) -> dict[tuple[str, str], list[str]]:
    return {(path["source_id"], path["target_id"]): path["asset_ids"] for path in projection["paths"]}


def _connections_by_pair(edges: Sequence[Mapping[str, str]]) -> dict[tuple[str, str], str]:
    return {(edge["source_id"], edge["target_id"]): edge["connection_id"] for edge in edges}


def _stored_path(asset_ids: list[str], connections: Mapping[tuple[str, str], str]) -> StoredPath:
    try:
        connection_ids = [connections[pair] for pair in zip(asset_ids, asset_ids[1:])]
    except KeyError:
        raise ValueError("Reachability path is missing a stored connection.") from None
    return {"asset_ids": list(asset_ids), "connection_ids": connection_ids}


def _path_changes(
    baseline: Mapping[tuple[str, str], list[str]],
    scenario: Mapping[tuple[str, str], list[str]],
    baseline_edges: Sequence[Mapping[str, str]],
    scenario_edges: Sequence[Mapping[str, str]],
) -> list[PathChange]:
    baseline_connections = _connections_by_pair(baseline_edges)
    scenario_connections = _connections_by_pair(scenario_edges)
    changes: list[PathChange] = []
    for pair in sorted(baseline):
        before = _stored_path(baseline[pair], baseline_connections)
        scenario_assets = scenario.get(pair)
        after = _stored_path(scenario_assets, scenario_connections) if scenario_assets is not None else None
        if before != after:
            changes.append({"before": before, "after": after})
    return changes


def _known_exposure_cents(projection: Mapping[str, str | int | None]) -> int | None:
    if projection["unvalued_targets"] != 0:
        return None
    amount = projection["exposure_cents"]
    if isinstance(amount, str):
        return int(amount)
    if amount is None and projection["quantified_targets"] == 0:
        return 0
    return None


def compare_counterfactual(
    baseline_paths: Mapping[str, Any],
    scenario_paths: Mapping[str, Any],
    baseline_exposure: Mapping[str, str | int | None],
    scenario_exposure: Mapping[str, str | int | None],
    *,
    baseline_edges: Sequence[Mapping[str, str]],
    scenario_edges: Sequence[Mapping[str, str]],
    baseline_graph_truncated: bool,
    scenario_graph_truncated: bool,
) -> dict[str, str | int | list[PathChange] | None]:
    """Compare conditional reachability and exposure under the stored evidence and loss assumption."""
    baseline_pairs = _path_pairs(baseline_paths)
    scenario_pairs = _path_pairs(scenario_paths)
    partial = (
        baseline_graph_truncated
        or scenario_graph_truncated
        or baseline_paths["truncated"]
        or scenario_paths["truncated"]
    )
    loss_fraction_bps = baseline_exposure["loss_fraction_bps"]
    if loss_fraction_bps != scenario_exposure["loss_fraction_bps"]:
        if not partial:
            raise ValueError("Complete projections must use the same loss fraction.")
        loss_fraction_bps = None

    removed_pairs = None
    exposure_reduction_cents = None
    path_changes = None
    if not partial:
        if not scenario_pairs.keys() <= baseline_pairs.keys():
            raise ValueError("Complete scenario contains a new reachable pair.")
        removed_pairs = len(baseline_pairs) - len(scenario_pairs)
        path_changes = _path_changes(baseline_pairs, scenario_pairs, baseline_edges, scenario_edges)
        baseline_cents = _known_exposure_cents(baseline_exposure)
        scenario_cents = _known_exposure_cents(scenario_exposure)
        if baseline_cents is not None and scenario_cents is not None:
            exposure_reduction_cents = str(baseline_cents - scenario_cents)

    return {
        "status": "partial" if partial else "complete",
        "baseline_pairs": len(baseline_pairs),
        "scenario_pairs": len(scenario_pairs),
        "removed_pairs": removed_pairs,
        "path_changes": path_changes,
        "baseline_exposure_cents": baseline_exposure["exposure_cents"],
        "scenario_exposure_cents": scenario_exposure["exposure_cents"],
        "exposure_reduction_cents": exposure_reduction_cents,
        "loss_fraction_bps": loss_fraction_bps,
    }
