"""
[INPUT]: Uses a scoped v1 graph in JSON form and a request tied to its snapshot ID.
[OUTPUT]: derive_counterfactual_scenario returns scenario graph content or an error code.
[POS]: Applies one protective change to a graph copy, including isolation of a single asset's recorded connections.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

from copy import deepcopy


def derive_counterfactual_scenario(
    baseline: dict, snapshot_id: str, operation: str, target_id: str
) -> dict:
    """Return the derived graph content, or an error in the `error` field."""
    if snapshot_id != baseline["snapshot_id"]:
        return {"error": "stale_snapshot"}

    scenario = deepcopy({key: value for key, value in baseline.items() if key != "snapshot_id"})
    if operation == "remove_recorded_exposure":
        for node in scenario["nodes"]:
            if node["asset_id"] == target_id and node["recorded_exposed"] is True:
                node["recorded_exposed"] = False
                return scenario

    asset_ids = {node["asset_id"] for node in scenario["nodes"]}
    if operation == "block_recorded_connection":
        for index, edge in enumerate(scenario["edges"]):
            if (
                edge["connection_id"] == target_id
                and edge["source_id"] in asset_ids
                and edge["target_id"] in asset_ids
            ):
                del scenario["edges"][index]
                return scenario

    if operation == "isolate_recorded_asset" and target_id in asset_ids:
        remaining_edges = [
            edge for edge in scenario["edges"]
            if not (
                target_id in (edge["source_id"], edge["target_id"])
                and edge["evidence"] == "stored_connection"
                and edge["source_id"] in asset_ids
                and edge["target_id"] in asset_ids
            )
        ]
        if len(remaining_edges) < len(scenario["edges"]):
            scenario["edges"] = remaining_edges
            return scenario

    return {"error": "target_unavailable"}
