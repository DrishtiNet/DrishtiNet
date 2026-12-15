"""Synthetic v1 inputs and expected results for L18 qualification.

[INPUT]: Uses fictional asset and connection records and the L17 snapshot format.
[OUTPUT]: Supplies fresh graph snapshots, simulation requests, and expected comparisons or errors.
[POS]: Gives backend tests fixed expectations for local, read-only simulation.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

import json
from hashlib import sha256


ENTRY_A = "l18-asset-01"
ENTRY_B = "l18-asset-02"
EXCLUSIVE_TARGET = "l18-asset-03"
SHARED_TARGET_A = "l18-asset-04"
SHARED_TARGET_B = "l18-asset-05"
UNVALUED_TARGET = "l18-asset-06"
RESTRICTED_CONNECTION = "l18-connection-04"
FOREIGN_ENTRY = "l18-asset-90"
FOREIGN_TARGET = "l18-asset-91"
FOREIGN_CONNECTION = "l18-connection-90"
LOSS_FRACTION_BPS = 10_000

_LOCAL_ASSETS = (
    (ENTRY_A, True, None),
    (ENTRY_B, True, None),
    (EXCLUSIVE_TARGET, False, "25000"),
    (SHARED_TARGET_A, False, "100000"),
    (SHARED_TARGET_B, False, "50000"),
)
_LOCAL_CONNECTIONS = (
    ("l18-connection-01", ENTRY_A, EXCLUSIVE_TARGET),
    ("l18-connection-02", EXCLUSIVE_TARGET, SHARED_TARGET_A),
    ("l18-connection-03", ENTRY_B, SHARED_TARGET_A),
    (RESTRICTED_CONNECTION, SHARED_TARGET_A, SHARED_TARGET_B),
    ("l18-connection-05", ENTRY_A, SHARED_TARGET_A),
)


def _snapshot(assets: tuple, connections: tuple, *, edges_truncated: bool = False) -> dict:
    graph = {
        "schema_version": 1,
        "nodes": [
            {
                "asset_id": asset_id,
                "label": asset_id,
                "kind": "server",
                "recorded_exposed": exposed,
                "asset_value_cents": value_cents,
            }
            for asset_id, exposed, value_cents in assets
        ],
        "edges": [
            {
                "connection_id": connection_id,
                "source_id": source_id,
                "target_id": target_id,
                "evidence": "stored_connection",
            }
            for connection_id, source_id, target_id in connections
        ],
        "nodes_truncated": False,
        "edges_truncated": edges_truncated,
    }
    encoded = json.dumps(graph, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return {**graph, "snapshot_id": sha256(encoded.encode("utf-8")).hexdigest()}


def baseline_snapshot(*, partial: bool = False, unvalued: bool = False) -> dict:
    """Return a fresh local snapshot, optionally with partial topology or an unvalued target."""
    assets = _LOCAL_ASSETS
    # The alternate path from ENTRY_A through EXCLUSIVE_TARGET preserves observed reachability.
    connections = _LOCAL_CONNECTIONS[:-1] if partial else _LOCAL_CONNECTIONS
    if unvalued:
        assets += ((UNVALUED_TARGET, False, None),)
        connections += (("l18-connection-06", SHARED_TARGET_B, UNVALUED_TARGET),)
    return _snapshot(assets, connections, edges_truncated=partial)


def foreign_snapshot() -> dict:
    """Return the separate workspace graph that owns the foreign selectors."""
    return _snapshot(
        ((FOREIGN_ENTRY, True, None), (FOREIGN_TARGET, False, "40000")),
        ((FOREIGN_CONNECTION, FOREIGN_ENTRY, FOREIGN_TARGET),),
    )


def _case(
    baseline: dict,
    run: int,
    operation: str,
    target_id: str,
    expected: dict,
    *,
    snapshot_id: str | None = None,
) -> dict:
    return {
        "baseline": baseline,
        "request": {
            "schema_version": 1,
            "run_id": f"{run:032x}",
            "snapshot_id": snapshot_id if snapshot_id is not None else baseline["snapshot_id"],
            "operation": operation,
            "target_id": target_id,
        },
        "expected": expected,
    }


def _removed(asset_ids: list[str], connection_ids: list[str]) -> dict:
    return {"before": {"asset_ids": asset_ids, "connection_ids": connection_ids}, "after": None}


def qualification_cases() -> dict[str, dict]:
    """Return named cases with a fresh baseline, request, and expected outcome for each."""
    return {
        "remove_exposure": _case(
            baseline_snapshot(), 1, "remove_recorded_exposure", ENTRY_A,
            {
                "status": "complete",
                "baseline_pairs": 5,
                "scenario_pairs": 2,
                "removed_pairs": 3,
                "path_changes": [
                    _removed([ENTRY_A, EXCLUSIVE_TARGET], ["l18-connection-01"]),
                    _removed([ENTRY_A, SHARED_TARGET_A], ["l18-connection-05"]),
                    _removed([ENTRY_A, SHARED_TARGET_A, SHARED_TARGET_B],
                             ["l18-connection-05", RESTRICTED_CONNECTION]),
                ],
                "baseline_exposure_cents": "175000",
                "scenario_exposure_cents": "150000",
                "exposure_reduction_cents": "25000",
                "loss_fraction_bps": LOSS_FRACTION_BPS,
            },
        ),
        "restrict_connection": _case(
            baseline_snapshot(), 2, "block_recorded_connection", RESTRICTED_CONNECTION,
            {
                "status": "complete",
                "baseline_pairs": 5,
                "scenario_pairs": 3,
                "removed_pairs": 2,
                "path_changes": [
                    _removed([ENTRY_A, SHARED_TARGET_A, SHARED_TARGET_B],
                             ["l18-connection-05", RESTRICTED_CONNECTION]),
                    _removed([ENTRY_B, SHARED_TARGET_A, SHARED_TARGET_B],
                             ["l18-connection-03", RESTRICTED_CONNECTION]),
                ],
                "baseline_exposure_cents": "175000",
                "scenario_exposure_cents": "125000",
                "exposure_reduction_cents": "50000",
                "loss_fraction_bps": LOSS_FRACTION_BPS,
            },
        ),
        "ineligible_asset": _case(
            baseline_snapshot(), 3, "remove_recorded_exposure", SHARED_TARGET_A,
            {"error": "target_unavailable"},
        ),
        "foreign_asset": _case(
            baseline_snapshot(), 4, "remove_recorded_exposure", FOREIGN_ENTRY,
            {"error": "target_unavailable"},
        ),
        "foreign_connection": _case(
            baseline_snapshot(), 5, "block_recorded_connection", FOREIGN_CONNECTION,
            {"error": "target_unavailable"},
        ),
        "stale_snapshot": _case(
            baseline_snapshot(), 6, "remove_recorded_exposure", ENTRY_A,
            {"error": "stale_snapshot"},
            snapshot_id=baseline_snapshot(partial=True)["snapshot_id"],
        ),
        "partial_topology": _case(
            baseline_snapshot(partial=True), 7, "remove_recorded_exposure", ENTRY_A,
            {
                "status": "partial",
                "baseline_pairs": 5,
                "scenario_pairs": 2,
                "removed_pairs": None,
                "path_changes": None,
                "baseline_exposure_cents": "175000",
                "scenario_exposure_cents": "150000",
                "exposure_reduction_cents": None,
                "loss_fraction_bps": LOSS_FRACTION_BPS,
            },
        ),
        "unvalued_target": _case(
            baseline_snapshot(unvalued=True), 8, "block_recorded_connection", RESTRICTED_CONNECTION,
            {
                "status": "complete",
                "baseline_pairs": 7,
                "scenario_pairs": 3,
                "removed_pairs": 4,
                "path_changes": [
                    _removed([ENTRY_A, SHARED_TARGET_A, SHARED_TARGET_B],
                             ["l18-connection-05", RESTRICTED_CONNECTION]),
                    _removed([ENTRY_A, SHARED_TARGET_A, SHARED_TARGET_B, UNVALUED_TARGET],
                             ["l18-connection-05", RESTRICTED_CONNECTION, "l18-connection-06"]),
                    _removed([ENTRY_B, SHARED_TARGET_A, SHARED_TARGET_B],
                             ["l18-connection-03", RESTRICTED_CONNECTION]),
                    _removed([ENTRY_B, SHARED_TARGET_A, SHARED_TARGET_B, UNVALUED_TARGET],
                             ["l18-connection-03", RESTRICTED_CONNECTION, "l18-connection-06"]),
                ],
                "baseline_exposure_cents": "175000",
                "scenario_exposure_cents": "125000",
                "exposure_reduction_cents": None,
                "loss_fraction_bps": LOSS_FRACTION_BPS,
            },
        ),
    }
