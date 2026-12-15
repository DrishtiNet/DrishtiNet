"""
[INPUT]: Uses graph asset valuation records, returned path records, and explicit loss basis points.
[OUTPUT]: project_conditional_exposure returns deduplicated USD cents and valuation coverage.
[POS]: Projects exposure for the returned path targets under the caller's loss assumption.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

import re
from collections.abc import Mapping, Sequence

_BASIS_POINTS_PER_WHOLE = 10_000
_MAX_VALUATION_CENTS = 10**20 - 1
_CANONICAL_CENTS = re.compile(r"0|[1-9][0-9]{0,19}")


def _valuation_cents(value: object) -> int | None:
    if value is None:
        return None
    if type(value) is int and 0 <= value <= _MAX_VALUATION_CENTS:
        return value
    if isinstance(value, str) and _CANONICAL_CENTS.fullmatch(value):
        return int(value)
    raise ValueError("Asset valuation must be unsigned integer cents or null.")


def project_conditional_exposure(
    nodes: Sequence[Mapping[str, object]],
    paths: Sequence[Mapping[str, object]],
    *,
    loss_fraction_bps: int,
) -> dict[str, str | int | None]:
    """Sum half-up rounded losses for distinct targets in the returned paths."""
    if type(loss_fraction_bps) is not int or not 0 <= loss_fraction_bps <= _BASIS_POINTS_PER_WHOLE:
        raise ValueError("Loss fraction must be an integer from 0 through 10000 basis points.")
    if not isinstance(nodes, Sequence) or isinstance(nodes, (str, bytes, bytearray)):
        raise ValueError("Graph nodes must be a sequence of records.")
    if not isinstance(paths, Sequence) or isinstance(paths, (str, bytes, bytearray)):
        raise ValueError("Returned paths must be a sequence of records.")

    valuations: dict[str, int | None] = {}
    for node in nodes:
        if not isinstance(node, Mapping):
            raise ValueError("Graph node must be a record.")
        asset_id = node.get("asset_id")
        if not isinstance(asset_id, str) or not asset_id.strip() or asset_id in valuations:
            raise ValueError("Graph node must have a unique, nonempty asset_id.")
        valuations[asset_id] = _valuation_cents(node.get("asset_value_cents"))

    targets: set[str] = set()
    for path in paths:
        if not isinstance(path, Mapping):
            raise ValueError("Returned path must be a record.")
        target_id = path.get("target_id")
        if not isinstance(target_id, str) or target_id not in valuations:
            raise ValueError("Returned path target_id must reference a graph asset.")
        targets.add(target_id)

    quantified_targets = 0
    exposure_cents = 0
    for target_id in targets:
        cents = valuations[target_id]
        if cents is None:
            continue
        quantified_targets += 1
        exposure_cents += (
            cents * loss_fraction_bps + _BASIS_POINTS_PER_WHOLE // 2
        ) // _BASIS_POINTS_PER_WHOLE

    return {
        "currency": "USD",
        "loss_fraction_bps": loss_fraction_bps,
        "quantified_targets": quantified_targets,
        "unvalued_targets": len(targets) - quantified_targets,
        "exposure_cents": str(exposure_cents) if quantified_targets else None,
    }
