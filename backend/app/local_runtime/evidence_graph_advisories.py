"""
[INPUT]: Uses snapshot asset IDs, verified workspace advisory associations, and pack state.
[OUTPUT]: project_graph_advisories returns bounded advisory evidence with a truncation flag.
[POS]: Projects offline advisory evidence onto assets in the graph snapshot.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from collections.abc import Iterable, Mapping
from heapq import nsmallest

_MAX_ITEMS = 100


def project_graph_advisories(
    asset_ids: Iterable[str],
    associations: Iterable[Mapping[str, object]],
    *,
    pack_state: str,
) -> dict:
    """Project caller-verified associations in asset ID and CVE ID order.

    The caller verifies workspace scope, product identity, and applicability
    against the pack. Supply an empty iterable when that evidence is unavailable.
    """
    if pack_state not in ("fresh", "stale"):
        return {"items": [], "truncated": False}

    allowed_asset_ids = set(asset_ids)
    matches: dict[tuple[str, str], str] = {}
    for association in associations:
        asset_id = association.get("asset_id")
        if not isinstance(asset_id, str) or asset_id not in allowed_asset_ids:
            continue
        cve_id = association.get("cve_id")
        if not isinstance(cve_id, str) or not cve_id.strip():
            continue

        key = (asset_id, cve_id)
        applicability = association.get("applicability")
        if applicability == "exact_match":
            matches[key] = "exact_match"
        elif applicability == "version_unknown":
            matches.setdefault(key, "version_unknown")

    historical = pack_state == "stale"
    return {
        "items": [
            {
                "asset_id": asset_id,
                "cve_id": cve_id,
                "applicability": matches[(asset_id, cve_id)],
                "historical": historical,
            }
            for asset_id, cve_id in nsmallest(_MAX_ITEMS, matches)
        ],
        "truncated": len(matches) > _MAX_ITEMS,
    }
