"""
[INPUT]: Caller-verified product identity and version evidence, plus normalized advisory metadata.
[OUTPUT]: match_advisories returns bounded advisory states in CVE ID order with a truncation flag.
[POS]: Compares installed-version evidence with exact versions in the offline intelligence pack.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from collections.abc import Iterable, Mapping
from heapq import nsmallest
import re

_MAX_RESULTS = 200
_PRODUCT_ID = re.compile(r"[a-z0-9][a-z0-9._+-]*:[a-z0-9][a-z0-9._+-]*")
_VERSION_TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+~:-]*")
_WILDCARD_COMPONENT = re.compile(r"(?:^|[._+~:-])x(?:$|[._+~:-])", re.IGNORECASE)
_VERSION_PLACEHOLDERS = frozenset({
    "all", "any", "current", "latest", "n.a", "n.a.", "na", "none",
    "not-applicable", "not-available", "not_applicable", "not_available",
    "null", "undefined", "unavailable", "unknown", "unspecified", "unverified",
})


def _is_exact_version(value: object) -> bool:
    return (
        isinstance(value, str)
        and _VERSION_TOKEN.fullmatch(value) is not None
        and value.lower() not in _VERSION_PLACEHOLDERS
        and _WILDCARD_COMPONENT.search(value) is None
    )


def _match_state(
    affected_products: object, product_id: str, installed_version: str | None,
) -> str | None:
    if not isinstance(affected_products, (list, tuple)):
        return None

    state = None
    for product in affected_products:
        if not isinstance(product, Mapping) or product.get("product_id") != product_id:
            continue
        versions = product.get("exact_versions")
        if installed_version is None or not isinstance(versions, (list, tuple)):
            return "version_unknown"
        exact_versions = {version for version in versions if _is_exact_version(version)}
        if not exact_versions:
            return "version_unknown"
        if installed_version in exact_versions:
            state = "exact_match"
        elif state is None:
            state = "no_exact_match"
    return state


def match_advisories(
    product_id: str,
    advisories: Iterable[Mapping[str, object]],
    *,
    verified_installed_version: str | None = None,
    limit: int = _MAX_RESULTS,
) -> dict:
    """Match advisories that explicitly list the supplied product ID.

    The persisted inventory candidate is Service.version (services.version).
    Supply it only after verifying its provenance as the installed version and
    linking it to the same canonical product. A stored service version alone
    does not establish either fact. Pass None when that evidence is absent.

    Only single literal version tokens are usable. An incomplete product entry
    leaves the advisory uncertain. A missing result or no_exact_match only
    describes the supplied advisory coverage. Vulnerability status stays open.
    """
    if _PRODUCT_ID.fullmatch(product_id) is None:
        return {"matches": [], "truncated": False}

    installed_version = (
        verified_installed_version if _is_exact_version(verified_installed_version) else None
    )

    def iter_matches() -> Iterable[dict[str, str]]:
        for advisory in advisories:
            cve_id = advisory.get("cve_id")
            if not isinstance(cve_id, str) or not cve_id.strip():
                continue
            state = _match_state(advisory.get("affected_products"), product_id, installed_version)
            if state is not None:
                yield {"cve_id": cve_id, "state": state}

    limit = min(max(limit, 0), _MAX_RESULTS)
    matches = nsmallest(limit + 1, iter_matches(), key=lambda match: match["cve_id"])
    return {"matches": matches[:limit], "truncated": len(matches) > limit}
