"""Drift flag and bounded candidate search.

[INPUT]: Approved observation rows and an optional cancel signal.
[OUTPUT]: A drift flag that does not authorize adaptation, or an unpromoted candidate bundle.
[POS]: DN-R02. The active pointer is not an argument and cannot be changed here.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

from .canonical import CanonicalError, canonical_bytes, sha256_hex
from .governance import Observation

MAX_WINDOWS = 500
EPSILON = 1e-6
SCHEMA = "danie-reference-v1"
_MAD_SCALE = 1.4826


def median(values: list[float]) -> float:
    ordered = sorted(values)
    count = len(ordered)
    if count == 0:
        raise ValueError("empty")
    midpoint = count // 2
    if count % 2 == 1:
        return float(ordered[midpoint])
    return (float(ordered[midpoint - 1]) + float(ordered[midpoint])) / 2.0


def mad(values: list[float], center: float) -> float:
    return median([abs(value - center) for value in values])


def flag_drift(reference: list[float], observed: list[float]) -> dict[str, object]:
    """Compare medians. A flagged result never authorizes a model change."""
    if len(reference) < 5 or len(observed) < 5:
        return {"flagged": False, "authorizes_adaptation": False, "reason": "insufficient"}
    center = median(reference)
    scale = max(_MAD_SCALE * mad(reference, center), EPSILON)
    delta = median(observed) - center
    return {
        "flagged": abs(delta) > 3.0 * scale,
        "authorizes_adaptation": False,
        "reason": "compared",
        "delta": delta,
    }


def build_candidate(
    rows: tuple[Observation, ...] | list[Observation],
    *,
    cancel: bool = False,
    max_windows: int = MAX_WINDOWS,
    max_iterations: int = MAX_WINDOWS,
) -> dict[str, object]:
    """Recompute median and scale on the approved rows only. Nothing is activated."""
    if cancel or max_iterations < 1:
        return {"ok": False, "reason": "cancelled"}
    if max_windows < 1:
        return {"ok": False, "reason": "cancelled"}
    chosen = list(rows)[:max_windows]
    if len(chosen) > max_iterations:
        return {"ok": False, "reason": "iteration_cap"}
    if not chosen:
        return {"ok": False, "reason": "empty"}
    values: list[float] = []
    for row in chosen:
        if type(row.value) is not float and type(row.value) is not int:
            return {"ok": False, "reason": "nonfinite"}
        if type(row.value) is float and row.value != row.value:
            return {"ok": False, "reason": "nonfinite"}
        if type(row.value) is float and row.value in (float("inf"), float("-inf")):
            return {"ok": False, "reason": "nonfinite"}
        values.append(float(row.value))
    center = median(values)
    scale = max(_MAD_SCALE * mad(values, center), EPSILON)
    body = {
        "schema": SCHEMA,
        "median": center,
        "sigma": scale,
        "epsilon": EPSILON,
        "evidence_ids": sorted(row.evidence_id for row in chosen),
    }
    try:
        raw = canonical_bytes(body)
    except CanonicalError:
        return {"ok": False, "reason": "nonfinite"}
    return {
        "ok": True,
        "reason": "built",
        "body": body,
        "artifact": raw,
        "digest": sha256_hex(raw),
        "windows": len(chosen),
    }
