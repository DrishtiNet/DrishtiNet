"""
[INPUT]: Named component scores and a profile-specific calibration manifest.
[OUTPUT]: A bounded fusion score, an abstention, or a profile error.
[POS]: Implements DN-G04. Profile D is the only production candidate. P and G stay shadow.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from math import fsum
from typing import Literal

from .common import LIMITS, unit_interval

MIN_COHORT = 30
PRODUCTION_PROFILE = "D"
PROFILES: dict[str, tuple[str, ...]] = {
    "D": ("D",),
    "D+P": ("D", "P"),
    "D+G": ("D", "G"),
    "D+P+G": ("D", "P", "G"),
}


class ProfileError(ValueError):
    """Raised when a profile and a threshold manifest cannot be used together."""


@dataclass(frozen=True, slots=True)
class CalibrationManifest:
    """Cohort record. A promoted threshold exists only for a sufficient, non-fit cohort."""

    schema_version: Literal[1]
    profile: str
    role: Literal["production_candidate", "shadow"]
    cohort_size: int
    fit_data: bool
    candidate_threshold: float
    promoted: bool
    promoted_threshold: float | None
    refusal_reasons: tuple[str, ...]
    minimum_cohort: Literal[30]
    components: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class FusionResult:
    schema_version: Literal[1]
    state: Literal["scored", "abstain"]
    reason: str | None
    profile: str
    role: Literal["production_candidate", "shadow"]
    components: tuple[str, ...]
    weights: tuple[tuple[str, float], ...]
    fused: float | None
    decision: Literal["threshold_met", "threshold_not_met"] | None
    threshold: float | None
    score_kind: Literal["weighted_component_fusion"]
    limits: tuple[str, ...] = LIMITS


def _role(profile: str) -> Literal["production_candidate", "shadow"]:
    if profile not in PROFILES:
        raise ProfileError(f"Unknown fusion profile: {profile}")
    if profile == PRODUCTION_PROFILE:
        return "production_candidate"
    return "shadow"


def calibration_manifest(
    *,
    profile: str,
    cohort_size: int,
    fit_data: bool,
    candidate_threshold: float,
) -> CalibrationManifest:
    """Record cohort size and refuse promotion when the sample is small or marked fit-data.

    Profiles that include P or G remain shadow. Their threshold cannot be reused as
    the D threshold. This object does not estimate a false-alert rate.
    """
    role = _role(profile)
    if type(cohort_size) is not int or cohort_size < 0:
        raise ValueError("Cohort size must be a non-negative integer")
    if type(fit_data) is not bool:
        raise ValueError("Fit-data marker must be true or false")
    threshold = unit_interval(candidate_threshold)
    reasons: list[str] = []
    if cohort_size < MIN_COHORT:
        reasons.append("insufficient_sample")
    if fit_data:
        reasons.append("fit_data")
    promoted = not reasons
    return CalibrationManifest(
        schema_version=1,
        profile=profile,
        role=role,
        cohort_size=cohort_size,
        fit_data=fit_data,
        candidate_threshold=threshold,
        promoted=promoted,
        promoted_threshold=threshold if promoted else None,
        refusal_reasons=tuple(reasons),
        minimum_cohort=MIN_COHORT,
        components=PROFILES[profile],
    )


def fuse_components(
    profile: str,
    scores: Mapping[str, float | None],
    manifest: CalibrationManifest | None = None,
) -> FusionResult:
    """Average every component required by `profile`. A missing component abstains.

    The mean is not recomputed on the components that remain, and a threshold is
    applied only when its manifest names the same profile and was promoted.
    """
    role = _role(profile)
    components = PROFILES[profile]
    if manifest is not None and not isinstance(manifest, CalibrationManifest):
        raise ProfileError("Threshold manifest is not a calibration manifest")
    if manifest is not None and (manifest.profile != profile or manifest.role != role):
        raise ProfileError("Threshold profile cannot be reused with a different fusion profile")
    if isinstance(scores, (str, bytes)) or not isinstance(scores, Mapping):
        raise ValueError("Component scores must be a mapping")

    weights = tuple((component, 1.0) for component in components)
    missing = [component for component in components if scores.get(component) is None]
    if missing:
        return FusionResult(
            schema_version=1,
            state="abstain",
            reason="missing_component",
            profile=profile,
            role=role,
            components=components,
            weights=weights,
            fused=None,
            decision=None,
            threshold=None,
            score_kind="weighted_component_fusion",
        )
    values = [unit_interval(scores[component]) for component in components]
    fused = fsum(values) / len(values)
    if fused < 0.0 or fused > 1.0:
        raise ValueError("Fusion left the unit interval")
    decision: Literal["threshold_met", "threshold_not_met"] | None = None
    applied: float | None = None
    reason = None
    if manifest is not None:
        if not manifest.promoted or manifest.promoted_threshold is None:
            reason = "threshold_not_promoted"
        else:
            applied = manifest.promoted_threshold
            decision = "threshold_met" if fused >= applied else "threshold_not_met"
    return FusionResult(
        schema_version=1,
        state="scored",
        reason=reason,
        profile=profile,
        role=role,
        components=components,
        weights=weights,
        fused=fused,
        decision=decision,
        threshold=applied,
        score_kind="weighted_component_fusion",
    )
