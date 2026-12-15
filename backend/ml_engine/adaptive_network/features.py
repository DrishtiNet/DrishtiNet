"""
[INPUT]: Accepts one danie-counter-v1 JSON document or a parsed field mapping.
[OUTPUT]: Provides a validated observation, its eligibility, and the five-feature vector.
[POS]: DN-E01 feature contract for measured RX/TX byte and packet counts.
[PROTOCOL]: Update this header on change, then check AGENTS.md

A complete zero is a measured zero. A gap, a partial capture, an unusable clock,
or a missing count does not become a zero vector. The byte-count ratio depends on
absolute counts, not on the window duration.
"""
from __future__ import annotations

import math
import re
from dataclasses import dataclass

from ml_engine.adaptive_network.contract import (
    CLOCK_VALUES,
    CONTRACT_ID,
    COUNT_FIELDS,
    COVERAGE_REASON_VALUES,
    COVERAGE_VALUES,
    FEATURE_ORDER,
    MAX_COUNT,
    MAX_TIMESTAMP_MS,
)
from ml_engine.adaptive_network.jsonutil import StrictJSONError, canonical_json, loads_strict

_TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\Z")
_REQUIRED_FIELDS = frozenset({
    "source_contract",
    "endpoint_id",
    "credential_revision",
    "scope_revision",
    "evidence_id",
    "sequence",
    "interval_start_ms",
    "interval_end_ms",
    "available_at_ms",
    "clock_quality",
    "coverage",
    "coverage_reasons",
    "availability_mask",
    *COUNT_FIELDS,
})


class FeatureRejection(ValueError):
    """The counter document cannot become a feature vector."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True, slots=True)
class CounterObservation:
    """One signed counter interval. Counts stay integers until the transform."""

    endpoint_id: str
    source_contract: str
    credential_revision: str
    scope_revision: str
    evidence_id: str
    sequence: int
    interval_start_ms: int
    interval_end_ms: int
    available_at_ms: int
    clock_quality: str
    coverage: str
    coverage_reasons: tuple[str, ...]
    rx_bytes: int
    tx_bytes: int
    rx_packets: int
    tx_packets: int
    mask: tuple[bool, bool, bool, bool]

    @property
    def duration_s(self) -> float:
        return (self.interval_end_ms - self.interval_start_ms) / 1000.0

    @property
    def context(self) -> tuple[str, str, str, str]:
        return (self.endpoint_id, self.source_contract, self.credential_revision, self.scope_revision)

    @property
    def counts(self) -> tuple[int, int, int, int]:
        return (self.rx_bytes, self.tx_bytes, self.rx_packets, self.tx_packets)


@dataclass(frozen=True, slots=True)
class FeatureVector:
    """Transformed counters in ``FEATURE_ORDER``."""

    values: tuple[float, float, float, float, float]
    duration_s: float
    counts: tuple[int, int, int, int]

    def as_dict(self) -> dict[str, object]:
        return {
            "schema": CONTRACT_ID,
            "order": list(FEATURE_ORDER),
            "values": list(self.values),
            "duration_s": self.duration_s,
            "counts": {
                "rx_bytes": self.counts[0],
                "tx_bytes": self.counts[1],
                "rx_packets": self.counts[2],
                "tx_packets": self.counts[3],
            },
            "ratio_dependency": "absolute_byte_counts_not_rates",
        }


def counter_mapping(
    *,
    endpoint_id: str,
    evidence_id: str,
    sequence: int,
    interval_start_ms: int,
    duration_ms: int = 5000,
    credential_revision: str = "cred-1",
    scope_revision: str = "scope-1",
    source_contract: str = CONTRACT_ID,
    rx_bytes: int = 0,
    tx_bytes: int = 0,
    rx_packets: int = 0,
    tx_packets: int = 0,
    clock_quality: str = "known",
    coverage: str = "observed_complete",
    coverage_reasons: list[str] | None = None,
    availability_mask: dict[str, bool] | None = None,
    available_at_ms: int | None = None,
) -> dict[str, object]:
    """Build one field mapping. Parsing still enforces the contract."""
    interval_end_ms = interval_start_ms + duration_ms
    return {
        "source_contract": source_contract,
        "endpoint_id": endpoint_id,
        "credential_revision": credential_revision,
        "scope_revision": scope_revision,
        "evidence_id": evidence_id,
        "sequence": sequence,
        "interval_start_ms": interval_start_ms,
        "interval_end_ms": interval_end_ms,
        "available_at_ms": interval_end_ms if available_at_ms is None else available_at_ms,
        "clock_quality": clock_quality,
        "coverage": coverage,
        "coverage_reasons": [] if coverage_reasons is None else list(coverage_reasons),
        "rx_bytes": rx_bytes,
        "tx_bytes": tx_bytes,
        "rx_packets": rx_packets,
        "tx_packets": tx_packets,
        "availability_mask": (
            {name: True for name in COUNT_FIELDS} if availability_mask is None else dict(availability_mask)
        ),
    }


def dump_counter(mapping: dict[str, object]) -> bytes:
    return canonical_json(mapping)


def parse_counter_document(raw: bytes) -> CounterObservation:
    """Parse and structurally validate one counter document. Eligibility is separate."""
    try:
        payload = loads_strict(raw)
    except StrictJSONError as exc:
        raise FeatureRejection(exc.reason) from None
    if type(payload) is not dict:
        raise FeatureRejection("invalid_document")
    if set(payload) != _REQUIRED_FIELDS:
        if set(payload) - _REQUIRED_FIELDS:
            raise FeatureRejection("unsupported_field")
        raise FeatureRejection("missing_field")
    source = _require_token(payload["source_contract"], "source_contract")
    if source != CONTRACT_ID:
        raise FeatureRejection("wrong_source")
    start_ms = _require_timestamp(payload["interval_start_ms"])
    end_ms = _require_timestamp(payload["interval_end_ms"])
    available_ms = _require_timestamp(payload["available_at_ms"])
    if start_ms >= end_ms or available_ms < end_ms:
        raise FeatureRejection("bad_timestamp")
    clock = payload["clock_quality"]
    if type(clock) is not str or clock not in CLOCK_VALUES:
        raise FeatureRejection("bad_timestamp")
    coverage = payload["coverage"]
    if type(coverage) is not str or coverage not in COVERAGE_VALUES:
        raise FeatureRejection("invalid_field")
    reasons = _require_reasons(payload["coverage_reasons"])
    mask = _require_mask(payload["availability_mask"])
    counts = tuple(_require_count(payload[name]) for name in COUNT_FIELDS)
    return CounterObservation(
        endpoint_id=_require_token(payload["endpoint_id"], "endpoint_id"),
        source_contract=source,
        credential_revision=_require_token(payload["credential_revision"], "credential_revision"),
        scope_revision=_require_token(payload["scope_revision"], "scope_revision"),
        evidence_id=_require_token(payload["evidence_id"], "evidence_id"),
        sequence=_require_sequence(payload["sequence"]),
        interval_start_ms=start_ms,
        interval_end_ms=end_ms,
        available_at_ms=available_ms,
        clock_quality=clock,
        coverage=coverage,
        coverage_reasons=reasons,
        rx_bytes=counts[0],
        tx_bytes=counts[1],
        rx_packets=counts[2],
        tx_packets=counts[3],
        mask=mask,
    )


def classify_observation(observation: CounterObservation) -> tuple[str, tuple[str, ...]]:
    """Return ``eligible``, ``abstain``, or ``unavailable`` plus reason codes.

    Structural failures never reach this function. A gap stays missing: this
    function does not look at the count fields when coverage is unavailable.
    """
    if observation.clock_quality != "known":
        return "abstain", ("unavailable_clock",)
    if observation.coverage == "unavailable":
        reasons = observation.coverage_reasons or ("gap",)
        if "gap" not in reasons:
            reasons = reasons + ("missing_window",)
        return "abstain", reasons
    if observation.coverage == "observed_partial":
        return "abstain", observation.coverage_reasons or ("partial_capture",)
    if observation.coverage != "observed_complete":
        return "unavailable", ("invalid_coverage",)
    if observation.coverage_reasons:
        return "abstain", observation.coverage_reasons
    if not all(observation.mask):
        return "abstain", ("incomplete_window",)
    if _implausible(observation):
        return "abstain", ("validation_uncertainty",)
    if observation.duration_s <= 0.0 or not math.isfinite(observation.duration_s):
        return "unavailable", ("bad_timestamp",)
    return "eligible", ()


def transform_observation(observation: CounterObservation) -> FeatureVector:
    """Transform one eligible observation. Ineligible input raises and does not score."""
    kind, reasons = classify_observation(observation)
    if kind != "eligible":
        raise FeatureRejection(reasons[0] if reasons else kind)
    duration_s = observation.duration_s
    rx_bytes, tx_bytes, rx_packets, tx_packets = observation.counts
    values = (
        math.log1p(rx_bytes / duration_s),
        math.log1p(tx_bytes / duration_s),
        math.log1p(rx_packets / duration_s),
        math.log1p(tx_packets / duration_s),
        math.log1p(tx_bytes) - math.log1p(rx_bytes),
    )
    if not all(math.isfinite(value) for value in values):
        raise FeatureRejection("nonfinite")
    return FeatureVector(values=values, duration_s=duration_s, counts=observation.counts)


def graph_features_for_counter(_observation: CounterObservation) -> None:
    """Counter totals have no remote endpoints, so they cannot build graph features."""
    return None


def _implausible(observation: CounterObservation) -> bool:
    if observation.rx_bytes > 0 and observation.rx_packets == 0:
        return True
    if observation.tx_bytes > 0 and observation.tx_packets == 0:
        return True
    return False


def _require_token(value: object, field: str) -> str:
    if type(value) is not str or _TOKEN.fullmatch(value) is None:
        raise FeatureRejection("invalid_field" if field != "source_contract" else "wrong_source")
    return value


def _require_timestamp(value: object) -> int:
    if type(value) is not int or not 0 <= value <= MAX_TIMESTAMP_MS:
        raise FeatureRejection("bad_timestamp")
    return value


def _require_count(value: object) -> int:
    if type(value) is not int:
        raise FeatureRejection("nonfinite" if type(value) is float else "invalid_field")
    if value < 0:
        raise FeatureRejection("negative")
    if value > MAX_COUNT:
        raise FeatureRejection("overflow")
    return value


def _require_sequence(value: object) -> int:
    if type(value) is not int or isinstance(value, bool) or not 0 <= value <= MAX_COUNT:
        raise FeatureRejection("invalid_field")
    return value


def _require_reasons(value: object) -> tuple[str, ...]:
    if type(value) is not list or len(value) > 8:
        raise FeatureRejection("invalid_field")
    reasons: list[str] = []
    for item in value:
        if type(item) is not str or item not in COVERAGE_REASON_VALUES or item in reasons:
            raise FeatureRejection("invalid_field")
        reasons.append(item)
    return tuple(reasons)


def _require_mask(value: object) -> tuple[bool, bool, bool, bool]:
    if type(value) is not dict:
        raise FeatureRejection("invalid_field")
    if set(value) - set(COUNT_FIELDS):
        raise FeatureRejection("unsupported_field")
    if set(COUNT_FIELDS) - set(value):
        raise FeatureRejection("missing_field")
    flags: list[bool] = []
    for name in COUNT_FIELDS:
        flag = value[name]
        if type(flag) is not bool:
            raise FeatureRejection("invalid_field")
        flags.append(flag)
    return flags[0], flags[1], flags[2], flags[3]
