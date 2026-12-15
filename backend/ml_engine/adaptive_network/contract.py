"""
[INPUT]: None. This module freezes the danie-counter-v1 constants.
[OUTPUT]: Provides the feature order, numeric bounds, fixture policy defaults, and contract digest.
[POS]: Identity of the counter-only D profile inside ml_engine.adaptive_network.
[PROTOCOL]: Update this header on change, then check AGENTS.md

The fifth feature is log1p(tx_bytes) - log1p(rx_bytes). It uses absolute byte
counts from one window, so two windows with the same byte ratio and different
magnitudes are not equal. Rates use bytes/s and packets/s. All logs are natural.
"""
from __future__ import annotations

import hashlib
from typing import Final

from ml_engine.adaptive_network.jsonutil import canonical_json

CONTRACT_ID: Final = "danie-counter-v1"
BUNDLE_SCHEMA: Final = "danie-reference-bundle-v1"
REPLAY_MANIFEST_SCHEMA: Final = "danie-replay-manifest-v1"
REPLAY_REPORT_SCHEMA: Final = "danie-replay-report-v1"
PROFILE_D: Final = "D"
MODEL_ID: Final = "danie-counter-v1"

FEATURE_ORDER: Final = (
    "log1p_rx_bytes_per_s",
    "log1p_tx_bytes_per_s",
    "log1p_rx_packets_per_s",
    "log1p_tx_packets_per_s",
    "log1p_byte_count_ratio",
)
FEATURE_UNITS: Final = (
    "nat(bytes_per_second)",
    "nat(bytes_per_second)",
    "nat(packets_per_second)",
    "nat(packets_per_second)",
    "nat(absolute_byte_count_ratio)",
)
COUNT_FIELDS: Final = ("rx_bytes", "tx_bytes", "rx_packets", "tx_packets")
TX_RATE_FEATURES: Final = ("log1p_tx_bytes_per_s", "log1p_tx_packets_per_s")

# 1e-6 is exact as a decimal token. The float is the common binary value of that token.
EPSILON_TEXT: Final = "1e-6"
EPSILON: Final = float(EPSILON_TEXT)
MAD_SCALE_TEXT: Final = "1.4826"
MAD_SCALE: Final = float(MAD_SCALE_TEXT)
Z_CAP: Final = 12
MIN_REFERENCE: Final = 120
MAX_REFERENCE: Final = 2048
MAX_COUNT: Final = (1 << 63) - 1
MAX_TIMESTAMP_MS: Final = (1 << 53) - 1
MAX_BUNDLE_BYTES: Final = 1 << 20
MAX_CONTEXTS: Final = 32
UNIFORM_WEIGHTS: Final = (1, 1, 1, 1, 1)
EPSILONS: Final = (EPSILON, EPSILON, EPSILON, EPSILON, EPSILON)

# Fixture policy only. These are not calibrated operating points.
FIXTURE_POLICY_NAME: Final = "fixture-k-of-n-v1"
FIXTURE_K: Final = 2
FIXTURE_N: Final = 3
FIXTURE_ALERT_TEXT: Final = "0.5"
FIXTURE_CLEAR_TEXT: Final = "0.25"
FIXTURE_ALERT: Final = float(FIXTURE_ALERT_TEXT)
FIXTURE_CLEAR: Final = float(FIXTURE_CLEAR_TEXT)

CLOCK_VALUES: Final = frozenset({"known", "unknown", "unavailable", "bounded_uncertainty"})
COVERAGE_VALUES: Final = frozenset({"observed_complete", "observed_partial", "unavailable"})
COVERAGE_REASON_VALUES: Final = frozenset({
    "gap",
    "truncation",
    "kernel_loss",
    "drop",
    "clock_uncertainty",
    "partial_fields",
    "validation_uncertainty",
    "tuple_overflow",
    "queue_loss",
    "scope_limited",
})
SCORE_SEMANTICS: Final = "bounded_robust_deviation"
STATUSES: Final = frozenset({
    "warming",
    "normal_score",
    "anomaly_candidate",
    "abstain",
    "unavailable",
})


def contract_document() -> dict[str, object]:
    """Return the frozen feature contract. The digest covers this document only."""
    return {
        "schema": CONTRACT_ID,
        "model_id": MODEL_ID,
        "profile": PROFILE_D,
        "feature_order": list(FEATURE_ORDER),
        "units": list(FEATURE_UNITS),
        "transform": "natural_log1p",
        "ratio_dependency": "absolute_byte_counts_not_rates",
        "count_fields": list(COUNT_FIELDS),
        "count_min": 0,
        "count_max": MAX_COUNT,
        "timestamp_unit": "utc_unix_milliseconds",
        "interval": "half_open_[start,end)",
        "duration": "(interval_end_ms-interval_start_ms)/1000_seconds",
        "epsilon_per_feature": [EPSILON_TEXT] * len(FEATURE_ORDER),
        "mad_scale": MAD_SCALE_TEXT,
        "z_cap": Z_CAP,
        "min_reference": MIN_REFERENCE,
        "max_reference": MAX_REFERENCE,
        "weights": list(UNIFORM_WEIGHTS),
        "clock_required_for_score": "known",
        "coverage_required_for_score": "observed_complete",
        "graph_features": False,
        "predictive_residual": False,
        "score_semantics": SCORE_SEMANTICS,
        "fixture_policy": {
            "name": FIXTURE_POLICY_NAME,
            "qualified": False,
            "k": FIXTURE_K,
            "n": FIXTURE_N,
            "alert_threshold": FIXTURE_ALERT_TEXT,
            "clear_threshold": FIXTURE_CLEAR_TEXT,
        },
    }


def contract_sha256() -> str:
    """Stable fingerprint of the feature contract."""
    return hashlib.sha256(canonical_json(contract_document())).hexdigest()
