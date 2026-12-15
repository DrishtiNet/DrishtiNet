"""
[INPUT]: depends on the caller's artifact SHA-256 and topology availability
[OUTPUT]: provides make_model_contract and the v1 temporal feature order
[POS]: defines the CPU baseline metadata used by the production forecast adapter
[PROTOCOL]: Update this header on change, then check AGENTS.md

For drishtinet-temporal-v1, FeatureExtractor._to_vector defines the 32 slots
below and ForecastConfig.state_dims defaults to 32. FeatureExtractor.extract
groups consecutive flows into chunks of up to 10 and emits one float32 row per
chunk. WorldModelEngine.forecast adds a batch axis and passes a float32 tensor
of shape (1, window_count, 32) to rollout with temporal input alone.
The served artifact's training-time preprocessing remains unverified.
"""

FLOWS_PER_WINDOW = 10
MAX_TEMPORAL_WINDOWS = 512
MAX_FORECAST_CSV_ROWS = FLOWS_PER_WINDOW * MAX_TEMPORAL_WINDOWS
CSV_ROW_LIMIT_ERROR = f"Capture exceeds the forecast model's {MAX_FORECAST_CSV_ROWS:,}-row limit"
FORECAST_INPUT_ERRORS = ("No flows extracted", "Traffic contains nonfinite feature values", CSV_ROW_LIMIT_ERROR)


TEMPORAL_FEATURE_ORDER = (
    "n_active",
    "n_new",
    "n_closed",
    "mean_duration",
    "mean_bytes",
    "total_bytes",
    "bytes_per_sec",
    "pps",
    "syn_ratio",
    "ack_ratio",
    "fin_ratio",
    "rst_ratio",
    "psh_ratio",
    "port_scan_score",
    "syn_flood",
    "ack_flood",
    "retransmission",
    "unique_src",
    "unique_dst",
    "new_conns_per_sec",
    "failed_conns",
    "mean_ttl",
    "tcp_window",
    "payload_entropy",
    "dst_port_entropy",
    "src_port_entropy",
    "flow_iat_std",
    "dst_diversity",
    "src_diversity",
    "anomaly_composite",
    "risk_composite",
    "time_of_day_normed",
)


def make_model_contract(artifact_sha256: str, *, topology_available: bool) -> dict:
    """Return v1 forecast metadata with an explicit temporal-only fallback."""
    return {
        "schema_version": 1,
        "model_id": "drishtinet-baseline-cpu",
        "artifact_sha256": artifact_sha256,
        "feature_schema": "drishtinet-temporal-v1",
        "graph_schema": None,
        "graph_mode": "temporal_only",
        "graph_reason": "unverified_topology_contract" if topology_available else "no_topology",
        "score_semantics": "uncalibrated_score",
    }
