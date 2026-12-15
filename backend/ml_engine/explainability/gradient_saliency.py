"""
[INPUT]: depends on Torch and the forecast ensemble's initial classifier logit
[OUTPUT]: provides GradientSaliencyExplainer to rank normalized input sensitivities
[POS]: attributes the first rollout step without accumulating shared model gradients
[PROTOCOL]: Update this header on change, then check GEMINI.md
"""
from __future__ import annotations

import logging
from typing import Any

import torch

logger = logging.getLogger("ml_engine.xai")

# Keep this order aligned with FeatureExtractor._to_vector. The names describe
# normalized model inputs, including fixed placeholders and diversity proxies.
_FEATURE_NAMES = (
    "active_flows_placeholder", "new_flows_placeholder", "closed_flows_placeholder",
    "mean_duration", "mean_bytes", "total_bytes", "bytes_per_sec", "packets_per_sec",
    "syn_ratio", "ack_ratio", "fin_ratio", "rst_ratio", "psh_ratio",
    "port_scan_score", "syn_flood_score", "ack_flood_placeholder", "retransmission_placeholder",
    "unique_src", "unique_dst", "connection_rate_proxy", "failed_connections_placeholder",
    "mean_ttl", "tcp_window", "payload_entropy", "destination_diversity_proxy",
    "source_diversity_proxy", "flow_iat_std", "dst_diversity", "src_diversity",
    "anomaly_composite", "risk_composite", "time_of_day_placeholder",
)


class GradientSaliencyExplainer:
    """Ranks mean absolute input gradients for the selected class logit."""

    def __init__(self, ensemble: Any):
        self.ensemble = ensemble

    def explain(self, sequence: torch.Tensor, class_index: int, top_k: int = 5) -> list[dict]:
        """Return ranked sensitivities, or an empty list when unavailable."""
        try:
            with torch.enable_grad():
                inputs = sequence.detach().requires_grad_(True)
                logits, _ = self.ensemble(inputs)
                (gradients,) = torch.autograd.grad(logits[0, class_index], inputs)
            importance = gradients.abs().mean(dim=(0, 1))
            if not torch.isfinite(importance).all() or importance.max().item() == 0.0:
                return []
            normalized = (importance / importance.max()).tolist()
            ranked = sorted(enumerate(normalized), key=lambda item: -item[1])[:top_k]
            return [
                {
                    "feature": _FEATURE_NAMES[index] if index < len(_FEATURE_NAMES) else f"dim_{index}",
                    "contribution": value,
                }
                for index, value in ranked if value > 0.0
            ]
        except Exception as exc:
            logger.warning("Forecast gradient saliency unavailable (%s)", type(exc).__name__)
            return []
