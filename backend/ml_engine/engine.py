"""
[INPUT]: depends on a local capture, the bundled world model, and the MITRE class map
[OUTPUT]: provides bounded temporal input preparation and experimental forecasts with coverage and gradient saliency
[POS]: runs temporal inference and collects observed hosts from the same request
[PROTOCOL]: Update this header on change, then check GEMINI.md
"""
from __future__ import annotations

from typing import TYPE_CHECKING, Any, BinaryIO

from ml_engine.explainability.gradient_saliency import GradientSaliencyExplainer
from ml_engine.feature_extraction.extractor import FeatureExtractor, ForecastRowLimitError
from ml_engine.forecast_contract import MAX_FORECAST_CSV_ROWS, MAX_TEMPORAL_WINDOWS
from ml_engine.mitre_mapper.mapper import CLASS_NAMES, MitreMapper
from ml_engine.models.ensemble import WorldModelEnsemble
from ml_engine.utils.config import ForecastConfig

_NORMAL_CLASS = CLASS_NAMES.index("NORMAL")

if TYPE_CHECKING:
    from torch import Tensor


class ForecastInputError(ValueError):
    """The capture does not provide a usable bounded temporal input."""


def non_normal_score(class_scores: list[float]) -> float:
    if len(class_scores) != len(CLASS_NAMES):
        raise ValueError("Forecast model returned an incompatible class distribution")
    return 1.0 - class_scores[_NORMAL_CLASS]


class WorldModelEngine:
    """Run temporal rollouts over the supplied capture."""

    def __init__(self, cfg: ForecastConfig | None = None, *, checkpoint: BinaryIO | None = None):
        self.cfg = cfg or ForecastConfig()
        self.ensemble = WorldModelEnsemble(self.cfg, checkpoint=checkpoint).eval()
        self.mitre = MitreMapper()
        self.saliency = GradientSaliencyExplainer(self.ensemble)

    def temporal_input(
        self, *, pcap_path: str | None = None, csv_path: str | None = None
    ) -> tuple[Tensor, list[dict]]:
        """Prepare the same bounded temporal input for serving and offline evaluation."""
        import torch

        extractor = FeatureExtractor(self.cfg, max_csv_rows=MAX_FORECAST_CSV_ROWS)
        try:
            state_sequence = extractor.extract(pcap_path=pcap_path, csv_path=csv_path)
        except ForecastRowLimitError as exc:
            raise ForecastInputError(str(exc)) from None
        if state_sequence is None or len(state_sequence) == 0:
            raise ForecastInputError("No flows extracted")
        seq_tensor = torch.as_tensor(state_sequence, dtype=torch.float32)
        if seq_tensor.dim() == 2:
            seq_tensor = seq_tensor.unsqueeze(0)
        if (
            seq_tensor.ndim != 3
            or seq_tensor.shape[0] != 1
            or not 1 <= seq_tensor.shape[1] <= MAX_TEMPORAL_WINDOWS
            or seq_tensor.shape[-1] != self.cfg.state_dims
        ):
            raise ValueError("Forecast feature sequence does not match the model input")
        if not torch.isfinite(seq_tensor).all():
            raise ForecastInputError("Traffic contains nonfinite feature values")
        return seq_tensor, extractor.last_flows

    def forecast(self, pcap_path: str | None = None, csv_path: str | None = None) -> dict[str, Any]:
        """Extract capture features, run inference, and explain the first step."""
        try:
            seq_tensor, observed_flows = self.temporal_input(pcap_path=pcap_path, csv_path=csv_path)
        except ForecastInputError as exc:
            return {"error": str(exc)}

        rollout = self.ensemble.rollout(
            seq_tensor,
            k=self.cfg.k_steps,
            gamma=self.cfg.confidence_decay,
        )
        if not rollout:
            raise ValueError("Forecast model returned no rollout steps")

        observed_hosts: dict[str, None] = {}
        for flow in observed_flows[:150]:
            for address in (flow.get("src") or flow.get("src_ip"), flow.get("dst") or flow.get("dst_ip")):
                host = str(address).strip() if address else ""
                if host.casefold() not in ("", "none", "null"):
                    observed_hosts[host] = None

        mapped_steps = []
        mitre_techniques: list[str] = []
        for step in rollout:
            class_index = step["predicted_class"]
            class_scores = step["class_scores"]
            if len(class_scores) != len(CLASS_NAMES) or not 0 <= class_index < len(CLASS_NAMES):
                raise ValueError("Forecast model returned an incompatible class distribution")
            confidence = class_scores[class_index]
            threat_score = non_normal_score(class_scores)
            mitre_info = None
            if class_index != _NORMAL_CLASS:
                mitre_info = self.mitre.map(class_index, confidence)
                technique = mitre_info["technique_id"]
                if technique not in mitre_techniques:
                    mitre_techniques.append(technique)
            mapped_steps.append({
                "step": step["step"],
                "predicted_class": CLASS_NAMES[class_index],
                "probability": step["probability"],
                "prediction_confidence": confidence,
                "confidence_raw": confidence,
                "threat_score": threat_score,
                "latent_vector": step["latent_vector"],
                "mitre": mitre_info,
            })

        primary = mapped_steps[0]
        primary_mitre = primary["mitre"]
        features = self.saliency.explain(seq_tensor, rollout[0]["predicted_class"])

        return {
            "risk_score": primary["threat_score"],
            "threat_probability": None,
            "prediction_confidence": primary["prediction_confidence"],
            "calibration_status": "uncalibrated",
            "graph_coverage": "unavailable",
            "input_coverage": {"observed_flows": len(observed_flows), "flow_windows": seq_tensor.shape[1]},
            "risk_level": primary_mitre["risk_level"].upper() if primary_mitre else "LOW",
            "predicted_tactic": primary_mitre["tactic_id"] if primary_mitre else "Normal Traffic",
            "rollout_steps": mapped_steps,
            "attribution": {
                "method": "gradient_saliency",
                "status": "available" if features else "unavailable",
                "features": features,
                "step": primary["step"],
            },
            "recommended_action": "NONE",
            "affected_hosts": list(observed_hosts)[:6],
            "mitre_techniques": mitre_techniques,
        }

