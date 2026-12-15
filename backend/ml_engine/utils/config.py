"""Configuration for the ML forecasting engine."""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class ForecastConfig:
    """Hyperparameters for NetSentinel AI world model."""
    # State vector
    state_dims: int = 32
    # Sequence
    sequence_length: int = 10          # flow windows per prediction
    k_steps: int = 5                   # forward rollout horizon
    confidence_decay: float = 0.9      # gamma^k per step
    # LSTM
    lstm_hidden: int = 128
    lstm_layers: int = 2
    lstm_dropout: float = 0.3
    # Transformer
    tf_embed_dim: int = 256
    tf_heads: int = 8
    tf_layers: int = 6
    tf_ff_dim: int = 512
    # GNN
    gnn_hidden: int = 64
    gnn_layers: int = 2
    gnn_heads: int = 4
    # Ensemble weights
    w_lstm: float = 0.35
    w_transformer: float = 0.35
    w_gnn: float = 0.30
    # Feature extraction
    time_window_sec: float = 60.0
    # Thresholds
    infiltration_threshold: float = 0.7
    # Device
    device: str = "cpu"  # "cuda" / "mps" / "cpu"

    @property
    def weights(self) -> list[float]:
        return [self.w_lstm, self.w_transformer, self.w_gnn]
