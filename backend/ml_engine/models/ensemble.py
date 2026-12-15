"""
[INPUT]: depends on Torch, the LSTM, Transformer and GNN encoders, and a checkpoint path or seekable binary stream
[OUTPUT]: provides WorldModelEnsemble and raw class scores for each rollout step
[POS]: combines model encoders and advances the state sequence through the learned transition
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, BinaryIO

import torch
import torch.nn as nn

from ml_engine.models.lstm_model import LSTMModel
from ml_engine.models.transformer_model import TransformerModel
from ml_engine.models.gnn_model import GNNModel


class WorldModelEnsemble(nn.Module):
    """Ensemble world model: LSTM (35%) + Transformer (35%) + GNN (30%).

    Given a sequence of state vectors + graph snapshot, each backbone
    produces a 64-dim latent. The ensemble averages them with learned weights.
    """

    def __init__(self, cfg: Any, *, checkpoint: str | Path | BinaryIO | None = None):
        super().__init__()
        self.lstm = LSTMModel(cfg)
        self.transformer = TransformerModel(cfg)
        self.gnn = GNNModel(cfg)

        # Project each to same dim
        lstm_out = cfg.lstm_hidden * 2
        tf_out = cfg.tf_embed_dim
        gnn_out = cfg.gnn_hidden
        latent_dim = 64

        self.lstm_proj = nn.Linear(lstm_out, latent_dim)
        self.tf_proj = nn.Linear(tf_out, latent_dim)
        self.gnn_proj = nn.Linear(gnn_out, latent_dim)
        self.norm = nn.LayerNorm(latent_dim)

        # Attack-stage classifier head
        self.classifier = nn.Sequential(
            nn.Linear(latent_dim, 128),
            nn.ReLU(),
            nn.Dropout(0.3),
            nn.Linear(128, 8),   # 8 MITRE stages
        )
        self._weights = nn.Parameter(torch.tensor(cfg.weights))

        # Learned dynamics model transition S_{t+1} = f(latent, S_t)
        self.state_proj = nn.Sequential(
            nn.Linear(latent_dim + cfg.state_dims, 64),
            nn.GELU(),
            nn.Linear(64, cfg.state_dims),
            nn.Sigmoid(),
        )

        self._load_checkpoint_if_exists(checkpoint)

    def _load_checkpoint_if_exists(self, checkpoint: str | Path | BinaryIO | None = None) -> None:
        if checkpoint is None:
            ckpt_dir = Path(__file__).resolve().parent.parent / "checkpoints"
            names = ("baseline_weights.pt", "ensemble.pt", "model.pt")
            checkpoint = next((ckpt_dir / name for name in names if (ckpt_dir / name).is_file()), None)
            if checkpoint is None:
                expected = ", ".join(f"ml_engine/checkpoints/{name}" for name in names)
                raise FileNotFoundError(f"Ensemble checkpoint missing. Expected one of: {expected}")
        state_dict = torch.load(checkpoint, map_location="cpu", weights_only=True)
        self.load_state_dict(state_dict, strict=True)

    def encode(self, seq: torch.Tensor, x_graph: torch.Tensor | None = None,
               edge_index: torch.Tensor | None = None, batch: torch.Tensor | None = None) -> torch.Tensor:
        """Encode state sequence + graph into 64-dim latent vector.

        seq: (B, T, state_dims)
        x_graph: (N, state_dims) — node features for GNN (optional)
        edge_index: (2, E)
        batch: (N,) — graph batch assignment
        """
        h_l = self.lstm_proj(self.lstm(seq))
        h_t = self.tf_proj(self.transformer(seq))
        h_g = self.gnn_proj(self.gnn(x_graph, edge_index, batch)) if x_graph is not None else h_l.new_zeros(h_l.shape)
        w = torch.softmax(self._weights, dim=0)
        latent = w[0] * h_l + w[1] * h_t + w[2] * h_g
        return self.norm(latent)

    def forward(self, seq: torch.Tensor, x_graph: torch.Tensor | None = None,
                edge_index: torch.Tensor | None = None, batch: torch.Tensor | None = None) -> tuple[torch.Tensor, torch.Tensor]:
        """Returns (logits, latent)."""
        latent = self.encode(seq, x_graph, edge_index, batch)
        logits = self.classifier(latent)
        return logits, latent

    @torch.no_grad()
    def rollout(self, seq: torch.Tensor, x_graph: torch.Tensor | None = None,
                edge_index: torch.Tensor | None = None, batch: torch.Tensor | None = None,
                k: int = 5, gamma: float = 0.9) -> list[dict]:
        """K-step forward rollout: autoregressive forward simulation.

        Each predicted state S_{t+1} becomes the next input in the sliding window.
        Class scores are raw softmax outputs. The legacy display strength decays as gamma^step.
        """
        results = []
        current_seq = seq.clone()

        for step in range(k):
            logits, latent = self(current_seq, x_graph, edge_index, batch)
            probs = torch.softmax(logits, dim=-1)
            if not torch.isfinite(probs).all() or not torch.isfinite(latent).all():
                raise ValueError("Forecast model returned nonfinite scores or latent features")
            conf, cls_idx = probs.max(dim=-1)
            confidence = float((conf * (gamma ** step)).clamp(0.0, 1.0).item())
            results.append({
                "step": step + 1,
                "predicted_class": int(cls_idx.item()),
                "probability": round(confidence, 3),
                "latent_vector": latent.squeeze(0).cpu().tolist()[:8],
                "confidence_raw": round(float(conf.item()), 3),
                "class_scores": probs.squeeze(0).tolist(),
            })
            # True forward transition: predict next 32-dim state S_{t+1}
            last_state = current_seq[:, -1, :]
            cat_input = torch.cat([latent, last_state], dim=-1)
            next_state = self.state_proj(cat_input).unsqueeze(1)
            current_seq = torch.cat([current_seq[:, 1:, :], next_state], dim=1)

        return results
