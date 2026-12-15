"""
[INPUT]: Uses Torch and the maximum temporal window count in the serving contract.
[OUTPUT]: Provides the transformer encoder and its positional encoding.
[POS]: Encodes temporal input for the local forecast ensemble.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

from typing import Any

import torch
import torch.nn as nn

from ml_engine.forecast_contract import MAX_TEMPORAL_WINDOWS


class PositionalEncoding(nn.Module):
    def __init__(self, d_model: int, max_len: int = MAX_TEMPORAL_WINDOWS):
        super().__init__()
        pe = torch.zeros(max_len, d_model)
        pos = torch.arange(0, max_len).unsqueeze(1).float()
        div = torch.exp(torch.arange(0, d_model, 2).float() * -(torch.log(torch.tensor(10000.0)) / d_model))
        pe[:, 0::2] = torch.sin(pos * div)
        pe[:, 1::2] = torch.cos(pos * div)
        self.register_buffer("pe", pe.unsqueeze(0))

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return x + self.pe[:, : x.size(1)]


class TransformerModel(nn.Module):
    """Transformer encoder for multi-stage attack chain detection.

    Architecture:
        input:  (batch, seq_len, state_dims)
        → Linear → Embed (embed_dim)
        → PositionalEncoding
        → TransformerEncoder (6 layers, 8 heads, 256-dim)
        → mean-pool + LayerNorm + Dropout
        → output: (batch, embed_dim)
    """

    def __init__(self, cfg: Any):
        super().__init__()
        self.proj = nn.Linear(cfg.state_dims, cfg.tf_embed_dim)
        self.posenc = PositionalEncoding(cfg.tf_embed_dim)
        encoder_layer = nn.TransformerEncoderLayer(
            d_model=cfg.tf_embed_dim,
            nhead=cfg.tf_heads,
            dim_feedforward=cfg.tf_ff_dim,
            batch_first=True,
        )
        self.encoder = nn.TransformerEncoder(encoder_layer, num_layers=cfg.tf_layers)
        self.norm = nn.LayerNorm(cfg.tf_embed_dim)
        self.dropout = nn.Dropout(0.1)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        """x: (B, T, state_dims) → (B, embed_dim)"""
        z = self.posenc(self.proj(x))
        out = self.encoder(z)
        pooled = out.mean(dim=1)
        return self.norm(self.dropout(pooled))
