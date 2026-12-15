"""2-layer LSTM dynamics model — sequential attack pattern capture."""
from __future__ import annotations

from typing import Any

import torch
import torch.nn as nn


class LSTMModel(nn.Module):
    """Bidirectional LSTM for sequential flow-window encoding.

    Architecture:
        input:  (batch, seq_len, state_dims)
        → LSTM (2-layer, 128 hidden, bidirectional)
        → LayerNorm + Dropout(0.3)
        → output: (batch, lstm_hidden * 2)
    """

    def __init__(self, cfg: Any):
        super().__init__()
        self.hidden = cfg.lstm_hidden
        self.layers = cfg.lstm_layers
        self.dropout = nn.Dropout(cfg.lstm_dropout)

        self.lstm = nn.LSTM(
            input_size=cfg.state_dims,
            hidden_size=self.hidden,
            num_layers=self.layers,
            batch_first=True,
            bidirectional=True,
            dropout=cfg.lstm_dropout if self.layers > 1 else 0.0,
        )
        self.norm = nn.LayerNorm(self.hidden * 2)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        """x: (B, T, state_dims) → (B, hidden*2)"""
        out, _ = self.lstm(x)
        # take last timestep
        last = out[:, -1, :]
        return self.norm(self.dropout(last))
