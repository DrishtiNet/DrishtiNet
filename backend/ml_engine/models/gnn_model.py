"""GNN/TGAT dynamics model — graph topology-aware attack prediction."""
from __future__ import annotations

from typing import Any

import torch
import torch.nn as nn


class GNNModel(nn.Module):
    """Graph Attention Network for host-to-host lateral movement detection.

    Uses GATConv layers to encode per-IP node features and per-flow edge features.
    Mean-pools node embeddings to a 64-dim graph-level vector.
    """

    def __init__(self, cfg: Any):
        super().__init__()
        from torch_geometric.nn import GATConv, global_mean_pool, BatchNorm

        hidden = cfg.gnn_hidden
        self.conv1 = GATConv(cfg.state_dims, hidden, heads=cfg.gnn_heads, dropout=0.1)
        self.conv2 = GATConv(hidden * cfg.gnn_heads, hidden, heads=1, dropout=0.1)
        self.bn1 = BatchNorm(hidden * cfg.gnn_heads)
        self.bn2 = BatchNorm(hidden)
        self.norm = nn.LayerNorm(hidden)
        self.dropout = nn.Dropout(0.2)

    def forward(self, x: torch.Tensor, edge_index: torch.Tensor, batch: torch.Tensor | None = None) -> torch.Tensor:
        """x: (N, state_dims), edge_index: (2, E) → (batch, hidden)"""
        x = torch.nn.functional.elu(self.bn1(self.conv1(x, edge_index)))
        x = torch.nn.functional.elu(self.bn2(self.conv2(x, edge_index)))
        from torch_geometric.nn import global_mean_pool
        g = global_mean_pool(x, batch)
        return self.norm(self.dropout(g))
