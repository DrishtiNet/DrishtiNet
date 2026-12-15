"""
[INPUT]: Uses CPU Torch, the ensemble's strict checkpoint loader, and the bundled baseline weights.
[OUTPUT]: main returns the exit status for the checkpoint load and synthetic PyG forward pass.
[POS]: Runs only when the sidecar selects model smoke mode.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
import sys


def main() -> int:
    try:
        import torch

        from ml_engine.production_forecast import verified_baseline

        with verified_baseline() as engine, torch.inference_mode():
            config = engine.cfg
            nodes = torch.zeros((2, config.state_dims), dtype=torch.float32, device="cpu")
            nodes[0, 0] = 1.0
            nodes[1, 1] = 1.0
            edges = torch.tensor([[0, 1], [1, 0]], dtype=torch.long, device="cpu")
            embedding = engine.ensemble.gnn(nodes, edges)
            if (
                embedding.device.type != "cpu"
                or embedding.shape != (1, config.gnn_hidden)
                or not torch.isfinite(embedding).all().item()
            ):
                raise RuntimeError("Expected a finite CPU graph embedding with the configured shape")
    except Exception as exc:
        detail = str(exc).partition("\n")[0]
        print(f"CPU model smoke failed ({type(exc).__name__}). {detail}", file=sys.stderr)
        return 1

    print("CPU model smoke passed. Loaded baseline_weights.pt and ran PyG GATConv on CPU.")
    return 0
