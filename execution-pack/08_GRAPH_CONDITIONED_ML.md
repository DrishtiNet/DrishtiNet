# 08 | Graph-conditioned predictive inference

**IDs:** ML01–ML06. **Depends on:** applicable evidence contracts from 03, 06 and 07; synthetic disposable graph fixtures may establish source behavior before native data qualification. Read `backend/ml_engine/production_forecast.py`, the served engine/checkpoint, feature extraction and L14–L15 contracts. Baseline production forecast is experimental and temporal-only; a topology checkpoint save time is not an observation timestamp.

## Execute

- **ML01 Lineage:** identify the actual served checkpoint and model architecture; trace temporal feature order, normalization, training/inference preprocessing, graph branch, output classes, prediction steps and artifact digest. Do not assume all named LSTM, Transformer or GNN modules are trained/served. Preserve existing verified CPU adapter.
- **ML02 Evidence alignment:** define bounded, versioned graph inputs from scoped observations at or before the prediction cutoff. Bind exact asset identity, node features, edge indices, edge/source provenance, time, graph freshness and coverage. Reject cross-workspace, post-cutoff or incompatible evidence. Unknown times and missing features stay unknown, not fabricated.
- **ML03 Model integration:** use the graph branch only if the actual artifact and model contract support it. Implement the correct tensor construction and inference path, shape/resource validation and deterministic tests. If the checkpoint lacks a compatible trained graph path, preserve temporal-only inference and explicitly record the training/artifact prerequisite; do not attach random weights or fake graph scores.
- **ML04 Fallback:** label graph-conditioned, temporal-only, unavailable and insufficient-evidence results accurately. Preserve fixes for benign scoring, exact asset matching and gradient saliency labeling. Never equate classification confidence with a probability of a future attack.
- **ML05 Native workflow:** expose bounded user-facing model mode, evidence coverage, cutoff, artifact provenance and limitations. Core forecasting remains independent from generative AI, BYOK and a hosted backend.
- **ML06 Regression:** fixtures cover valid topology, missing graph, incompatible checkpoint, mismatched scope, stale/post-cutoff data, shape/size errors, isolated nodes and deterministic fallback. Test model resource limits, cancellation and failure handling where supported. Measure CPU inference with the actual served artifact when available.

## Acceptance

- The served model consumes valid graph evidence only when its actual artifact supports that input; no fabricated topology or random substitute weights.
- The temporal fallback works and explicitly identifies missing or unusable evidence.
- Model output and UI show verified provenance and experimental limitations. No unvalidated timing or accuracy claim.
- Source and actual model inference tests are distinguishable; missing artifacts are explicit blockers.

**Handoff:** 09_MODEL_EVALUATION.md. If the model cannot be promoted, continue Twin and Copilot work on verified deterministic evidence.
