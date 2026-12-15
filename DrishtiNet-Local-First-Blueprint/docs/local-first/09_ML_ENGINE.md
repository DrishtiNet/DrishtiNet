# 09 / Predictive ML: correctness, research and model lifecycle

## Baseline and immediate fixes

`backend/ml_engine/` is used by `backend/app/api/forecast.py`. It currently loads `baseline_weights.pt`, extracts 32-dimensional state sequences and rolls forward five steps. `backend/ml/` has separate 27-feature classifiers and three-horizon forecasters. These are not interchangeable. In the active engine GNN tensors are not passed; classifier confidence is reused as risk; attribution uses mean absolute gradients. Treat these as correctness gaps, not marketing features.

| Recorded artifact | What it actually reports |
|---|---|
| `backend/ml/artifacts/training_metadata.json` | classification F1: LSTM 0.6361, Transformer 0.6361, GNN 0.8181, fusion 0.6442 |
| `backend/ml/artifacts/forecaster_metadata.json` | separate 3-step task: LSTM overall macro F1 0.9107, Transformer 0.9087; metadata describes chronological split |
| `backend/ml_engine/checkpoints/baseline_weights.pt` | committed active checkpoint; independently reproduced performance not established by reviewed artifacts |

Do not transfer these numbers to the active model or repeat README's 42.2 million flows, F1 >=0.94, or inference latency claim without reproducible evidence. Metadata is historical, not a new evaluation.

## Serving contract

Define `FeatureSchema` (version, order, units, dtype, time window, scaler hash, missingness handling), `GraphSchema`, `LabelSchema`, `ModelManifest` (checkpoint hash, architecture, training-data provenance, dependency versions, horizon units, calibration artifact, approved metrics), `PredictionResult` and `AttributionResult`. Select one production serving adapter; preserve old models for research comparisons and compatibility, not divergent public outputs. Model package loader verifies manifest, artifact checksum and shape, strict state dict, supported device and version. Do not load arbitrary uploaded model artifacts or untrusted pickle/joblib files. Report model unavailable instead of silently using random weights or mock outputs.

### Threat probability and forecast semantics

- Distinguish detection probability of a current condition, conditional future-class probability and business impact. For mutually exclusive calibrated classes with a defined normal class, threat probability can be `1 - P(normal)`; multi-label models require a separately defined mapping. Use held-out calibration, never top-class confidence as threat probability.
- Define one forecast step in real units (e.g., a measured 60-second window if training supports it). Horizon must match trained label alignment. No invented attack timeline or guaranteed future attack. Return per-horizon class distribution, risk calibration status, confidence interval or clearly identified uncertainty measure, sample/coverage, timestamp and model version.
- Normal, no data, out-of-distribution, model unavailable and low confidence are separate states. Low-risk/benign must never create an automatic mitigation. Class-to-MITRE mapping is indicative and evidence-linked, not proof of observed tactic.
- Fix graph inputs: generate scoped graph snapshot at or before observation cutoff, deterministic node ordering, verified feature dimensions, edge timestamps and masks. Compare graph-aware vs temporal-only on held-out data. If graph missing, serve an explicitly validated temporal fallback or `insufficient_evidence`, not silent zero branch labeled full ensemble. Avoid reusing stale graph as if updated in rollout.
- Train transition model against actual future states or explicitly label scenario-generated transitions; evaluate multi-step error accumulation. Learn fusion weights with documented normalization; do not claim exact percentages when learned softmax weights differ.

## Data and evaluation protocol

1. Inventory provenance and license of each dataset, checkpoint, scaler and generated scenario. Document download instructions, checksums, original IDs, date, source, labels, permitted use and transformation. Never commit raw customer data. Synthetic data may test pipelines but is not evidence of live generalization.
2. Split by time AND scenario/capture/host group where needed; prevent same-flow or overlapping window leakage, fit preprocessing only on training partition, leave buffer at boundaries, deduplicate before split. Hold out a genuinely independent capture or environment; report if not available.
3. Compare naive persistence/base rate, rule baseline, temporal model, graph model and fusion on same data and horizon. Provide ablation of graph, temporal features and transition. Use fixed seed and multiple runs where feasible.
4. Report per-class precision/recall, macro/weighted F1, PR-AUC for rare threats, confusion matrices, false alert rate per device/time, calibration (Brier/ECE with binning described), horizon-specific performance and coverage/abstention. Report denominators, uncertainty and class imbalance. Track p50/p95 latency, throughput and memory on named hardware and batch sizes.
5. Select thresholds on validation with security-team false-alert budget, evaluate once on frozen test, log threshold/model version. No threshold tuning on test. Candidate quality target must be set from measured baseline; release only if agreed risk and calibration criteria are met or label experimental.
6. Run drift and data-quality monitoring (missingness, feature distribution, alert volume, OOD, calibration when labels arrive). Human feedback needs review; no automatic retraining from untrusted labels. Keep rollback to last validated model and reproduce via locked environment and manifest.

## Explainability and safety

Rename `ShapExplainer` output to gradient saliency if retaining implementation. Add actual SHAP only if appropriate to the architecture, background sample and validation; don't call saliency SHAP. Return feature name/unit, sign where method supports it, relative score, horizon, model version and explanation limitations. Test stability and fidelity with perturbations. Failed explanation is `unavailable`, not zero contribution. Verify saliency doesn't require mutable gradients on a shared concurrent model; isolate or serialize explanation work. Use `eval()` and inference/no-grad where appropriate.

No model directly executes commands, changes a network or declares a breach. LLM advice is structured, schema-validated and evidence-cited, with user confirmation and allowed actions; telemetry strings are untrusted. Desktop release uses local validated models and blocks external inference. Separate model recommendation from financial estimate. Do not send capture data or secret identifiers to external providers by default.

## ML subtasks (mapped to L03, L14 and L15 in the main roadmap)

- ML-01 correct benign risk, unknown scenario and exact asset matching; regression tests.
- ML-02 define feature/model/result contracts and checksum manifest; choose serving adapter with documented compatibility.
- ML-03 integrate actual topology or explicit validated temporal fallback; feature and graph golden tests.
- ML-04 reproduce evaluation with leakage controls, calibration and comparison; publish model card and exact commands/results.
- ML-05 bounded on-device inference, resource limits, versioned local model rollout and rollback; only enable validated capabilities for local-first pilot.

## Local inference release contract

Start CPU-only PyTorch with pinned, bundled dependencies. Lazy-load weights, cap threads and queued inference (initially one heavy job concurrently), keep progress/cancel responsive, report measured memory. Separate detection from forecasting and display experimental capability until model gates pass. Consider ONNX Runtime only after export, numerical and class/threshold parity, representative feature windows and benchmark on each supported CPU/architecture; do not assume graph ops export. Keep original validated runtime as rollback. No mandatory GPU or downloaded weights. Model manifest includes architecture/OS compatibility, required memory and artifact size. Verify signature and checksum before loading; a bundled model that has no clear redistribution rights is not a commercial release artifact. An optional model pack can be manually imported from trusted signed release, not arbitrary Python or executable checkpoints.

Acceptance: run offline on clean machine with valid, missing, corrupt and incompatible model; check deterministic fixture predictions within documented tolerance; benign input must not generate mitigation, unknown/empty must not become normal, graph absent must show fallback; test cancellation, memory ceiling, thread cap and UI responsiveness. Measure actual per-window and per-horizon quality and latency on reference hardware. Do not enable or promote a model solely because it loads.
