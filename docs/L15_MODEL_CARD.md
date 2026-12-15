# L15 model card for the bundled CPU forecast

## Served artifact

| Field | Value |
| --- | --- |
| Model ID | `drishtinet-baseline-cpu` |
| Model contract version | `1` |
| Checkpoint | `backend/ml_engine/checkpoints/baseline_weights.pt` |
| Checkpoint size | 15,831,889 bytes |
| Pinned SHA-256 | `6a28b54e756ed9201d14febd16e726bf1c93a4d298eca8af05549ead6df39d03` |
| Runtime | Bundled PyTorch on local CPU |

Desktop preview, desktop capture import, and developer forecast routes share the CPU adapter. It checks the installed checkpoint on every request and verifies the exact bytes before strict, weights-only loading. It admits one forecast at a time and configures at most four Torch intra-op threads. CSV forecasts accept up to 5,120 flow rows and 512 model windows. Missing, changed, or incompatible weights yield model unavailable. [Checkpoint pin](../backend/ml_engine/artifact_integrity.py#L16), [CPU adapter](../backend/ml_engine/production_forecast.py), [inference budget](../backend/ml_engine/inference_budget.py).

## Inputs and outputs

`drishtinet-temporal-v1` groups consecutive flows into windows of up to ten flows and applies the serving extractor's normalization and missing-value defaults. Each window produces one row of 32 ordered `float32` features. The model receives a tensor of shape `(1, window_count, 32)`. [Temporal contract and feature order](../backend/ml_engine/forecast_contract.py#L7), [serving extractor](../backend/ml_engine/feature_extraction/extractor.py).

```text
n_active, n_new, n_closed, mean_duration, mean_bytes, total_bytes, bytes_per_sec, pps,
syn_ratio, ack_ratio, fin_ratio, rst_ratio, psh_ratio, port_scan_score, syn_flood, ack_flood,
retransmission, unique_src, unique_dst, new_conns_per_sec, failed_conns, mean_ttl, tcp_window, payload_entropy,
dst_port_entropy, src_port_entropy, flow_iat_std, dst_diversity, src_diversity, anomaly_composite, risk_composite, time_of_day_normed
```

The rollout returns five model-step horizons, indexed `1` through `5`. The observed windows have no verified elapsed duration, and the steps have no verified alignment to future label windows. `prediction_confidence` is the selected class score. The top-level `risk_score` is the first step's uncalibrated non-normal class score, and `threat_probability` is `null`. Scored results include the model contract, observed flow and window counts, and `evidence_status` of `insufficient_evidence`. An empty capture yields no scored result. [Rollout indexing](../backend/ml_engine/models/ensemble.py#L98), [score and coverage mapping](../backend/ml_engine/engine.py#L63), [L14 serving contract](L14_FORECAST_CONTRACT.md#serving-contract).

The runtime uses `graph_mode` of `temporal_only` and `graph_schema` of `null`. Where the runtime checks workspace topology, a stored connection between two assets in the active workspace yields `unverified_topology_contract`. Its absence yields `no_topology`. Developer sample previews run independently of workspace topology. The predictor receives only temporal inputs in either case. [Fallback metadata](../backend/ml_engine/forecast_contract.py#L51), [L14 topology behavior](L14_FORECAST_CONTRACT.md#serving-contract).

## Intended use and evidence limits

Use the experimental scores to guide human review of local captures from owned or expressly authorized systems. Review the underlying observations and input coverage before interpreting any class score. Evidence is insufficient to confirm an intrusion, establish that traffic is benign, estimate threat probability or time to an event, attribute a prediction to network topology, or trigger automated remediation. Keep a scored normal class distinct from no data, out-of-distribution input, model unavailability, and low confidence when those states are supported. Class-to-MITRE mappings are indicative and require corroborating observations. [L14 score semantics](L14_FORECAST_CONTRACT.md#serving-contract), [Qualification evidence gaps](L19_QUALIFICATION.md#carry-forward-evidence-gaps).

The runtime maps output indices to `NORMAL`, `RECONNAISSANCE`, `INITIAL_ACCESS`, `EXECUTION`, `PERSISTENCE`, `PRIVILEGE_ESCALATION`, `LATERAL_MOVEMENT`, and `EXFILTRATION`. These names describe the serving vocabulary. The checkpoint's training label definitions, label construction and alignment at each horizon, dataset and split provenance, and training-time preprocessing and scaler provenance remain unverified. The pin identifies the checkpoint bytes. Training lineage and model quality require separate evidence. [Serving label map](../backend/ml_engine/mitre_mapper/mapper.py#L28), [Temporal contract](../backend/ml_engine/forecast_contract.py#L7), [Evaluation data and lineage requirements](L15_OFFLINE_EVALUATION.md#freeze-the-candidate-and-data).

## Evaluation and promotion

| Evidence | Status |
| --- | --- |
| Held-out performance metrics for this checkpoint, including per-class and per-horizon results, false alerts, and coverage | Pending |
| Held-out calibration and validated horizon labels | Pending |
| Baseline comparisons and feature ablation | Pending |
| Reference hardware measurements for CPU latency, throughput, peak memory, and behavior at the configured caps | Pending |
| Dataset rights and provenance review, including permitted use and redistribution | Pending |
| Promotion | Blocked pending approved data, independent held-out results, and packaged qualification. |

The historical 27-feature classifiers in `backend/ml/` report F1 of 0.6361 for LSTM, 0.6361 for Transformer, 0.8181 for GNN, and 0.6442 for fusion. The separate three-step forecasters report overall macro F1 of 0.9107 for LSTM and 0.9087 for Transformer. These results apply to their recorded artifacts and tasks. The bundled checkpoint's smoke result establishes that it loaded and returned five steps. Accuracy, calibration, inference latency, and any training scale claim for the served checkpoint require reproducible evidence. DANIE reports synthetic counter and flow results against its own evidence contract. The legacy checkpoint requires its own device-aware held-out evaluation. [L00 finding register](IMPLEMENTATION_STATUS.md#finding-register) · [L15 evaluation procedure](L15_OFFLINE_EVALUATION.md#record-evidence-and-decide-promotion) · [DANIE evaluation](danie/RESEARCH_AND_CLAIMS.md#calibration-and-aligned-cohorts)

For each future model package, record the checkpoint digest, architecture and supported runtime, artifact size and required memory, dependency versions, feature, graph and label schemas, training and preprocessing provenance, horizon units, calibration artifacts, and approved metrics. Verify artifact identity, compatibility, and shape before strict loading. Limit model artifacts to approved release inputs. Distribution also requires documented rights for the exact checkpoint and its bundled dependencies. For an optional ONNX candidate, verify the export and compare numerical outputs, class decisions, and threshold outcomes on representative windows. Measure resources on each supported target. Keep the validated PyTorch bundle for rollback. [Redistribution inventory](L20_REDISTRIBUTION_INVENTORY.md#frozen-python-runtime-and-model-artifacts), [Production plan](PRODUCTION_PLAN.md).
