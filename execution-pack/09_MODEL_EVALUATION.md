# 09 | Reproducible model evaluation and promotion

**IDs:** E01–E05. **Depends on:** 08 model and evidence contracts. Read L14–L15, dataset/redistribution rules and the existing offline evaluator. No customer data export or automatic retraining.

## Execute

- **E01 Evaluation design:** define prediction target, cutoff, horizon and ground-truth label policy; inspect dataset provenance, licenses and approvals. Prevent temporal, entity and train/test leakage. Use approved independent held-out data; synthetic fixtures verify plumbing only.
- **E02 Reproducible runner:** pin model digest, preprocessing version, dataset identity/split, configuration, seed, environment and evaluator command. Compare appropriate simple baselines, temporal-only, graph-conditioned and ensemble models only when their actual artifacts support those modes.
- **E03 Metrics:** calculate class-wise precision/recall, macro F1, false-positive rates, calibration and uncertainty with defined denominators. Report sample sizes, class imbalance, missing data, measured inference latency and memory. Do not fabricate a forecast duration from five model steps.
- **E04 Promotion decision:** establish thresholds from existing approved specifications or leave them as unapproved prerequisites. Record evidence and limitations in the model card and release records. Retain experimental labels when evidence does not support promotion; keep risk score distinct from calibrated probability.
- **E05 Regression and privacy:** test reproducibility, leakage detection, unknown labels, invalid split, missing classes and artifact mismatch. Store only approved redacted evidence; never train on customer telemetry by default.

## Acceptance

- Evaluation runner is repeatable and traceable; actual metrics only from authorized data and verified models.
- Unsupported model comparisons or missing datasets are explicitly blocked, not scored using synthetic data as proof.
- No claims about accuracy, prediction horizon or real-world prevention without held-out evidence.
- Model promotion decision and limitations are visible in the canonical records and UI.

**Handoff:** 10_DIGITAL_TWIN_AND_INTEL.md. Approved data may be an external gate; complete runner/tests and proceed independently.
