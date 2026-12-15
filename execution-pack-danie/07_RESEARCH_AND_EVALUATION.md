# Research plan, novelty assessment, and reproducible evaluation

## Research questions

RQ1: Does an evidence-gated per-device behavioural baseline improve useful anomaly-alert performance relative to global/static thresholds at matched coverage and alert budget?
RQ2: Does a causal prediction residual or cutoff-aligned graph novelty add measurable utility over the robust device baseline without unacceptable cost or false alerts?
RQ3: Does bounded candidate adaptation improve robustness to legitimate drift relative to a frozen baseline while resisting contaminated feedback and preserving independent validation and rollback?
RQ4: Can a local-first, authenticated, consented paired-device pipeline provide accountable detection and timely notifications without exporting network evidence?

The contribution to test is the joint evidence-eligibility, device-state and controlled-adaptation design, not the claim that adaptive IDS, dynamic graphs, or conformal methods do not exist. Original mathematics is an aspiration; document the exact algorithm/lemma/guarantee that differs from prior work, if any. A systems integration result can be valuable even if an algorithmic novelty hypothesis fails. The existing IEEE paper is a prior systems draft pinned to b153340; do not present proposed DANIE results as already demonstrated. Update manuscript only after experiments, with independent literature review, explicit research gap and disclosure.

## Initial comparator literature (verified landing links; expand before publication)

- Y. Mirsky et al., “Kitsune: An Ensemble of Autoencoders for Online Network Intrusion Detection,” NDSS 2018. [Paper](https://www.ndss-symposium.org/wp-content/uploads/2018/02/ndss2018_03A-3_Mirsky_paper.pdf). Existing efficient online anomaly learning; compare suitable compatible implementation or document why not comparable.
- A. Bifet and R. Gavaldà, “Learning from Time-Changing Data with Adaptive Windowing,” SDM 2007. [DOI](https://doi.org/10.1137/1.9781611972771.42). Concept drift baseline; separate drift detection from maliciousness.
- E. Rossi et al., “Temporal Graph Networks for Deep Learning on Dynamic Graphs,” 2020 preprint. [arXiv](https://arxiv.org/abs/2006.10637). Dynamic event/graph modeling comparator; do not claim graph memory is new.
- I. Gibbs and E. Candès, “Adaptive Conformal Inference Under Distribution Shift,” 2021. [arXiv](https://arxiv.org/abs/2106.00170). Investigate uncertainty calibration for forecasting under drift; evaluate applicability and assumptions; coverage is not threat probability.
- C. Guo et al., “On Calibration of Modern Neural Networks,” ICML 2017. [PMLR](https://proceedings.mlr.press/v70/guo17a.html). Distinguish classification confidence from calibrated probability.

Do not claim comprehensive novelty search from these references. Verify full citations, licenses, algorithms, comparability and independent recent literature before submission. Do not download/reuse models, data or implementations without permission and rights review.

## Dataset and split contract

Build reproducible dataset manifests with artifact hash, license/authorization, capture/source type, device/group, observation start/end, available time, scenario label and label availability, units, schema, missingness, provenance and exclusions. Synthetic generated windows are for correctness, not real attack metrics. Use authorized owned lab captures or approved public datasets (investigate CICIDS2017, UNSW-NB15, TON_IoT suitability and license). Do not claim these already used. Many public CSVs lack endpoint identities, time ordering, coverage or labels for future prediction; do not invent them. Counter-only datasets cannot validate flow/graph features. Use controlled benign variations (e.g., owner-approved file transfer or application update) to test anomaly alerts, not to label malware. For actual detection claims need independently verified event labels, realistic benign diversity, unseen devices and fair comparator inputs.

Split chronologically/grouped by device/day/scenario and capture source to avoid overlapping windows/duplicate flow leakage. Fit normalization/reference and models only on training. Tune model/hyperparameters on validation, thresholds on separate calibration. Final locked test is not a training/adaptation oracle. For online evaluation, predict then score then learn only approved eligible data available at that point (prequential). Labels arriving later cannot influence historical decisions. Separate adaptation validation windows/holdouts by cycle and maintain a final untouched test. Group/bootstrap by device/day/scenario (not IID packets) to report intervals where feasible. Report exact counts/coverage/exclusions/abstentions. Use reproducible seeds and code/data/model digests.

## Baselines and ablations

| Variant | Purpose |
|---|---|
| Static threshold on measured traffic | Minimal comparator; tune on calibration only. |
| Global robust median/MAD | Distinguish device-specific benefit. |
| Device median/MAD (ECRND D-only) | First interpretable reference; fixed source profile. |
| Persistence / EWMA residual | Simple next-window forecast comparator. |
| D + P | Test incremental predictive utility at matched data eligibility. |
| D + P + G | Graph novelty/temporal graph extension using only cutoff-qualified evidence. |
| Existing WorldModelEngine | Compare only compatible artifact/features and time labels; existing uncalibrated untimed steps not a future-event comparator without alignment. |
| Compatible online detector / ADWIN drift monitor | Prior art comparators where data and rights permit; separate change signal vs threat score. |
| Frozen vs candidate-adapted | Evaluate recovery from benign shifts, poisoning and stability, no self-approved promotion. |
| No coverage gate / no graph / missing graph / stale graph | Ablation in isolated research, never disable safety in production. Measure false confidence and abstention cost. |

Keep coverage and input profiles equal for direct comparison or report differences. Report operating point, latency and resources. Tune fair comparators under same time budget; avoid cherry-picking one favourable scenario. If graph model underperforms, keep baseline; no forced neural promotion.

## Metrics

- Event/incident level precision, recall, macro F1, PR-AUC/ROC-AUC only where meaningful labels and comparable scores exist. Report per-class support, confusion, false alerts per benign monitored device-hour/day, incident recall, time-to-detection distribution and misses. Explicitly report abstention rate overall and for positive/negative groups and effective recall including abstentions; no hiding difficult examples. Evaluate duplicate notifications separately.
- Prediction error (MAE/Huber or quantile loss on actual measured next windows), prediction horizon measured in elapsed seconds. If prediction interval used, empirical coverage/width and assumptions. Only report Brier/ECE for a defined probabilistic target with calibrated outputs and held-out labels; current anomaly score not probability.
- Resource and systems: p50/p95/max window compute, commit→alert and observation→alert latency, telemetry throughput, accepted/queued/dropped counts, ACK latency, capture coverage, CPU, peak RSS, disk growth, startup, pause/revoke/cleanup time, restart and model rollback time, native notification result. Hardware OS/candidate hash, duration, workload and measurement commands required. Report offline network denial and actual native launch separately.

## Proposed engineering budgets (not results)

Retain L19 reference profile (Apple Silicon 8 GiB, CPU-only, SSD) and existing app budgets. Target initial 32 active devices *if source, network and storage permit*, one five-second window/device, p95 scoring <=200 ms/eligible window and p95 commit→alert <=3 s, bounded queues and memory. A single worker at 200ms per device could exceed a 5s fleet interval at 32 devices; measure actual throughput and enforce capacity/admission or batch efficiently; do not advertise the max until validated. Measure on lower load first and ramp, report saturation and gaps. Native end-to-end notification includes OS scheduling/permissions; report separately. Define actual workload with source profile, flow cap and offered rate; keep original L19 budgets for cold start/CPU/memory/ACK. Never tune test to hide missed events.

## Promotion protocol

Before any candidate run, persist allowed algorithm/search space, train/calibration/validation manifests and thresholds for acceptance. Establish active baseline and a minimum quality/coverage sample size with appropriate labeling. Predeclare required noninferiority in detection and false-alert rate, coverage floor, resource limits, robustness and security regressions; choose quantitative margins from a development pilot, not final test. Reject if sample inadequate, metric undefined, any high/critical security failure, excessive abstention, candidate lacks provenance, or resource/latency/coverage gate fails. No promotion by arbitrary score improvement alone. Require review of immutable digest and actual evidence. Shadow new candidate, do not emit unqualified production alerts. Keep previous compatible active bundle for rollback. After final test, report failures and uncertainty rather than tune against it.

## Report template

For every experiment: ID, question, hypothesis, source/code/artifact digests, permissions/data rights, feature contract, device/group/time split, comparator/config, random seed, sample counts, observation/coverage conditions, actual commands/exit, metrics with denominators and uncertainty, resource measurements, failure cases, limitations, candidate decision. Use `NOT RUN`, `BLOCKED`, `FIXTURE PASS`, `NATIVE PASS` distinctly. Publish only redacted data/artifacts with rights and explicit approval.
