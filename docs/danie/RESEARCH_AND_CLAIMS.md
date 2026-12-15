# DANIE research proposal and claim limits

This document is a research proposal. It is not a proved new law, not AGI, not certified IDS, and not a guaranteed horizon.

The questions in [07_RESEARCH_AND_EVALUATION.md](../../execution-pack-danie/07_RESEARCH_AND_EVALUATION.md) remain open. The offline counter runner verifies its mechanics with synthetic evidence. Independent results require an audited observational cohort.

## Implemented fixture mechanics

These paths check documents and replay labeled synthetic counter windows. Fixture results establish runner correctness.

- Manifest contract, DN-Q01: [manifest.py](../../backend/ml_engine/danie_qualification/manifest.py). Required fields are rights, source, time bounds, device ids, label availability, split id, and a nonoverlap declaration with train, validation, calibration, and test ids. Missing rights fails. Overlapping train and test ids fail.
- Valid synthetic fixture: [synthetic_valid.json](../../backend/ml_engine/danie_qualification/fixtures/synthetic_valid.json). The source kind is `synthetic`. Independent labels are false. There is no external dataset.
- Invalid synthetic fixture: [synthetic_invalid.json](../../backend/ml_engine/danie_qualification/fixtures/synthetic_invalid.json). Train and test both contain `shared-1`.
- Comparative runner, DN-Q02: [comparative.py](../../backend/ml_engine/danie_qualification/comparative.py). After a valid manifest it returns `blocked_empirical`, `promoted: false`, and `accuracy: null`. It does not read a score out of an input directory.
- Stdlib command: [danie_manifest.py](../../scripts/qualification/danie_manifest.py). On the valid synthetic fixture the process exits 2 and prints `blocked_empirical` and `empirical result is blocked`.
- Pinned counter and aligned-flow experiments validate and replay supplied observations. V2 adds deterministic selection from a distinct calibration partition. V3 adds synthetic counter-to-flow matches and a comparison on one common cohort. Reports have `promoted: false`. [Evaluator](../../backend/ml_engine/danie_qualification/evaluation.py) · [Calibration](../../backend/ml_engine/danie_qualification/calibration.py) · [Synthetic alignment](../../backend/ml_engine/danie_qualification/flow_experiment.py)
- Measurement record, DN-Q03: [measurement.py](../../backend/ml_engine/danie_qualification/measurement.py). The record has hardware, duration, counts, coverage, and limitations. A throughput value with `counts.measured` unset is rejected. This module does not publish a benchmark.
- Negative controls, DN-Q04: [negative_controls.py](../../backend/ml_engine/danie_qualification/negative_controls.py). A changed manifest is rejected. A different workspace id is rejected. Revoked consent yields zero training rows from `training_rows` in this package. Full-system native permission qualification is separate and not claimed. The helper does not import `danie_adaptation`.
- Release summary, DN-Q05: [release_gate.py](../../backend/ml_engine/danie_qualification/release_gate.py). The state is `blocked` when native journey, notarization, or independent labels is absent. The state is still `blocked` when those three flags are true, and `released` is false. Flags in a unit test are not a signed app, a notarization ticket, or a label audit.
- Tests: [test_danie_boundaries.py](../../backend/tests/test_danie_boundaries.py), [test_danie_qualification.py](../../backend/tests/test_danie_qualification.py).
- Experiment regression tests: [test_danie_evaluation.py](../../backend/tests/test_danie_evaluation.py).
- Package map: [AGENTS.md](../../backend/ml_engine/danie_qualification/AGENTS.md).

DN-B03 checks in the boundary test:

- The desktop server bind is in [sidecar.py](../../backend/app/local_runtime/sidecar.py). The test imports `_serve` and does not start it. A source scan fails if a `bind` call or a `host` keyword in that file uses a host other than `127.0.0.1` or `::1`. The current literals are `127.0.0.1`. This is the Python listen socket. It is not a packet capture on a LAN interface.
- The desktop provider default is `enabled: false` on `Settings` in [ai_provider_status.rs](../../frontend/src-tauri/src/ai_provider_status.rs), and the disabled phase string is `off`. That assertion is a source boundary check, not native proof. It does not launch the app or speak to a provider.
- Ordinary recovery uses [recovery_open.py](../../backend/app/local_runtime/recovery_open.py) `validate_recovery`. The boundary test opens one disposable workspace, calls that function, and checks the SQLite URI uses `mode=ro`, the database bytes stay the same, and the call does not enter a peer-registry write. That is not a paired-replay qualification and not a peer-enrollment qualification.

## Unevaluated real-world performance

Schema-14 broker and renderer verification establishes software behavior for the inputs exercised. It does not supply independent labels, establish empirical calibration or authorize model promotion. [Stabilization record](../IMPLEMENTATION_STATUS.md#stabilization-after-pr-8)

Independent empirical qualification remains blocked. No approved external counter dataset was available for this run.

Not run, and not claimed:

- Real-world event recall, precision, false alerts per device-hour, detection delay, abstention, prediction error, calibration, and ranking metrics.
- A comparison against Kitsune, ADWIN, temporal graph networks, adaptive conformal inference, or the bundled forecast checkpoint.
- End-to-end collector throughput, installed-app CPU and memory, and queue saturation under physical load. The disposable four-peer benchmark measured signed SQLite intake, process CPU and RSS, database growth and recovery separately. [Measurement record](../IMPLEMENTATION_STATUS.md#current-evidence)
- A native clean install, two-device onboarding, Developer ID signature, notarization, Keychain result, or OS notification result.
- Independent labels, a sealed holdout, or a promoted candidate model.

States for this slice:

| Item | State |
| --- | --- |
| Manifest validator on the synthetic fixture | FIXTURE PASS when the unit tests pass |
| Invalid overlap fixture | FIXTURE PASS when validation fails closed |
| Pinned synthetic counter comparison | FIXTURE VERIFIED (`fixture_verified`, exit 0) |
| Manifest-only empirical comparison | BLOCKED (`blocked_empirical`, exit 2) |
| System performance numbers | FIXTURE VERIFIED for signed SQLite admission, Fleet reads, downtime around a controlled writer hold, and snapshot recovery. Physical collection, IPC and native UI timing remain open. |
| Native permission and secure-store qualification | Separate, not claimed |
| Native journey, notarization, independent labels | BLOCKED |
| Product release | Not released |

Do not read a fixture pass as `NATIVE PASS`.

## Prospective evidence method

The [manuscript draft](MANUSCRIPT_DRAFT.md) contains the current methods and evidence table. The [technical disclosure draft](INVENTION_DISCLOSURE_DRAFT.md) tracks implementation provenance and the outstanding contribution and ownership records.

A counter window has an observed start and end, a broker arrival time, and an optional post-commit approval observation. Schema 15 associates that approval with the signed evidence and its source session, grant, credential and policy. The prospective reference excludes approvals observed after issuance and approvals without a recorded commit observation. An authenticated endpoint clock bound determines the latest possible observation end. These rules support replay without assigning approval times to legacy data.

The runtime persistence predictor issues against a named future counter slot. It freezes the certified prior vector, approved reference IDs, and robust reference scales before the target. For predicted feature `p`, measured feature `x`, reference scale `s`, positive floor `epsilon`, and finite cap `c`, the feature residual is `1 - exp(-min(abs(x - p) / max(s, epsilon), c))`. The score is the weighted mean over eligible features. The packaged loopback fixture checks that a pending forecast precedes a scored target. A controlled numerical fixture checks parity with offline residual arithmetic.

D+P uses one retained counter target for both component scores. D+G and D+P+G require a signed, complete five-second flow window whose guaranteed broker-time interval contains that counter target’s entire clock uncertainty. The G score uses the full flow window. Counter and flow evidence retain separate consent, intervals and clock proofs. Post-commit witnesses enforce the retrospective cutoff. The frozen integration fixture exercised both fused profiles with measured Darwin loopback counters and synthetic flow capture. Real-world accuracy and calibration require independent labeled observations.

## Offline counter experiment protocol

1. Review collection rights, device aliases, label origin, and authorization before building the input. Each row carries a `danie-counter-v1` document, a scenario alias, a `benign` or `event` label, and separate `authorized` and `reference_approved` declarations. Event rows require an event ID. Use authorized measured counters or the explicitly synthetic fixture. The runner checks structure and partition integrity. It relies on independent review of the provenance and authorization declarations.
2. Freeze the plan and keep its SHA-256 independently of the run. The plan binds the manifest and observation file digests, device holdout, reference limits, static anchor, and per-profile alert and clear thresholds in basis points. The manifest assigns each unique observation ID to train, validation, calibration, or test. All observations in one partition must be available by the start of the next partition. One device cannot contribute overlapping intervals, and each labeled event stays in one partition, device, and scenario. The plan lists unseen devices that appear only at test.
3. Fit frozen device and pooled median/MAD references from authorized, eligible, explicitly approved benign training rows. Use the pooled feature scales for the one-window persistence residual. Fit a separate candidate device reference from the same training evidence and approved benign validation rows. Exclude unavailable, unauthorized, or event-labeled approvals. Calibration rows are reserved. The runner applies pinned criteria and does not tune them against the test. Known devices and unseen holdout devices have separate result cohorts.
4. Replay the test once using contextual D, pooled median/MAD, static TX, persistence, D+P, and the frozen approved-update candidate. Static TX uses the transmitted bytes per second divided by that rate plus the pinned anchor. Persistence uses a contiguous, eligible prior test window with the same device context, available by the target start. Profile decisions use the existing two-of-three persistence and clear behavior. Counter evidence leaves G, D+G, and D+P+G unavailable.
5. Inspect class counts and abstention alongside precision, effective recall, and macro F1. Macro F1 averages per-class F1 with abstentions counted against their true class. ROC AUC and average precision use scored windows when both classes are present. Event matches require a new alert inside a labeled event. Delay is measured from the event's first labeled interval start to the availability of the alert window. Repeat opens count as duplicate alerts. False alerts use eligible benign observation time as the exposure denominator. Per-device and per-scenario results expose the same denominators. The scores measure deviation or residual, so probability calibration is inapplicable.

The report records the data, plan, counter contract, fitted parameters, and runner source digests alongside the Git revision when available and the local Python, OS, and machine values. Algorithms use no randomness. `--measure` samples elapsed time, process CPU time, and peak Python-traced bytes during fit, replay, and metric assembly. These values vary by run and do not measure native end-to-end performance or process RSS.

The regression fixture has 12 test windows and four labeled events. D detects one event, and the static TX comparator detects two. D abstains on the device without reference, the coverage gap, and the unauthorized window. This fixture checks denominator behavior and supplies no evidence that one profile performs better in deployed networks.

Changing the values of the contaminated and unauthorized validation windows leaves the fitted digests and all replay metrics unchanged. On the legitimate-drift subset, frozen D flags one window and opens one false alert. The approved-update fixture flags three windows and opens no new false alert within that subset. Window flags and alert openings measure different outcomes.

### Calibration and aligned cohorts

V2 freezes a grid of alert and clear thresholds and a minimum benign exposure before the run. It replays each candidate policy on the calibration partition and selects among candidates that satisfy the predeclared hourly false-alert budget. A profile with insufficient exposure or no passing candidate abstains. The plan and report bind the calibration partition digest. Score magnitudes keep their deviation and residual meaning. [Calibration fixture](../../backend/ml_engine/danie_qualification/fixtures/evaluation_synthetic_calibration_plan.json) · [Policy selection](../../backend/ml_engine/danie_qualification/calibration.py)

V3 accepts an explicitly synthetic companion with bounded five-second flow windows and per-counter match declarations. A match requires the same device and credential scope, the complete counter clock envelope inside the guaranteed flow interval, and committed target and reference evidence available by the relevant cutoff. References are earlier complete windows under the same flow grant and collection. The evaluator rejects impossible projected counter chronology. A later counter whose envelope overlaps an earlier one abstains from G and flow fusion even when its timing bounds allow a feasible ordering. The fixture compares D, P, G, D+P, D+G and D+P+G on eight eligible counter windows across four distinct flow targets, and reports each method's full test population separately. The matched cohort digest binds the counter and flow IDs, retained references and cutoff. Native receipts and approved independently labeled cohorts are required for empirical admission. [Cohort builder](../../backend/ml_engine/danie_qualification/flow_experiment.py) · [Reproducible fixtures](../../backend/tests/test_danie_evaluation.py)

The paired uncertainty report resamples whole devices with one shared schedule of 512 draws. It reports 95 percent percentile intervals for method differences against D in matched-window macro F1, event recall and false alerts per eligible benign device-hour. Availability requires five eligible devices, two devices with each metric's required support and at least 461 defined draws. The original single-device fixture reports insufficient support. A separate synthetic fixture exercises 40 matched windows from five devices. Static, pooled and approved-update comparators use the same selected windows under their own policies. For each detected event, their detection delay runs from the first labeled interval start in the full frozen test partition to the first scored alert's availability in the matched cohort. This gives elapsed time from recorded evidence. [Resampling contract](../../backend/ml_engine/danie_qualification/paired_uncertainty.py) · [Support fixtures](../../backend/tests/test_danie_evaluation.py)

An optional V3 plan pins a cadence and separate frozen and approved-update EWMA coefficients. The comparison uses previous eligible windows available by target start and resets across gaps, incompatible scope or unavailable observations. It reports matched absolute-error denominators alongside persistence. The two-second fixture found 20 compatible target windows. Runtime P retains its persistence implementation. [Comparator](../../backend/ml_engine/danie_qualification/ewma_experiment.py) · [Temporal fixture](../../backend/tests/test_danie_evaluation.py)

The separate CPU forecast evaluator uses time-embargoed leakage groups. A frozen reviewer-attested exposure record admits eligible benign device-time per model step. The paired full-input and last-window point rates use the intersection of scored targets and the frozen served calibration and threshold. The eleventh-source fixture provided 30–40 synthetic device milliseconds per step. At step four it counted zero full-input and four last-window alerts on the same 40 ms. A separate disposable fixture exercises device-hour intervals on five eligible groups using shared draws of alert differences and common exposure. Deployment rate claims require independently qualified coverage. [CPU forecast evaluation](../L15_OFFLINE_EVALUATION.md#chronological-manifest-v3) · [Candidate evidence](../IMPLEMENTATION_STATUS.md#active-engineering-goal-after-pr-15)

## Research questions

These are questions for a later study on authorized data. They are not findings.

1. Does an evidence-gated per-device behavioural baseline improve useful anomaly-alert performance relative to global or static thresholds at matched coverage and alert budget?
2. Does a causal prediction residual or cutoff-aligned graph novelty add measurable utility over a robust device baseline without unacceptable cost or false alerts?
3. Does bounded candidate adaptation improve behaviour under legitimate drift relative to a frozen baseline while resisting contaminated feedback and preserving an independent check and rollback?
4. Can a local-first, authenticated, consented paired-device pipeline provide accountable detection and timely notifications without exporting network evidence?

The joint design is the thing to test. Prior work on adaptive detection, dynamic graphs, and conformal methods exists. This repository slice does not state a new theorem and does not identify a lemma that differs from that work. A failed novelty hypothesis would still leave the systems questions open. The existing IEEE draft is a prior systems draft. It is not evidence for these questions.

## Comparator reading

These links are a starting list for a later review. They were not executed. They are not a novelty search, and they are not a claim that the methods are comparable on DrishtiNet data.

- Y. Mirsky et al., “Kitsune: An Ensemble of Autoencoders for Online Network Intrusion Detection,” NDSS 2018. <https://www.ndss-symposium.org/wp-content/uploads/2018/02/ndss2018_03A-3_Mirsky_paper.pdf>
- A. Bifet and R. Gavaldà, “Learning from Time-Changing Data with Adaptive Windowing,” SDM 2007. <https://doi.org/10.1137/1.9781611972771.42>
- E. Rossi et al., “Temporal Graph Networks for Deep Learning on Dynamic Graphs,” 2020 preprint. <https://arxiv.org/abs/2006.10637>
- I. Gibbs and E. Candès, “Adaptive Conformal Inference Under Distribution Shift,” 2021. <https://arxiv.org/abs/2106.00170>
- C. Guo et al., “On Calibration of Modern Neural Networks,” ICML 2017. <https://proceedings.mlr.press/v70/guo17a.html>

Citations, licenses, and whether any method can share a split with this product still need a separate review before a manuscript. Do not download models or datasets from those papers under this protocol.

## Public dataset compatibility

Source pages checked on 2026-12-02. Availability refers to the publisher's catalog. This check did not download or run the datasets.

| Dataset | Published evidence and use terms | Eligible offline comparison |
| --- | --- | --- |
| CICIDS2017 | The publisher lists timestamped labeled flows and feature CSV files. Cite the publisher's dataset and research paper when using or redistributing them. [Dataset](https://www.unb.ca/cic/datasets/ids-2017.html) [Publisher terms](https://www.unb.ca/cic/datasets/index.html) | Flow baselines after label and time validation. |
| CSE-CIC-IDS2018 | UNB publishes per-machine flow features and supporting logs through the AWS registry. Any use or redistribution requires a dataset citation and the AWS registry link. [Dataset and terms](https://www.unb.ca/cic/datasets/ids-2018.html#5-license) [AWS registry](https://registry.opendata.aws/cse-cic-ids2018/) | Time-ordered per-machine flow comparisons after device and coverage checks. |
| UNSW-NB15 | UNSW lists flow features and labeled partitions. The publisher grants academic use, requires its listed citations, and requires author agreement for commercial use. [Dataset and terms](https://research.unsw.edu.au/projects/unsw-nb15-dataset) | Academic flow baselines. Review timestamps and device separation independently of the supplied partitions. |
| TON_IoT | UNSW lists network, operating-system and sensor data alongside timestamped ground truth. Cite the papers specified by the publisher. Confirm commercial reuse and redistribution rights for the exact files before bundling them. [Dataset and citations](https://research.unsw.edu.au/projects/toniot-datasets) | Separate source-specific comparisons with verified label and device mapping. |

Publisher device labels and source addresses describe their research captures. They cannot establish our enrolled endpoint identity, grant, capture coverage or wall-clock availability. Keep public-flow comparisons outside production `danie-counter-v1` admission. A DANIE counter evaluation needs independently approved native-counter intervals and a separately frozen, device-aware holdout.

### Collect and label an independent cohort

1. **Approve the collection scope.** Record the two or more authorized device roles, approved interfaces, collection dates, purpose, retention deadline and named custodian. Use disposable workspaces and a controlled network containing only the owned test devices. Record the exact app and engine hashes, schema, served artifact and policy, host OS builds, and approved collection recipe. Use the installed [paired-device procedure](../L19_NATIVE_E2E.md) to verify enrollment and obtain separate counter, flow and storage permissions as applicable. Record denied or revoked intervals as collection gaps and stop the affected source.
2. **Record native observations.** Collect signed two-second counter slots and, for the aligned profiles, five-second flow windows from the approved interface. Preserve each retained evidence ID, device and credential scope, grant, source collection and sequence, interval boundaries, coverage, broker availability and clock proofs. Record clock discontinuities, restarts, rotation, disconnects, source loss and partial windows. Keep the availability time and the observed interval separate. A counter qualifies for aligned flow comparison only when its full clock uncertainty fits the guaranteed interval of a complete flow window under the [certified-envelope contract](../DANIE_BACKEND_API.md#post-desktopv1danieprediction). Leave an unsupported match missing.
3. **Keep labels independent.** Before the run, freeze scenario schedules and label rules. Include quiet operation, repeated benign work with owned services, and legitimate workload shifts. For a controlled event, use an approved, harmless change in an owned workload with independently recorded boundaries. Record each scenario alias, device alias, event ID, UTC start and end, the label and the witness reference in a separate operator log. A label reviewer aligns the log with observation intervals using the clock bounds, without access to DANIE outputs. Retain ambiguous or unobserved time in the coverage record. Keep it outside the binary evaluation rows until the label reviewer can resolve it. Transport failures and coverage gaps stay separate from the behavioral event labels.
4. **Seal the derived observations.** Keep original receipt and operator-log evidence in approved local storage. Create a reviewed mapping from each derived counter row to those references. Use stable, non-identifying aliases and preserve the original cadence, time bounds, authorization and `reference_approved` state. Keep exact input, transformation and output digests, row counts and reason codes for exclusions or unsupported matches. Review the mapping before the custodian sets `source.kind` to `external` and declares independent labels. Share aggregate reports and redacted evidence IDs. Keep credentials, addresses, raw traffic and the alias key with the authorized custodian through the agreed retention deadline.
5. **Freeze the partitions and access.** Assign complete device-event groups to chronological train, validation, calibration or test before scoring. Keep at least one device wholly unseen until test and record known-device and unseen-device results separately. Make the availability cutoff part of the partition review, including any delayed receipt or reference approval. The custodian keeps the sealed observation bytes, the frozen experiment plan and an access log. They record who approved the single run, its exact inputs, software and artifact identity, output digest and unresolved gaps. Preserve failed and aborted outcomes. Obtain a fresh independent holdout before repeating a spent comparison with a changed plan or candidate.

The independent counter lane can compare D, persistence P, D+P, static TX, pooled median/MAD and the approved-update reference against the frozen reference. The V3 EWMA and aligned G, D+G and D+P+G runner currently admits only a synthetic companion. Preserve native flow, clock and reference receipts for a separately reviewed empirical admission path. Report coverage and abstention alongside eligible benign device-time, event recall and delay, window precision and macro F1, and intervals only when the planned support is present. Keep the evaluation scheduler off and activation under its existing independent review and native approval. [Counter admission](../../backend/ml_engine/danie_qualification/evaluation_input.py) · [Uncertainty contract](../../backend/ml_engine/danie_qualification/paired_uncertainty.py)

### Independent counter holdout preflight

1. Assign an independent custodian to keep the held-out observations and access record. Before any holdout access, freeze the candidate, hypotheses, split, score comparisons, coverage limits and alert budget. Give candidate developers the plan, admission contract and aggregate support requirements.
2. For each retained interval, link the native receipt, authorized device scope, credential, collection, clock proof, availability and the independent event label. The custodian reviews the collection rights and overlap across time, devices and event groups. Reserve at least one endpoint that appears only in the test partition.
3. Freeze a review with integer `schema_version: 1`, `manifest_sha256`, `plan_sha256`, `observations_sha256` and five distinct opaque evidence IDs. Use `rights_ref` for approved source use, `native_receipts_ref` for the receipt set, `independent_labels_ref` for the label authority, `leakage_review_ref` for the split review and `custodian_access_ref` for the access record. Keep the review digest and plan digest in the independently recorded handoff.
4. The custodian runs preflight inside the approved offline environment. The CLI reads the held-out inputs to verify the exact digests and check partition integrity. The redacted report contains digests and counts. The custodian owns access control, the one-use decision and the evidence behind each reference. A fresh candidate or a changed plan requires a new independently frozen holdout.

```sh
python3 -B scripts/qualification/danie_manifest.py "$MANIFEST" \
  --holdout-preflight "$PLAN" "$OBSERVATIONS" "$REVIEW" \
  --plan-sha256 "$PLAN_SHA256" --review-sha256 "$REVIEW_SHA256"
```

Successful preflight records `holdout_preflight_validated`, `blocked_empirical` and `promoted: false`. Authorized holdout execution and model evaluation remain separate decisions. Production graph-profile evaluation also requires independently attributable signed flow and clock receipts. [Preflight tests](../../backend/tests/test_danie_holdout_review.py)

## Commands

From `backend/`:

```sh
.venv/bin/python -B -m unittest tests.test_danie_boundaries tests.test_danie_qualification tests.test_danie_evaluation -q
```

From the repository root, on the synthetic fixture:

```sh
backend/.venv/bin/python -B scripts/qualification/danie_manifest.py backend/ml_engine/danie_qualification/fixtures/synthetic_valid.json
```

Manifest-only mode exits 2. To replay the pinned synthetic counter experiment from the repository root:

```sh
fixture=backend/ml_engine/danie_qualification/fixtures/evaluation_synthetic
python3 -B scripts/qualification/danie_manifest.py "${fixture}_manifest.json" \
  --evaluate "${fixture}_plan.json" "${fixture}_observations.json" \
  --plan-sha256 6abc8aaac7e2212a518e92d621d65ce04bb61bb75dc2df952390a3a7f6defec2
```

Exit 0 prints a JSON report. Invalid input exits 1. The report keeps `empirical_qualification` set to `blocked_empirical`.
