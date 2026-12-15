# Cutoff-bound network evidence for local device monitoring

Research manuscript draft · 2026-12-02 · Author list pending contributor verification

## Abstract

DrishtiNet combines authenticated interface counters and independently authorized directional flow summaries in a recoverable workstation workspace. A native broker binds each observation to the enrolled device, source scope, credential revision, authorization and writer generation. The runtime uses observed intervals, clock bounds and post-commit availability to decide which evidence a prediction or retrospective graph can use. It projects device deviation, a prospective persistence residual, category novelty and explicitly eligible shadow combinations. A pinned synthetic replay verifies partition and abstention behavior. Frozen-engine experiments verify transport and evidence semantics under controlled inputs. Empirical accuracy, calibration and generalization require independent labeled observations.

**Index terms** — Local-first monitoring, evidence provenance, causal evaluation, anomaly scoring, abstention.

## I. Motivation and related work

An anomaly score can depend on observations that were unavailable at the time of a decision. This creates a causal error even when observation start and end timestamps are correct. Device identity, consent, source compatibility and recovered workspace state create separate eligibility questions. The research question is whether explicit separation of these constraints permits reproducible monitoring and explains failures on previously unseen devices.

NIST SP 800-207 treats authentication and authorization as distinct and does not infer trust from network location. Kitsune demonstrates an online network anomaly detector based on autoencoders. TESSERACT documents temporal and population bias in malware classification. These works motivate separate source authority, comparison with an online baseline and ordered evaluation. The proposed study tests their interaction with durable evidence availability in a paired desktop system. [NIST SP 800-207](https://csrc.nist.gov/pubs/sp/800/207/final) · [Mirsky et al., NDSS 2018](https://www.ndss-symposium.org/wp-content/uploads/2018/02/ndss2018_03A-3_Mirsky_paper.pdf) · [Pendlebury et al., USENIX Security 2019](https://www.usenix.org/conference/usenixsecurity19/presentation/pendlebury)

## II. System and trust boundary

The macOS broker obtains native approvals for monitoring sources and uses pinned peer transport. The Python engine accepts one authenticated IPv4 loopback connection boundary and writes observations under a leased SQLite workspace. Signed counter and flow admission depend on the active enrollment, source policy and current writer. A new lease requires a fresh scoped proof while the previous lease is live. Its committed receipt permits exact retry after uncertain acknowledgment. Revocation and recovery fence new writes independently of retained evidence.

For the built-in counter detector, the engine snapshots the model lineage, retained reference evidence and predecessor in a bounded read transaction. Calculation runs after that transaction closes. A separate writer rechecks those inputs, the current authorization and deadlines before committing the evidence and decision together. The v1 collector waits for the resulting receipt. [Counter admission](../DANIE_BACKEND_API.md#post-desktopv1daniecounters)

The input model includes interrupted transfer, duplicate submission, lost acknowledgments, clock disagreement, unavailability, stale credentials, and mismatched workspace or source. An enrolled signing key attests who submitted a report and the signed scope. The collector and OS still underpin the measurement, so endpoint compromise and capture blind spots remain limitations. Neighbor addresses remain unknown identities unless supported by separately attributable evidence. Stored topology records checkpoint time as distinct from measurement time. Native authorities remain independent of the advisory text displayed to operators. [Runtime contract](../DANIE_BACKEND_API.md)

## III. Methods

### A. Observation and availability

An observation has a half-open endpoint interval, a source contract, credential and grant identifiers, evidence ID, broker availability and coverage. Clock-certified observations add a bound for the endpoint-to-broker offset. A cutoff-based read admits an observation only when its latest possible end and recorded availability fit the query. P also requires a compatible approved reference, a witnessed issuance before the target begins and a later exact target receipt.

### B. Device deviation and prospective residual

For elapsed time `Δ` in seconds, the five ordered features are natural `log1p` of receive byte rate, transmit byte rate, receive packet rate and transmit packet rate, followed by `log1p(transmit byte count) − log1p(receive byte count)`. These are interface quantities. Use the frozen source-specific feature contract and record missing or reset intervals as unavailable.

D uses compatible authorized device references. Per feature, centre the reference at its median and use the greater of the positive floor and `1.4826 × MAD` as scale. Convert the capped absolute scaled deviation `z` to `1 − exp(−z)` and aggregate under the fixed feature weights. P freezes the previous eligible vector as a persistence prediction for the next slot. It applies the corresponding capped residual transform on the witnessed target, using the frozen reference scale for that issuance. Both profiles abstain when their required references or measurement contracts fail. [Counter contract](../../backend/ml_engine/adaptive_network/contract.py) · [Runtime prediction](../DANIE_BACKEND_API.md#post-desktopv1danieprediction)

### C. Graph novelty and fusion

The G input is a complete five-second flow window. Each eligible prior window contributes at most one occurrence for each direction and protocol category. The reference contains three to eight nonempty windows in the preceding five minutes. Add one to each category count and divide by the total count plus the fixed vocabulary size. Version 1 maps this probability `p` to `1 − exp(log(p))` and combines the observed category scores. An empty, gapped or insufficiently supported reference can cause abstention. The fitted model and decisions of the legacy forecast are a separate input contract. [Novelty implementation](../../backend/ml_engine/danie_graph/novelty.py) · [Private G contract](../DANIE_BACKEND_API.md#post-desktopv1danieprediction)

Shadow combinations use the equal-weight mean of the explicitly selected eligible components. D+P resolves both to the same counter target. D+G and D+P+G require the entire counter clock envelope to fit inside the guaranteed flow interval, with each clock bound at most 100 ms wide. The full flow window supplies categories. Shadow output is a bounded score with recorded coverage and abstention. A promotion decision requires independently sealed evidence and explicit approval.

## IV. Evaluation protocol

Freeze minimum coverage, source contracts, eligibility rules, versions, configurations, thresholds and the plan digest before measuring. Use chronological train, validation, calibration and sealed test partitions. Keep entire linked events in one partition and reserve unseen devices in the test cohort. Retain provenance for both the event classification and source authority. Evaluate D, persistence, G and each supported combination against static and pooled robust baselines. Compare a bounded approved-update reference with the original frozen reference under the same holdout, with a separate drift analysis.

Report precision, effective recall, macro F1, event recall, first-alert delay, false alerts per eligible device-hour, prediction error, and coverage and abstention by profile, device and scenario. Compare profiles on the same eligible subset as well as their full admitted cohorts. Report uncertainty with a device-aware interval procedure specified before the sealed run. Document losses and periods with unavailable evidence. [Pinned offline protocol and commands](RESEARCH_AND_CLAIMS.md#offline-counter-experiment-protocol)

## V. Observed results and limitations

| Experiment | Evidence |
| --- | --- |
| Pinned synthetic counter replay | 3 training, 4 validation, 2 calibration and 12 test windows. The runner reports `fixture_verified`, `blocked_empirical` and `promoted: false`. Three profiles requiring flow are unavailable in this fixture. |
| Synthetic aligned comparison | V3 compared six methods on eight common qualified counter windows across four distinct synthetic flow targets from 22 test counter windows. Two runs gave the same cohort digest. Threshold selection consumed the separate calibration split and kept unqualified profiles in abstention. |
| Grouped uncertainty procedure | Five synthetic devices supplied 40 matched windows for paired device-level resampling. All methods used the same 512 draws. The single-device fixture abstained from interval reporting. |
| Signed-intake stress and recovery | The bounded four-peer SQLite fixture committed 256 signed observations. Counter admission p95 was 88.019 ms and flow admission p95 was 88.239 ms in this run. Database growth was 1,028,096 bytes. Recovery preserved each evidence ID and required fresh collection authority. Measurements cover the in-process benchmark. |
| Authenticated loopback intake | The tenth candidate ran 64 rounds. Four synthetic peers committed all 256 normal reports at 20.048 ms submit-to-acknowledgment p95. A held writer produced zero commits during the hold. All four final reports committed after release. Exact retry returned the retained receipt and SQLite quick check passed. The measurement covers private HTTP and SQLite under concurrent native testing. [Candidate workload evidence](../IMPLEMENTATION_STATUS.md#active-engineering-goal-after-pr-15) |
| Deferred built-in D intake | Four synthetic peers committed 32 counters while the D worker was parked. Acknowledgment p95 was 13.516 ms. After release, all 32 decisions committed within 94.378 ms and four reports rejected at capacity committed on exact retry. The native frozen-engine fixture recovered the exact durable receipt after an injected lost acknowledgment. The receive-to-commit and D completion results cover this synthetic same-host workload. [Deferred evidence contract](../DANIE_BACKEND_API.md#deferred-d-on-a-macos-counter-listener) · [Candidate workload](../IMPLEMENTATION_STATUS.md#isolated-continuation-verification) |
| Frozen transport and workspace | Signed counter and synthetic flow admissions ran through the packaged runtime. Lease receipt and cutoff fixtures exercised the declared semantics. The schema-20 migration regression recorded separate incidents after credential rotation while retaining the original incident and outbox IDs. |
| CPU forecast ablation denominator | On the separate chronological synthetic CPU fixture, each model step had 30–40 ms of common eligible benign device-time. Both variants used the served calibration and threshold. At step four, full-input and last-window counted zero and four alerts over the same 40 ms. These are point counts on synthetic inputs. [Forecast protocol](../L15_OFFLINE_EVALUATION.md#chronological-manifest-v3) |
| CPU forecast paired device-hour interval | A separate synthetic run reproduced 256 defined exposure-weighted draws over seven eligible leakage groups at step one in source and frozen engine. The same-draw estimates use paired alert counts and benign durations. An approved independent cohort is required to estimate deployment rates. [Forecast protocol](../L15_OFFLINE_EVALUATION.md#chronological-manifest-v3) |
| Independent labels, calibration, multi-device generalization | Unevaluated. |
| Native two-Mac BPF and installed notification qualification | Pending separately qualified hardware and OS permissions. |

The synthetic replay tests denominators, partitions, abstention and failure behavior. A deployment alert budget needs independent labeled data and device-aware uncertainty intervals. Independent collection must measure timing and source coverage on the enrolled hardware, and label reviewers must seal the holdout before it is accessed. [Candidate evidence](../IMPLEMENTATION_STATUS.md#active-engineering-goal-after-pr-15)
