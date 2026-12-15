# T11 — Measure research and native product readiness

Apply 07 evaluation and 08 platform spec. Reuse V8 evaluation, L19/L20/L21, installer and native evidence scripts. Do not confuse math unit tests, fixture integration, build-host native smoke, clean installed app, independent performance and commercial release qualification.

## Requirements and acceptance criteria

### DN-Q01 — Independent evaluation dataset and protocol
**Depends on:** DN-E04.

Obtain approved data with real labels, rights and compatible measured sources. Create manifest, split train/validation/calibration/sealed test by time/device/scenario, leakage checks and comparator plan. No automatic dataset downloads or invented data. Synthetic replay for correctness only.

**Acceptance:** Manifest validation passes with exact rights/source/time/device/labels and nonoverlap. If data missing, evaluation CLI and fixtures implemented but empirical result blocked.

### DN-Q02 — Comparative model and adaptation evaluation
**Depends on:** DN-Q01, DN-G04, DN-R03.

Run static/global/device robust baseline, persistence/EWMA, eligible fusion/graph, frozen/adapted and appropriate published comparators on identical compatible cohorts or disclose differences. Metrics event recall/precision, false alerts/device-hour, detection delay, abstention including positive class, prediction error, calibration if actual probability target. Grouped uncertainty and ablations. Report failed hypothesis too.

**Acceptance:** Reproducible commands/results, actual denominators, model/feature/data digest, split and resource measurements; no unsupported accuracy, prediction horizon or novelty claim. If independent inputs absent, no candidate promotion.

### DN-Q03 — System performance and stress qualification
**Depends on:** DN-D03, DN-A04, DN-F03.

Measure actual source workload, offered/committed/dropped events, p50/p95/max compute, ACK, alert latency, memory/CPU/disk, queues, fairness and source loss. Use L19 reference profile and compare existing baseline; ramp capacity, test saturation and recovery. Verify false confidence not induced by gaps. Document measured capacity vs proposed budget.

**Acceptance:** Candidate-bound measurement logs with hardware, duration, counts, coverage and limitations, resource limits met or supported capacity reduced based on evidence. No extrapolated throughput claim.

### DN-Q04 — Security and failure regression matrix
**Depends on:** DN-A03, DN-R04, DN-P04, DN-F03.

Execute 06 matrix using authorized disposable fixtures: pairing pin/proof/expiry/revoke/rotation, consent deny/retire, transport/malformed/replay, lease/recovery, no external traffic, source gaps, alert dedup, training poisoning/promotion rollback and secret redaction. Recheck existing V8 provider and recovery boundaries. Fix actionable high/critical defects.

**Acceptance:** Actual negative control outcomes and regressions, no unsafe fallback or high/critical unresolved defect in claimed supported path. Native permission and secure store qualification explicitly separated.

### DN-Q05 — Native clean candidate and distribution gates
**Depends on:** DN-Q04, DN-A06, DN-F05.

Build current standalone Apple Silicon app and DMG under repo recipe, exact package/digest/inventory/engine and schema. Clean installed launch/reopen/quit, two-device onboarding, actual counters/flows/notifications, no network beyond approved local transport, pause/revoke, recovery, resource tests. Verify signed-app Keychain/installer and rights only with approved inputs. Preserve Windows/mobile blockers and V8 release approval. No publishing.

**Acceptance:** All applicable native/candidate evidence recorded against exact digest; ad hoc internal smoke not commercial release. Missing hardware/permissions, Developer ID/notarization, trust roots, rights and owner approvals remain blocked. No invented release.

### DN-Q06 — Research manuscript and product documentation
**Depends on:** DN-Q01, DN-B01.

Update model card, native platform capability, evidence and privacy docs, existing feature parity matrix and production plan; prepare IEEE research extension with explicit research gap and comparator evidence. Cite verified literature and exact repo revision. Separate proposed framework, implemented algorithm, fixture, actual empirical results and limitations. If independent evaluation pending, report protocol rather than fabricate results.

**Acceptance:** Source-linked reproducibility and honest claims; no AGI, new math, universal detection, unsupported platforms or future attack horizon marketed. Paper clearly distinguishes current and proposed features.

## Verification and evidence

Run all relevant existing regression suites and new tests with actual environment. Use existing internal builder and qualification scripts from authoritative repo; verify candidate-specific inventory/digest, source evidence and redaction. Native BPF/paired transport/OS alerts require real target. Preserve no public release and no fabricated signing. Full research evaluation only on approved data.

## Handoff

T12 final gate determines what is actually achieved. If empirical/native inputs absent, record exact blockers, continue independent V8/DN work.

Update the canonical checkpoint and immediately continue all independent work. Mark unavailable native prerequisites precisely; never convert fixture results into native qualification.
