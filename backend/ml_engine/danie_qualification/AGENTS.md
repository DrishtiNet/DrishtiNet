# backend/ml_engine/danie_qualification/

> L2 | Parent: [ml_engine](../GEMINI.md)

Offline qualification for the DANIE research protocol. Manifest validation and labeled evaluation run locally. Model promotion and release require separate evidence.

`manifest.py` validates schema version 1. Required fields are rights, source, time bounds, device ids, label availability, split id, and a nonoverlap declaration covering train, validation, calibration, and test ids. Missing rights fails. Overlapping train and test ids fail. Other partition overlaps fail separately. A synthetic source is not an external dataset.

JSON decoding reports `invalid_json` for input that exceeds the interpreter's integer conversion limit.

`comparative.py` runs only after manifest validation. It returns `blocked_empirical`, leaves accuracy unset, and sets promoted false. An independent input directory does not unlock a metric: this package does not read outcome files as scores.

`evaluation_input.py` binds a pre-frozen plan and labeled `danie-counter-v1` observations to the manifest by SHA-256. It checks interval order, device and event separation, partition membership, and bounded per-profile policy grids before scoring. V3 requires a synthetic manifest and observation schema 2.

`holdout_review.py` validates a separately pinned independent-counter review and binds its five evidence references to the exact manifest, plan and observation bytes. It reuses split validation, requires an unseen endpoint and emits counts and digests without scoring or granting empirical qualification.

`evaluation.py` builds training-only references and a validation-only approved update. It compares robust device and pooled scores, static TX, causal persistence, and D+P on locked test windows. V2 and V3 freeze available policies from calibration before scoring final test inputs. V3 reports D, P, G, D+P, D+G, and D+P+G on the identical eligible counter cohort and preserves gaps during replay. Each matched row carries the aligned cutoff. The result seals the matched counter, target flow, and prior flow evidence identities. Supplemental static, pooled and approved-update diagnostics use these same rows and report their own abstentions or missing policy. Counter-only observations keep graph-dependent profiles unavailable.

`calibration.py` replays the same consecutive-window policy in calibration and holdout. It counts benign policy-exposure time, requires the pinned exposure and coverage floors, and selects the lowest alert threshold within the false-alert budget. A tie selects the highest clear threshold. Failure leaves the profile unavailable on holdout.

`flow_experiment.py` scores synthetic direction and protocol categories with the shared novelty function. Each calibration or test companion has `flows` and exact counter `pairs`. A pair names its flow evidence, writer epoch, clock offset bounds, and cutoff. An authorized, complete five-second flow window must cover the entire two-second counter interval within its clock bounds. Both inputs must be available at the cutoff. Impossible projected counter chronology rejects the fixture. A possible but overlapping clock envelope abstains from graph and flow-fusion scoring. Reference windows must have been available by the target flow start and share the endpoint, credential, writer epoch, grant, collection, and policy. The runner reports synthetic provenance and leaves empirical qualification blocked.

`evaluation_metrics.py` computes window and event diagnostics, coverage, abstentions, and device and scenario results from replay decisions. V3 supplies each supplemental matched event's first labeled interval from the full frozen test partition for detection delay. Recall and window metrics use the subset.

`ewma_experiment.py` adds an opt-in synthetic V3 comparison of persistence, training-only EWMA and approved-validation EWMA. It freezes each prediction from contiguous prior evidence available by target start, resets across invalid context, and reports per-feature error and eligible-window denominators on the exact common cohort.

`paired_uncertainty.py` reuses the frozen replay decisions from the exact V3 matched rows. Protocol `device_cluster_percentile_v1` sorts endpoint aliases and resamples whole endpoints with replacement. A replicate has the same number of draws as the eligible endpoint count. For each of 512 replicates, hash the ASCII seed `20261203`, zero-based replicate and zero-based draw slot joined by `:`. Read the digest as eight big-endian unsigned 32-bit words. Use the remainder of the first word below the largest multiple of the endpoint count that fits in the 32-bit domain. Every profile uses that same draw. The report hashes the resulting stream of one-byte endpoint indices. It computes pooled macro F1, event recall and false alerts per eligible benign device-hour, then takes the 2.5th and 97.5th percentile nearest ranks of the difference from D. At least five paired endpoints, two supporting endpoints per required label type, and 461 defined replicates are required. The report identifies unavailable intervals. Synthetic intervals do not estimate field performance.

`measurement.py` checks hardware, duration, counts, coverage, and limitations. It rejects a throughput claim when `counts.measured` is absent. It does not publish a benchmark number.

`negative_controls.py` rejects a changed manifest and a foreign workspace id. Revoked consent yields zero training rows in this local helper. Full-system native permission qualification is separate and not claimed. This package does not import `danie_adaptation`.

`release_gate.py` returns blocked when native journey, notarization, or independent labels are absent. It does not return released when those flags are all true, because flags are not evidence.

`fixtures/synthetic_valid.json` is a disjoint synthetic manifest for the validator. `fixtures/synthetic_invalid.json` overlaps a train id with a test id.

`fixtures/evaluation_synthetic_manifest.json` declares the device and chronological partitions for the positive runner fixture.

`fixtures/evaluation_synthetic_observations.json` supplies counter windows for known and unseen devices, event labels, gaps, drift, and denied or contaminated approvals.

`fixtures/evaluation_synthetic_plan.json` freezes fixture digests, model bounds, thresholds, and the unseen-device holdout.

`fixtures/evaluation_synthetic_calibration_plan.json` opts into v2 over the same original fixture. Its two calibration rows deliberately fail the full consecutive-policy exposure requirement and demonstrate abstention. Its plan SHA-256 is `09bc8f749d294d2bdcd51baf511354904bc83a664cd046667c6263730fb37ce3`.

[`test_danie_evaluation.py`](../../tests/test_danie_evaluation.py) builds the V3 fixture from pinned counter observations and deterministic category windows. The test runs the unchanged command twice with plan SHA-256 `b501b9a8e3beccc4f103fbbdd2355c8ed93bb0f486c0a1561598c761089bca0a` and compares its full JSON output. The fixture exercises matching and abstention. Native receipt admission and independent outcome evidence have separate qualification gates.

The stdlib command is [danie_manifest.py](../../../scripts/qualification/danie_manifest.py). A valid manifest alone exits 2 with `blocked_empirical`. Explicit pinned evaluation prints labeled offline diagnostics. See [RESEARCH_AND_CLAIMS.md](../../../docs/danie/RESEARCH_AND_CLAIMS.md) for commands and claim limits.

[PROTOCOL]: Update this header on change, then check AGENTS.md
