# DANIE 15.1 issue acceptance tracker

[Open workstreams](https://github.com/DrishtiNet/DrishtiNet/issues?q=is%3Aissue+is%3Aopen) · [Implementation evidence](../IMPLEMENTATION_STATUS.md) · [Canonical qualification dependencies](DANIE_15_1_REPORT_CROSSWALK.md#qualification-dependencies) · [Final acceptance issue #41](https://github.com/DrishtiNet/DrishtiNet/issues/41)

Snapshot: 2026-12-18, [organization main `47f37f7`](https://github.com/DrishtiNet/DrishtiNet/commit/47f37f7c691cc4b7c753e7a2c1075a7b43c6f284), schema 22. All 40 rows below were open. #1 and #4 were already closed; the historical [F02 source issue](https://github.com/soumyachk101/DrishtiNet/issues/56) recorded hosted offline npm verification, not a native offline release. Issue descriptions remain authoritative on acceptance. Update a row with the actual commit or candidate digest, command, result, and limitations before marking the corresponding issue complete.

**Partial** means useful evidence exists but not all criteria are met. **Waiting** means a prerequisite or external input must be supplied before the next acceptance step. A source test, hosted build, installed build-host test, clean-device run and release approval are distinct kinds of evidence. A green integration draft is not approval to merge it. Do not bypass consent, audit or release gates.

## Foundation

| Issue | Current evidence | Remaining acceptance |
| --- | --- | --- |
| [#2 F06](https://github.com/DrishtiNet/DrishtiNet/issues/2) Windows installer | Partial: [original failure](https://github.com/soumyachk101/DrishtiNet/actions/runs/48257294855/job/148142069118) was the CUDA probe after CPU-wheel installation; [#53's hosted Windows job](https://github.com/DrishtiNet/DrishtiNet/actions/runs/50303149931/job/155162018347) passed the corrected probe, smoke, native tests and private-handoff checks. | Retain an exact matching setup plus checksum, WebView2 and source receipts from a fresh x64 build; run the documented disconnected, standard-user clean-target journey. The hosted receipts ZIP is not an installer. |
| [#3 F05](https://github.com/DrishtiNet/DrishtiNet/issues/3) RustSec | Partial: [#47](https://github.com/DrishtiNet/DrishtiNet/pull/47) passed its RustSec job and proposes a pinned SPAKE2 prerelease; the [combined draft](https://github.com/DrishtiNet/DrishtiNet/actions/runs/50303575370) passed Core; the [main RustSec job](https://github.com/DrishtiNet/DrishtiNet/actions/runs/50312098550/job/155194622086) still reports RUSTSEC-2026-0620. | [Technical dependency review](DANIE_15_1_SPAKE2_DEPENDENCY_REVIEW.md) is recorded. Refresh evidence against current main on both supported native targets and obtain the maintainer's explicit prerelease risk decision. Do not merge the integration draft or suppress advisories. |
| [#5 F04](https://github.com/DrishtiNet/DrishtiNet/issues/5) Python audits | Partial: [#48](https://github.com/DrishtiNet/DrishtiNet/pull/48) is merged; the [exact-main Python job](https://github.com/DrishtiNet/DrishtiNet/actions/runs/50312098550/job/155194621802) passed for scanned packages. | Record the remaining CPU-wheel audit limitation below and frozen-engine evidence. The main Core run is still red for RustSec. |
| [#6 F07](https://github.com/DrishtiNet/DrishtiNet/issues/6) Apple Silicon installer | Partial: [#50](https://github.com/DrishtiNet/DrishtiNet/pull/50) added a candidate-bound lifecycle verifier. Earlier engine smoke is not a fresh installed-app run. | Obtain approved internal ad hoc build and an authorized clean ARM64 host; retain exact app/DMG hashes, inventory, and actual native import, recovery, reopen and shutdown receipts. |

### Python audit and CPU wheel evidence

The [December 17 baseline](https://github.com/DrishtiNet/DrishtiNet/actions/runs/50066073548/job/154349040933) reported 20 backend and 17 frozen-engine advisory rows, including repeated IDs. The [exact-main Python audit](https://github.com/DrishtiNet/DrishtiNet/actions/runs/50312098550/job/155194621802) now reports zero findings in scanned packages in both environments. Both scans explicitly skip the CPU Torch local build. The [main Core run](https://github.com/DrishtiNet/DrishtiNet/actions/runs/50312098550) still fails on the separate RustSec finding.

The two published CPython 3.12 wheels were hashed against the [official CPU index](https://download.pytorch.org/whl/cpu/torch/) and inspected without executing their contents:

| Official `torch 2.15.0+cpu` wheel | SHA-256 |
| --- | --- |
| Linux manylinux 2.28 x86_64 | `0955c7e3446326293f48af18fad67872fa31dee5a36a87690eb9e5be8b465be3` |
| Windows AMD64 | `5af9fb357790db09e62484b12032304f046c22c4b1895ca88c4cf5987ea369ca` |

Both report source revision `d0f2af8b66b20da4baa50644c0cd3f887a2eae2e`. The [upstream delta to v2.15.0](https://github.com/pytorch/pytorch/compare/d0f2af8b66b20da4baa50644c0cd3f887a2eae2e...v2.15.0) only changes a Ruff Python-version setting in `pyproject.toml`; [PyTorch's published advisory](https://github.com/pytorch/pytorch/security/advisories/GHSA-v32g-mr63-3j83) identifies 2.15.0 as patched. This is source-level evidence for that advisory, not a comprehensive binary audit or proof of the exact bytes previously installed by CI. Keep #5 open for the clean combined gate and recorded audit-coverage disposition.

## Cryptographic workstreams

| Issue | Current evidence | Remaining acceptance |
| --- | --- | --- |
| [#8 C01](https://github.com/DrishtiNet/DrishtiNet/issues/8) Trust boundaries | Partial: [#54](https://github.com/DrishtiNet/DrishtiNet/pull/54) inventories current custody and proposed profiles. | Resolve #3; independently review pinned libraries, licensing, platforms, custody and interoperability before adoption. |
| [#9 C02](https://github.com/DrishtiNet/DrishtiNet/issues/9) Format migration | Waiting on #8. | Record authenticated negotiated modes, distinguish unknown legacy states, and verify compatibility, rollback and restart. |
| [#7 C03](https://github.com/DrishtiNet/DrishtiNet/issues/7) Evidence envelope | Waiting on #8/#9. | Review opt-in envelope design, then verify compatibility, failure handling and overhead. |
| [#10 C04](https://github.com/DrishtiNet/DrishtiNet/issues/10) Telemetry transport | Waiting on #8/#9. | Review supported transport and verify the negotiated mode, lifecycle and measured timing. |
| [#11 C06](https://github.com/DrishtiNet/DrishtiNet/issues/11) Receipt signatures | Waiting on #8/#9. | Review key custody, rotation, revocation and legacy verification; measure the selected format. |
| [#13 C05](https://github.com/DrishtiNet/DrishtiNet/issues/13) Enrollment | Waiting on #8/#9; schema-22 pairing is not hybrid enrollment. | Obtain independent protocol review, then qualify consent, lifecycle and revocation. |
| [#12 C09](https://github.com/DrishtiNet/DrishtiNet/issues/12) Qualification suite | Waiting on #7/#10/#11/#13. | Retain authoritative vectors, interoperability and raw timing results, and independent review. |
| [#14 C07](https://github.com/DrishtiNet/DrishtiNet/issues/14) Recovery feasibility | Partial: [#57](https://github.com/DrishtiNet/DrishtiNet/pull/57) documents constraints, not measured devices. | After #8/#11/#13, use only authorized hardware and document measurements and independent review. |
| [#15 C08](https://github.com/DrishtiNet/DrishtiNet/issues/15) Posture evidence | Waiting on #9/#10. | Distinguish observed, offered and unknown states; retain uncertainty and keep financial assumptions separate. |

## Nano endpoint

| Issue | Current evidence | Remaining acceptance |
| --- | --- | --- |
| [#17 N01](https://github.com/DrishtiNet/DrishtiNet/issues/17) Endpoint contract | Partial: [#52](https://github.com/DrishtiNet/DrishtiNet/pull/52) defines the contract and exercises synthetic fixtures. | Resolve #8 and obtain independent review; fixture acceptance is not a deployed service. |
| [#20 N02](https://github.com/DrishtiNet/DrishtiNet/issues/20) Bounded scoring core | Partial: [#55](https://github.com/DrishtiNet/DrishtiNet/pull/55) proposes an arena, not a measured implementation. | Complete #17 and architecture/privacy review, then implement and check deterministic outputs, bounds, restart and measured footprint. |
| [#19 N03](https://github.com/DrishtiNet/DrishtiNet/issues/19) macOS adapter | Waiting on #17/#20 and authorized native access. | Verify documented APIs, consent, denied capabilities, sleep and discontinuity on supported targets. |
| [#18 N04](https://github.com/DrishtiNet/DrishtiNet/issues/18) Divergence scoring | Waiting on #19/#20. | Check abstention, missingness, benign workloads, drift and calibrated results against authorized baselines. |
| [#16 N05](https://github.com/DrishtiNet/DrishtiNet/issues/16) Offline WAL | Waiting on #7/#17/#20. | Validate atomic sequencing, bounded storage, restart and crash recovery; existing spools are not this evidence. |
| [#21 N06](https://github.com/DrishtiNet/DrishtiNet/issues/21) Forward-secure logs | Waiting on #11/#16. | Independently review key lifecycle and verify durable recovery and rollback evidence. |
| [#25 N07](https://github.com/DrishtiNet/DrishtiNet/issues/25) Compaction | Waiting on #16/#21. | Check raw retention and pins, bounded capacity, recovery and measured compression. |
| [#24 N08](https://github.com/DrishtiNet/DrishtiNet/issues/24) Forensic vault | Waiting on #7/#11/#16/#21. | Review recipient custody and scope, verify bounded use, restore and capacity-loss behavior. |
| [#23 N09](https://github.com/DrishtiNet/DrishtiNet/issues/23) Resumable sync | Waiting on #16/#21/#25. | Verify acknowledged retention, idempotent resume, limits and crash/clock behavior. |
| [#22 N10](https://github.com/DrishtiNet/DrishtiNet/issues/22) Linux adapter | Waiting on #17/#20. | Qualify consented user-space capabilities, denied/unavailable counters, restart and actual CPU/RSS. |
| [#28 N11](https://github.com/DrishtiNet/DrishtiNet/issues/28) Windows adapter | Waiting on #2/#17/#20. | Qualify supported read-only APIs, least privilege, restart and working set on authorized x64. |
| [#27 N12](https://github.com/DrishtiNet/DrishtiNet/issues/27) Android | Partial: [#59](https://github.com/DrishtiNet/DrishtiNet/pull/59) documents managed scope and synthetic consent cases. | After #17/#20, measure permissions, withdrawal, lifecycle and resource use on an authorized physical device. |
| [#26 N13](https://github.com/DrishtiNet/DrishtiNet/issues/26) iOS and iPadOS | Partial: [#58](https://github.com/DrishtiNet/DrishtiNet/pull/58) defines entitlement limits and fixture cases. | After #17/#20, confirm approved capabilities and measure native lifecycle, permissions and resource use on authorized devices. |

## Managed Gatekeeper

| Issue | Current evidence | Remaining acceptance |
| --- | --- | --- |
| [#29 G01](https://github.com/DrishtiNet/DrishtiNet/issues/29) Trust boundaries | Partial: [#56](https://github.com/DrishtiNet/DrishtiNet/pull/56) specifies opt-in scope and synthetic cases, not enforcement. | Resolve #8/#17 and obtain independent threat review for the managed environment. |
| [#30 G02](https://github.com/DrishtiNet/DrishtiNet/issues/30) Reconnect state | Waiting on #18/#21/#29. | Verify duration handling, unknown coverage, sleep, restart and revocation. |
| [#31 G03](https://github.com/DrishtiNet/DrishtiNet/issues/31) Admission policy | Waiting on #11/#23/#29/#30. | Verify defensive behavior in an authorized isolated environment or simulator, including stale evidence and approvals. No live rollout. |
| [#33 G04](https://github.com/DrishtiNet/DrishtiNet/issues/33) Intake and scheduling | Waiting on #23/#29. | Verify bounded authenticated queues, fairness, retry and backpressure at the issue's defined simulated-client loads. |
| [#32 G05](https://github.com/DrishtiNet/DrishtiNet/issues/32) Desktop evidence | Waiting on #18/#23/#24/#25/#30/#31. | Verify read-only/default-off evidence against the real contracts, including access, offline and accessibility cases. |

## Qualification and release

| Issue | Current evidence | Remaining acceptance |
| --- | --- | --- |
| [#34 Q01](https://github.com/DrishtiNet/DrishtiNet/issues/34) Two-Mac qualification | Partial: prior fixture and mounted evidence, not clean two-device testing. | After #6, use the same candidate digest on two authorized Macs and retain native lifecycle, enrollment and permission results. |
| [#35 Q02](https://github.com/DrishtiNet/DrishtiNet/issues/35) Independent evaluation | Partial: methods and synthetic fixtures only. | After #12/#18/#25, obtain an authorized independent cohort, labels, holdout custody, intervals and review. |
| [#36 Q03](https://github.com/DrishtiNet/DrishtiNet/issues/36) Resource measurements | Waiting on #16/#19/#20/#25/#31/#33. | Retain exact-build allocation, RSS, storage, battery and reconnect measurements; distinguish simulations from physical tests. |
| [#39 Q04](https://github.com/DrishtiNet/DrishtiNet/issues/39) SBOM and rights | Partial: [#45](https://github.com/DrishtiNet/DrishtiNet/pull/45) reconciles two mounted assets; draft Windows receipts also include an explicitly incomplete SBOM. | Resolve #2/#3/#5/#6, reconcile the exact candidate's native and bundled payloads, and record owner-reviewed rights. |
| [#40 Q05](https://github.com/DrishtiNet/DrishtiNet/issues/40) Offline packs and optional AI | Partial: [#51](https://github.com/DrishtiNet/DrishtiNet/pull/51) observes pack persistence/rejection; [L16](../L16_OFFLINE_INTEL_PACK.md#q05-source-regression-evidence) records fixture scope. [#61](https://github.com/DrishtiNet/DrishtiNet/pull/61) adds an interrupted pack publication regression. | Approved publisher roots and packs, exact installed offline/credential evidence, and separately approved provider identities. |
| [#38 Q06](https://github.com/DrishtiNet/DrishtiNet/issues/38) Independent review | Waiting on #12/#21/#24/#31/#33. | Obtain independent review of the expanded architecture and record scope, decisions and residual risk; prior schema-22 checks do not qualify it. |
| [#37 Q07](https://github.com/DrishtiNet/DrishtiNet/issues/37) Signing and beta | Waiting on #6/#34/#38/#39/#40. | Require exact authorized signing/notarization, update and rollback evidence, redistribution rights and explicit owner approval. No release by default. |
| [#42 Q08](https://github.com/DrishtiNet/DrishtiNet/issues/42) Research claims | Partial: internal drafts. | After #12/#35/#36/#38, trace claims to independent receipts and prior art and obtain author and IP review before disclosure. |
| [#41 Q09](https://github.com/DrishtiNet/DrishtiNet/issues/41) Final audit | Preliminary: this index is not final acceptance. | Re-fetch main and all issue states, verify every criterion against exact evidence, run applicable regressions and audits, and record remaining release gates. |
