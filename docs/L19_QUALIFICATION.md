# L19 candidate qualification and handoff

**Qualification evidence and promotion are pending.** The testing team records results against the exact packaged Apple Silicon candidate. The release lead uses the completed matrix for the L19 handoff to L20. The L20 distribution and L21 private beta gates require their own evidence. [Production plan](PRODUCTION_PLAN.md#dependency-order) · [Implementation status](IMPLEMENTATION_STATUS.md) · [L20 distribution](L20_DISTRIBUTION.md#qualification-prerequisites-and-outcomes) · [L21 private pilot](L21_BETA_GATE.md#private-pilot-review-readiness-g6).

## Bind the evidence to the candidate

| Required record | What to hand off | Status |
| --- | --- | --- |
| Candidate identity | Installer filename, expected and observed full SHA-256, checksum manifest reference, source commit and any packaged local changes, app and bundled engine versions, dependency versions, workspace schema, model artifact digest, and pack trust-root configuration. A mismatch fails candidate identity. Record each distinct installer SHA-256 separately, including keyed and unkeyed builds. | `pending` |
| Reference hardware | macOS Apple Silicon, 8 GiB RAM, SSD, CPU inference, no optional LLM. Record exact Mac model and chip, RAM, macOS version and build, storage, power mode, and background workload. Identify the clean install target and any VM used for workflow evidence. Capacity measurements require the physical reference profile. | `pending` |
| Run and fixture identity | Tester, run ID, UTC start and end, environment and network policy, versioned fixture manifests and hashes, fixed seeds, exact commands with sensitive values redacted, actual outputs and exit statuses, and links to redacted artifacts and known gaps. Use scripted synthetic fixtures, licensed approved samples, or isolated owned labs. | `pending` |

## Capacity fixtures and budgets

- **Fixture A** — 1 local monitored endpoint, 100 inventory assets, 500 edges, 10 metadata events/s sustained for 30 min.
- **Fixture B** — 1,000 inventory assets, 5,000 graph edges, 100 events/s synthetic bounded ingestion for 30 min (not real LAN capture claim).
- **Fixture C** — authorized 100 MiB import ceiling, malformed/empty/oversized cases, burst of 1,000 events/s for 10 s to exercise overload behavior.

These initial engineering targets apply to baseline A except where shown. Record the measured result and comparison for each applicable row. Document the configured candidate limits and use measured capacity for release claims.

For separate Windows x64 qualification, the initial secondary reference profile is a CPU-only laptop with 16 GiB RAM and an SSD. Record the hardware, OS build, drivers and WebView. Establish the Linux reference profile when that target is supported. Profile optional local models separately before enabling them. [Platform scope](MASTER.md#platform-scope-and-recorded-evidence) · [Provider acceptance](AI_PROVIDER_ARCHITECTURE.md#acceptance).

| Metric | Initial target | Required measurement |
| --- | --- | --- |
| Native shell visible | ≤ 3 s cold start | p50/p95 from 20 launches. |
| Engine ready | ≤ 15 s warm, ≤ 30 s cold, excluding displayed first migration | Native lifecycle timestamps. Record any displayed first migration separately. |
| Idle CPU | ≤ 2% of one logical core average over 5 min | OS sampler with collector paused. |
| Typical monitoring CPU | ≤ 20% of one logical core average over 30 min | Capture source and documented workload. |
| Memory | ≤ 600 MiB idle without loaded ML, ≤ 1.5 GiB total working set with baseline ML | Whole process tree with RSS or working-set method. |
| Ingest durable ACK | p95 ≤ 1.5 s at A | Commit timestamp and queue depth. |
| UI data freshness | p95 ≤ 3 s when healthy | Event observation to renderer, excluding offline spool. |
| Basic query | p95 ≤ 300 ms at A, page ≤ 200 | Separate warm and cold runs. |
| Graph rebuild | ≤ 3 s at A, ≤ 20 s at B or cancellable degraded result | Topology size, path caps, and runtime. |
| Forecast | p95 ≤ 3 s per supported window after warmup | CPU only. Record model and version, horizon, and features. Forecast performance claims require measurements. |
| Graceful quit | ≤ 10 s under normal load | Durable ACK and process cleanup. |
| Default workspace | 2 GiB quota + explicit artifact/backup sizes | 7/30/90-day retention projection. |
| Compressed package | Initial target ≤ 1 GiB | Actual compressed size and PyTorch dependency size. |
| Battery | Set threshold after baseline | Compare paused and active in matched 30-min sessions. Report power draw, CPU and limitations. |

Report cold and warm runs separately, with sample counts, p50/p95/max, CPU normalization, memory units, duration, and disk growth. Compare baseline and candidate on the same hardware and data. Record offered, committed, queued and dropped events, coverage and gaps, UI responsiveness, cancellation time, and the return to a healthy state. For B/C, report measured capacity and observed degradation with the relevant UI state.

The testing team can sample an already-running app and its current direct engine child from a private working directory. Set `APP_PID` and `ENGINE_PID` to the observed processes for this run. Start a new sample file after engine replacement. Keep latency, throughput, disk growth, and process-lifetime peak measurements in their own evidence records.

```sh
umask 077
repo=/path/to/DrishtiNet
python3 "$repo/scripts/qualification/profile_native.py" --app-pid "$APP_PID" --engine-pid "$ENGINE_PID" \
  --duration-seconds 1800 --hz 1 > profile.jsonl
python3 "$repo/scripts/qualification/summarize_profile.py" profile.jsonl > profile-summary.json
python3 "$repo/scripts/qualification/qualification_record.py" < qualification-record.json
```

The sampler emits role, monotonic elapsed time, availability, RSS bytes, and the OS `ps` CPU percentage. Its sample maximum can miss peaks. CPU percentage is a decaying OS average. The record validator checks the seven required outcomes and redacted evidence IDs, while the maintainer reviews the evidence itself. [Profiling tools](../scripts/qualification/AGENTS.md).

Record configured limits and the observed boundary for import size and temporary storage, ingest queue and spool, database and free-space reserve, query page size, graph and path enumeration, forecast and simulation admission, deadlines, and cancellation. The documented candidate limits include a 256-record and 2 MiB spool with an 8 KiB per-file bound, a 512 MiB SQLite cap with a 64 MiB free-space reserve, and graph caps of 200 nodes, 1,000 directed edges, six edges per path and 50 paths per result. The CPU path admits one forecast at a time with up to four Torch intra-op threads, 5,120 CSV flow rows and 512 model windows. The simulation admits one run at a time and applies a cooperative three-second deadline. Record the observed limit and time to exit for each bound exercised. [Recovery limits](L19_RECOVERY.md#interruption-restart-and-storage) · [Graph limits](L17_EVIDENCE_GRAPH.md) · [Forecast limits](L15_MODEL_CARD.md) · [Simulation limits](L18_COUNTERFACTUAL_SIMULATION.md).

## Handoff matrix

G2 requires clean packaged startup, lifecycle, broker authentication and IPC evidence. G3 requires consent and revocation, durable ingest, storage and retention, and accurate coverage through restart. G4 requires evidence for the served artifacts and offline intelligence provenance. Label approved experimental features with their evidence limits, show unavailable features explicitly, and keep features with unmet safety or security criteria disabled.

| Check ID | Required evidence and acceptance | State | Evidence |
| --- | --- | --- | --- |
| `capacity_a` | Full 30-min A run offline on the reference Mac. Stable ingestion and responsive native UI, applicable budgets met, bounded resource growth, durable ACK and honest coverage, and clean shutdown and recovery. Include the measured capacity statement and its scope. | `pending` | Pending |
| `capacity_b` | Full 30-min B synthetic run. Record throughput, queue and resource peaks, and graph rebuild within 20 s or a cancellable degraded result. Show visible truncation, reduced analytics or paused input and corresponding gaps when limits are reached. Confirm responsiveness, bounded growth and recovery after load. | `pending` | Pending |
| `capacity_c` | Record the authorized 100 MiB import boundary and malformed, empty and oversized fixture outcomes, plus the 10 s burst at 1,000 events/s. Show bounded temporary storage and queues, a visible rejection or overload state and any coverage gap, and responsive cancellation or return to a healthy state. Confirm committed data survives and account for any rejected or dropped input. | `pending` | Pending |
| `offline` | Both clean-target runs, disconnected and with an uplink under OS-enforced off-host denial and app offline policy. Cover install through quit, including missing/stale intelligence as applicable. Retain observed process tree, broker authentication, numeric loopback listeners, absent default LAN listener, and app-attributed network activity over the recorded windows. External attempts, including denied attempts, fail. [Offline proof procedure](L19_OFFLINE_PROOF.md). | `pending` | Pending |
| `recovery` | Candidate-specific crash before commit and lost-ACK replay, restart and cleanup, overflow and storage pressure, interrupted writes and migration failure, suspend/reboot, encrypted backup and separate restore, and verified compatible-bundle rollback. Record integrity, scoped counts, loss bounds, visible gaps, consent, and recovery times. [Recovery procedure](L19_RECOVERY.md). | `pending` | Pending |
| `native_e2e` | Clean install and launch without dev tools. Complete account-free offline workspace creation, native import and owned capture with consent and revocation, saved history and diagnostics, fixture-backed graph and labeled forecast, read-only preview, report export, encrypted backup and restore, restart and quit with no orphan or listener. Include accessibility and native error states. [Native workspace checklist](L13_NATIVE_WORKSPACE.md) · [Native journey](L19_OFFLINE_PROOF.md#native-journey). | `pending` | Pending |
| `security` | Candidate-scoped defensive review and negative-test results from isolated fixtures. Record broker authentication and generation isolation, typed IPC and path grants, workspace scope, origin/CORS and egress controls, injection and traversal/symlink protections, log and secret handling, input/model integrity, and signed-pack rejection and rollback where provisioned. Include finding severity, owner, disposition and remediation evidence. All required security criteria must pass and every high or critical issue must be resolved. [Broker boundary](L07_BROKER_BOUNDARY.md) · [Offline proof](L19_OFFLINE_PROOF.md#redacted-evidence-and-disposition) · [Pack qualification](L16_OFFLINE_INTEL_PACK.md#testing-team-checklist). | `pending` | Pending |

Use `pending` before a required result is available, `pass` when all required criteria for the row have redacted supporting evidence, `blocked` when a required prerequisite or evidence source prevents completion, and `fail` when an observed result misses a required criterion. Record the owner and specific reason for each blocked or failed result. Readiness requires the identified candidate and reference profile, a `pass` with usable evidence for every required check, and zero unresolved high or critical issues. A missing or incomplete required result blocks readiness regardless of row state.

Retain redacted observations, counts, timings, fixture aliases, digests, safe error codes and evidence references. Remove credentials, broker tokens, signing and Keychain material, personal or machine identifiers, private paths, full external addresses, customer data, raw telemetry and payloads from shared outputs, screenshots and diagnostics. Record observation gaps and limit claims to the candidate, scope and windows observed.

## Carry-forward evidence gaps

- **L13** still requires clean-target native functional, fault-injection and accessibility evidence, including consent, saved history, diagnostics and crash cleanup. Earlier clean-install, native monitoring, and Keychain and picker gaps remain open where they lack evidence. [Implementation status](IMPLEMENTATION_STATUS.md#l13-testing-team-build-on-2026-11-28).
- **L15** still requires approved independent data with rights and provenance, held-out metrics and calibration for the served artifact against baseline and ablation, and reference CPU and memory measurements. Keep forecast scores experimental and preserve their model-step and insufficient-evidence labels until the relevant evidence supports promotion. [Model card](L15_MODEL_CARD.md) · [Offline evaluation](L15_OFFLINE_EVALUATION.md).
- **L18** still requires packaged runtime, offline and fault-injection evidence for baseline immutability, invalid/foreign/stale target rejection, single admission, cancellation, deadline and restart, and unchanged workspace and network state. [Simulation checklist](L18_COUNTERFACTUAL_SIMULATION.md#testing-team-checklist).
- **L16** remains blocked for signed-pack qualification until release engineering supplies an approved Ed25519 public trust root via the authenticated release channel and signed qualification revisions. Keep the publisher private key in the protected release environment. An unkeyed candidate can supply missing-pack and unavailable-trust evidence. Keyed import, stale-pack behavior, signed-pack rejection and rollback evidence require the keyed candidate under its own SHA-256. Missing provisioning blocks affected checks and L16-dependent L20 release work. [Offline pack qualification](L16_OFFLINE_INTEL_PACK.md).

**Promotion remains `pending`.** Hand off the completed matrix, redacted evidence references, measured capacity statement and issue register for the identified candidate once all required results are available.
