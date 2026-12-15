# 02 — Runtime P-profile and prospective forecast lifecycle

**Priority:** P0  
**Prerequisites:** 01 causal evidence foundation  
**Requirement cross-reference:** DN-G03, DN-E04–E05, DN-D03; V8 ML01–ML06, E01–E05 as applicable  
**Suggested change set:** PR #11 — Prospective P-profile shadow runtime

## Starting point

The old experimental CPU temporal model uses 32 features and five steps without verified real-time semantics. The offline qualification runner includes a persistence residual; current DANIE prediction status still reports P as not served. Do not equate these separate models or make a future forecast from an already known target.

## Source entry points

`backend/app/local_runtime/danie_runtime/intelligence.py`, `coordinator.py`, `routes.py`, `reference.py`, `backend/ml_engine/danie_graph/prediction.py`, `backend/ml_engine/danie_qualification/evaluation.py`, existing temporal and WorldModelEngine modules; discover exact paths.

## Implementation steps

1. Inspect existing P math, feature normalization, inference and evaluation contracts. Keep `danie-counter-v1` separate from the historical 32-feature temporal serving contract; do not feed incompatible vectors to a checkpoint.
2. Reuse the causal cadence and reference freeze from 01. Implement a bounded prospective forecast worker that issues a prediction from only cutoff-visible inputs *before* the named target interval begins. Start with the reproducible persistence baseline; add a classical/temporal model only when compatible features and artifact provenance are demonstrated.
3. Persist or recover a versioned forecast record with workspace/device/credential/source/grant/policy, issue time, input evidence and approval references, model/config digest, normalization, target interval/horizon, predicted vector and expiry. Define an immutable forecast ID and deterministic exact retry. If persistence needs an additive migration, preserve previous revisions.
4. Match committed target observations once, transactionally or with replay-safe processing. Only score an exact compatible future target after its availability. Preserve missed targets, clock uncertainty, late delivery, incomplete coverage and source discontinuity as explicit abstention. Do not select a forecast retrospectively using target values.
5. Compute normalized predictive residual using the existing math contract and a frozen reference scale; validate finite outputs and numerical bounds. Record score, per-feature explanation, target and forecast IDs, model digest, coverage and non-probabilistic calibration claim. Never alter D decision state or trigger an incident from P.
6. Expose a narrowly scoped private P shadow read, typed native broker/renderer contract only if needed. Report `unavailable`, `pending target`, `eligible shadow`, `expired` or precise equivalent; no fabricated zero score. Bound CPU, queue, artifact size, retention and cancellation; retired runtime cannot issue or evaluate new forecasts.
7. Test a controlled chronological stream with prediction issued before target, late reference approval, late target, unmatched window, gaps, duplicate delivery, race, restart, retirement, tampered model, nonfinite input and cross-device isolation. Compare offline and runtime P results for matching golden vectors and record baseline metrics on fixtures only.

## Workstream acceptance gates

- [ ] Forecast is prospectively persisted before its target begins.
- [ ] No target/future information or late approvals enter prediction.
- [ ] Exact target match, replay, expiration and restart verified.
- [ ] P scores and provenance exposed as shadow only; no P incidents.
- [ ] CPU and storage bounds and explicit abstention tested.

## Execution contract (apply to this file)

Act as the responsible principal engineer and independent reviewer for this workstream. Continue the existing DrishtiNet implementation; this file is an execution prompt, not a request to produce another plan. The starting review is PR #9, merged main `93f78b231b1fd9f4eec4e1c89113da6e23dc9b06`, workspace schema 14. Fetch and inspect actual `origin/main` and local changes first. A later merged revision supersedes this checkpoint. Do not repeat verified implementation.

Read root and applicable nested `AGENTS.md`, `docs/MASTER.md`, `docs/IMPLEMENTATION_STATUS.md`, `docs/DANIE_BACKEND_API.md`, `docs/FEATURE_PARITY_MATRIX.md`, `docs/danie/RESEARCH_AND_CLAIMS.md`, both `execution-pack/manifest.json` and `execution-pack-danie/manifest.json`, and their relevant phase files and engineering/run-loop contracts. The canonical manifests and tracker govern; the requirement mappings below are starting points, not replacements. Inspect exact paths and current contracts before changing them. Preserve unrelated work. Use `git status --short --branch`, `git fetch origin`, `git rev-parse HEAD`, `git rev-parse origin/main`, `git diff --stat`, `git diff --cached --stat`, and `git ls-files --others --exclude-standard` to reconcile safely. Never reset, clean, force checkout, or indiscriminately stage changes.

**Invariant:** local-first, account-free, no mandatory hosted backend or cloud inference; Rust is the native authorization broker; Python sidecar is authenticated private loopback only; SQLite workspace remains recoverable; separate enrollment, capture, retention, export and training authority. Only owned or explicitly authorized sources; metadata-first; no raw payload retention by default, permission bypass, covert surveillance, unauthorized exports, autonomous destructive remediation or unrestricted self-modification. Preserve strict ES2021, typed IPC, platform command allowlists, existing UI design, and frozen historical migrations. No invented scores, labels, hardware outcomes or delivery receipts. Shadow P/G/fusion must never create production incidents or silently replace the laboratory D policy. Do not activate production learning without an independent gate.

**Delivery:** reproduce defects, implement actual runtime integration, add positive/negative/concurrency/restart/recovery tests as applicable, run the relevant suites and broader regression, audit scope and security, and update `docs/IMPLEMENTATION_STATUS.md` plus owning maps/contracts with exact revision, commands, counts and limitations. Use `NOT_STARTED`, `IN_PROGRESS`, `IMPLEMENTED`, `FIXTURE_VERIFIED`, `RUNTIME_INTEGRATED`, `NATIVE_VERIFIED`, `RELEASE_QUALIFIED`; record external `BLOCKED` separately. Do not create another canonical tracker. If a dependency is unmet, finish independent work and document a precise continuation; do not fake success or weaken tests. Do not commit, push, merge, publish, or collect live external data without explicit authorization.

### Verification and handoff (mandatory)

Discover authoritative repository commands. Run targeted tests for each change and the applicable full backend (one fresh interpreter per module when needed), Rust, renderer and packaging lanes. At minimum for affected lanes:

```sh
# Backend: from backend/ using the repository environment
python -B -m unittest discover -s tests -p '<module>.py' -q
# Native
cargo test --offline --locked --manifest-path frontend/src-tauri/Cargo.toml -- --test-threads=1
# Renderer
npm --prefix frontend test -- --run --reporter=dot
npm --prefix frontend run lint
npm --prefix frontend run build -- --mode desktop-release
```

Use a fresh isolated candidate snapshot containing the entire dependency closure, including new source files, migrations, registration, capabilities, tests, manifests and lockfiles. Record the base, reproducible tree/diff digest, exact commands and outcomes. For packaging changes, rebuild `packaging/engine/drishtinet_engine.spec`, run authenticated schema readiness and `--model-smoke`; run the opt-in packaged telemetry tests with `DRISHTINET_TEST_PACKAGED_ENGINE` pointing to the fresh executable. A synthetic fixture, native compile, packaged two-process test, physical installed-app run and empirical model evaluation are distinct. If a platform is unavailable, report the precise blocker; do not claim the test ran.

Finish with: starting and ending source identity; completed requirement IDs; changed files; test results and failures; evidence of clean candidate verification; outstanding prerequisites; precise next operation; proposed PR title and dependency-complete inclusion list. Do not report completion with unexplained mandatory failures. Continue actual implementation until this workstream's independent gates pass or concrete blockers are recorded.
