# 12 — System performance and bounded-resource qualification

**Priority:** P1  
**Prerequisites:** Integrated runtime; repeat after major changes  
**Requirement cross-reference:** DN-Q03, DN-D03–D04; V8 Q01–Q07, ML06 as applicable  
**Suggested change set:** PR #21 — Performance and stress qualification

## Starting point

PR #9 records limited fixture numbers: fresh sidecar 548 ms, reopen 485 ms, RSS 77.9/76.3 MiB, four synthetic flow submissions 7.2–11.3 ms, one G read 5.8 ms. These are build-host observations, not full performance benchmarks.

## Source entry points

`backend/ml_engine/danie_qualification/measurement.py`, packaging scripts, `endpoint_telemetry.rs`, `endpoint_flow.rs`, runtime storage and scorer modules, `docs/IMPLEMENTATION_STATUS.md`.

## Implementation steps

1. Define benchmark scenarios, hardware/OS, exact source and artifact digest, warm/cold states, sample counts, load profiles, units, coverage, measurement method and budgets before testing. Do not treat targets as results.
2. Measure startup, reopen, CPU/RSS, bounded capture and admission throughput, queue saturation, commit/ACK latency, D/P/G/fusion scoring, graph read, prediction, notification submission, evaluation job, storage growth, retention, backup/restore and UI responsiveness. Separate synthetic stress from actual authorized collector measurements.
3. Use controlled disposable workspaces and bounded test load. Avoid stressing third-party systems. Include multi-device isolation, slow writer, full disk, malformed data, disconnect, restart, cancellation, backpressure and permission loss. Report p50/p95/p99 with sample sizes where meaningful; distinguish missing lanes.
4. Identify measured bottlenecks; optimize only after evidence. Preserve transactional semantics, quotas, authorization, source fidelity and deterministic replay. Repeat identical benchmark and regressions after changes. Avoid reducing security checks to improve throughput.
5. Store reproducible scripts and redacted result records in existing qualification structure. Record environment, exact commands and raw aggregate measurements; do not claim hardware lanes not performed.

## Workstream acceptance gates

- [ ] Reproducible measured baselines and declared workload exist.
- [ ] Resource limits and stress/failure cases verified.
- [ ] Optimizations maintain security and provenance.
- [ ] Synthetic and physical measurements distinguished.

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
