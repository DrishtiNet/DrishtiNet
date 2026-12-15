# 11 — Independent scientific evaluation and calibration

**Priority:** P1  
**Prerequisites:** 01–04 for full D/P/G/adaptation comparisons; protocol/data audit can start immediately  
**Requirement cross-reference:** DN-Q01–Q02, DN-E04, DN-G03–G04, DN-R03; V8 E01–E05, ML01–ML06  
**Suggested change set:** PR #20 — Reproducible comparative research evaluation

## Starting point

The pinned synthetic offline runner and manifest validation exist. No approved independent native counter cohort is available in the recorded baseline. Independent performance, calibration and production promotion remain blocked.

## Source entry points

`backend/ml_engine/danie_qualification/evaluation.py`, `evaluation_input.py`, `evaluation_metrics.py`, `manifest.py`, `comparative.py`, `scripts/qualification/danie_manifest.py`, `docs/danie/RESEARCH_AND_CLAIMS.md`, `execution-pack-danie/07_RESEARCH_AND_EVALUATION.md`.

## Implementation steps

1. Freeze research questions and hypotheses before measuring. Compare static/pooled statistical baselines, device D, persistence P, compatible temporal P, causal G, aligned fusion and frozen/adaptive references. Keep source-compatible comparisons distinct; original 32-feature temporal checkpoint is not automatically comparable to five-feature counters.
2. Audit CICIDS2017, CSE-CIC-IDS2018, UNSW-NB15, TON_IoT or other relevant datasets for rights, labels, timing, devices, features and provenance. Do not manufacture native authorization or counters from unrelated flow data. Use approved attributable controlled observations or valid dataset-specific adapter only if semantics are demonstrable. External downloads/data use require explicit rights and authorization. Preserve a reproducible independent-cohort acquisition protocol if data are absent.
3. Freeze manifest, digests, event grouping, device-aware chronological train/validation/calibration/test splits, seeds, baseline definitions, metrics and alert budget. Prevent availability-time leakage, late approvals, repeated holdout use and overlapping events. Separate known and unseen devices. Keep final test inaccessible to candidate tuning.
4. Extend existing runner only for missing comparators, ablations (D-only, P-only, G-only, combined, missing/stale graph, frozen/adaptive) and compatibility checks. Include coverage/abstention and uncertainty. Define window/event precision, recall, macro F1, event detection, false alerts per eligible benign device-hour, delay from labeled event to available alert, PR-AUC/ROC-AUC where both classes exist, prediction error and per-device/scenario metrics. Scores are not calibrated probabilities; do not apply probability calibration claims without a probability model.
5. Run synthetic fixtures to verify mechanics. Run approved independent dataset only if all gates are satisfied, once under frozen plan; archive exact output, environment, source/model digests, denominators, failures and limitations. Never invent empirical numbers. No approved dataset => `BLOCKED` empirical lane, reproducible fixture results only; do not promote.
6. Feed actual evaluation evidence to adaptation/qualification gates through trusted report binding; do not use user-entered scores. Publish reproducible research tables only when measurements exist.

## Workstream acceptance gates

- [ ] Frozen independent protocol and provenance checks exist.
- [ ] Comparators/ablations run on compatible sources only.
- [ ] Metrics denominators, abstentions and data splits explicit.
- [ ] Synthetic results not passed off as empirical.
- [ ] Production calibration/promotion remains blocked until independent evidence.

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
