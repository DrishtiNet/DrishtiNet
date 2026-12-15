# 04 — Governed candidate training, evaluation, activation and rollback

**Priority:** P1  
**Prerequisites:** 01; 02/03 needed only for candidates using those profiles  
**Requirement cross-reference:** DN-R01–R05, DN-E05, DN-U02, DN-Q02; V8 E01–E05  
**Suggested change set:** PR #13 — Governed adaptation lifecycle

## Starting point

Laboratory evaluated artifacts can be activated and rolled back; schema 14 adds durable receipts. Production promotion remains disabled without an independent cohort. The remaining work is consent-governed candidate construction, drift, repeatable evaluation and lifecycle orchestration, not unrestricted RSI.

## Source entry points

`backend/ml_engine/danie_adaptation/`, `adaptive_network/bundle.py`, `backend/app/local_runtime/danie_runtime/model_activation.py`, `danie_model_receipts.py`, `reference.py`, `review.py`, `frontend/src-tauri/src/danie_model.rs`, `frontend/src/desktop/danie-device/ModelArtifactPanel.tsx`.

## Implementation steps

1. Separate reference approval, incident feedback, training consent, evaluation and promotion. Bind each to current native actor, exact scope, retention and evidence cutoff. Denied/revoked consent yields no new eligible training rows; a review label alone never authorizes training. Redact exported manifests and handle deletion explicitly.
2. Reuse adaptation drift and candidate helpers. Produce bounded, deterministic candidate jobs only from approved eligible evidence with immutable input IDs/digests, code/model/config version, seed and cutoff. Exclude suspicious, contradictory, unauthorized, partial or poisoned data. Drift is a signal, never permission. Enforce CPU, memory, time, queue and cancellation budgets.
3. Build an independently provisioned evaluator with frozen baseline, validation and independent holdout, chronological and device-aware partitions, no overlap, no late evidence, no repeated holdout optimization. Bind the evaluation seal to candidate, baseline revision, dataset/cohort, feature contract, policy, exact evaluator version and metrics; reject self-asserted metrics and stale reports.
4. Verify current model loading, durable receipt and lineage behavior; extend only missing parts. Activation must atomically change actual served state after exact native approval, not just DB metadata. Verify scoring records the artifact digest. If a process dies around activation or receipt commit, reconcile idempotently; rollback must restore the prior compatible artifact and never reactivate old collection or training permissions.
5. Add post-activation monitoring, explicit review, candidate rejection and rollback paths. No unrestricted model mutation; the active model stays unchanged on failure, cancellation or insufficient independent evidence. Two complete candidate cycles on disposable authorized fixture data should include one rejected or denied path and a successful lab activation/rollback, not a production qualification claim.
6. Integrate typed learning, candidate status and review controls with honest loading/denial/error states. Never expose a privileged evaluation or approval bypass to React. Production promotion remains fail-closed if real qualification evidence is absent.
7. Test poisoning, conflicting feedback, cross-device isolation, retention, candidate tampering, stale approval, concurrent decision, runtime retirement, process restart, receipt recovery and deterministic job replay.

## Workstream acceptance gates

- [ ] Learning consent, training manifest and candidate isolation enforced.
- [ ] Independent evaluator seals exact artifacts and rejects contamination/stale baseline.
- [ ] Two bounded fixture cycles including rejection and rollback verified.
- [ ] Actual inference uses promoted artifact and records provenance.
- [ ] Production promotion blocked without independent qualification; no unrestricted RSI.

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
