# 01 — Causal temporal evidence and reference approval foundation

**Priority:** P0  
**Prerequisites:** Verified PR #9 or newer; no other new workstream  
**Requirement cross-reference:** DN-G03, DN-D01–D04, DN-E02, DN-R01; V8 ML01–ML06 as applicable  
**Suggested change set:** PR #10 — Causal temporal evidence foundation

## Starting point

Schema 14 records committed observations and grant links but does not record the approval time of saved reference samples. The live counter collector has no fixed causal prediction cadence. D scoring and G shadow reads exist; do not rewrite either. These missing temporal facts block a defensible prospective P score.

## Source entry points

`backend/app/local_runtime/danie_runtime/reference.py`, `coordinator.py`, `authorization.py`, `endpoint_counter_store.py`, `danie_workspace.py`, `migrations.py`, `danie_evidence/`, `frontend/src-tauri/src/endpoint_telemetry.rs`, `sidecar_protocol.rs`, `backend/ml_engine/adaptive_network/`.

## Implementation steps

1. Map every observation, reference approval, policy and model revision timestamp. Distinguish observation start/end, broker availability, actual approval commit, forecast issuance, target start/end and evaluation availability. Define clock quality, monotonic scheduling and bounded UTC uncertainty; do not assume synchronized clocks.
2. Specify a versioned prospective cadence and horizon contract for counters. Decide and document cadence, tolerances, reset/reconnect behavior and target matching. Use the existing source and sampling loop; do not manufacture regular observations from missing intervals. Reject or abstain on ambiguous clocks, incomplete windows or gaps. Separate cadence from old five-step forecast semantics.
3. Design minimal durable approval provenance keyed to exact workspace, endpoint, credential, source, policy, evidence and grant; record trusted approval commit time and approval identity. Do not backfill historical approval times with observation timestamps. Legacy approvals remain temporally unknown and ineligible for prospective reference replay until an explicit fresh approval of eligible retained data.
4. If schema 14 cannot represent the required facts, introduce an additive revision 15 (or next actual revision), keeping all prior DDL/checksums unchanged. Update native readiness, recovery supported ranges, backup, paired exact-schema rollback and migration fixtures. A fresh workspace, historical upgrade and interrupted upgrade must work.
5. Provide a read contract for eligible reference samples frozen at a supplied issuance cutoff. Every included observation must have ended, become available and been approved before the forecast target starts and within its source/policy/credential scope. Keep authorization retirement and retention semantics intact. Reference reads must not train or mutate state.
6. Establish golden timing cases and run fault injection: late evidence, late approval, duplicate approvals, boundary equality, clock jumps, old grant, credential rotation, recovery, stale generation, unavailable source, retention and process interruption. Preserve D's current lab behavior; prove old evidence cannot gain false temporal provenance.
7. Document the exact cadence and provenance contract that workstream 02 consumes. If scope is not satisfied, return explicit abstention rather than guessing a target.

## Workstream acceptance gates

- [ ] Trusted reference approval times and cutoff selection are durable and scoped.
- [ ] Prospective cadence and horizon are versioned, with gap and clock uncertainty semantics.
- [ ] Late or unknown approval cannot enter a historical forecast reference.
- [ ] Migration, readiness, recovery and old data preservation verified.
- [ ] Existing D and G behavior preserved.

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
