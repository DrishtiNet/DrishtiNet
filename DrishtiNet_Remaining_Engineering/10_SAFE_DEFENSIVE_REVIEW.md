# 10 — Safe defensive remediation and human review completion

**Priority:** P1  
**Prerequisites:** 08; 09 optional advisory context  
**Requirement cross-reference:** V8 RM01–RM06; DN-A03, DN-A05, DN-G05  
**Suggested change set:** PR #19 — Evidence-bound defensive review

## Starting point

Existing read-only defensive counterfactuals and durable advisory review are foundations. Reconcile V8 safe remediation requirements rather than introduce autonomous network changes.

## Source entry points

Existing evidence, advisory decision/review, counterfactual simulation, native approval and audit modules; inspect `execution-pack/13_SAFE_REMEDIATION.md` and relevant owner maps.

## Implementation steps

1. Audit existing eligible advisory decisions, review receipts, scope and simulations. Determine which V8 requirements remain unmet. Do not turn simulated changes into actual mutations.
2. Implement missing read-only defensive recommendations, exact evidence and assumptions, preview of proposed operator actions, risk/limitations and explicit cancel/dismiss/acknowledge. Unknown evidence must not produce a definitive instruction to remediate.
3. Bind review to native actor, exact action, selected evidence, workspace and generation. Persist committed receipt and reconcile uncertain responses. Retention/deletion must preserve only authorized metadata; no feedback becomes training without separate consent.
4. If canonical specs mention real configuration changes, preserve them as disabled/unavailable unless a separately authorized, supported, narrowly scoped and independently audited operation exists. This prompt does not authorize applying firewall rules, modifying third-party systems, executing commands from LLM output or destructive remediation. Keep safe preview and human instructions as fallback.
5. Test stale/foreign scopes, cancellation, contradictory evidence, already reviewed decisions, duplicate receipt, restart and proof that simulations do not mutate system configuration. Verify renderer distinguishes recommended, simulated, reviewed and actually performed operations.

## Workstream acceptance gates

- [ ] Read-only defensive review and exact receipt are evidence-bound.
- [ ] No automatic destructive or unauthorized operation.
- [ ] Observed, inferred, simulated and reviewed states cannot be confused.
- [ ] Replay, cancellation and immutable-system tests pass.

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
