# 08 — Production evidence-grounded Cyber Digital Twin

**Priority:** P1  
**Prerequisites:** Authenticated flow graph in PR #9; 03 for richer shadow intelligence only  
**Requirement cross-reference:** DN-G01, DN-G05, DN-D04; V8 T01–T06, A01–A06  
**Suggested change set:** PR #17 — Production Twin evidence integration

## Starting point

Existing topology, stored assets, evidence graph, read-only defensive simulation and conditional exposure exist. PR #9 fixes observed/inferred relation provenance. The production Twin view remains open; remote flow graph uses unknown destination aliases, not verified enrolled peers.

## Source entry points

`backend/app/local_runtime/danie_twin/`, `danie_runtime/flow_reads.py`, `intelligence.py`, `backend/ml_engine/danie_graph/causal.py`, existing topology/checkpoint/reachability/advisory modules; `frontend/src/desktop/DesktopTopologyPanel.tsx`, `EvidenceGraphPanel.tsx`, `TopologyCheckpoints.tsx`.

## Implementation steps

1. Inventory existing Twin entities, projection, topology checkpoints, vulnerability/advisory packs, reachability and exposure contracts. Do not create a second graph authority or overwrite stored topology with transient flow data.
2. Connect authenticated flow evidence to cutoff-aware projections with typed nodes for enrolled endpoint, observed address alias, stored asset, vulnerability and inference. Record availability, observation interval, credential, authorization, provenance, freshness and graph completeness. Never treat address equality as device identity or a communication edge as exploitability.
3. Reuse versioned bounded graph snapshots and historical checkpoint comparison. Preserve `empty`, `unavailable`, `partial`, `unknown`, `stale` and truncation semantics. Keep historical inferred relations marked inferred. Apply retention, scope and cutoff to every derived result.
4. Connect verified local advisory metadata where exact software/version association exists. Explicitly report missing or untrusted advisory material; no online lookup or fabricated vulnerability by default. Separate conditional exposure assumptions and uncertainty from observed facts.
5. Extend the existing read-only counterfactual comparison for eligible evidence (for example remove a modeled relationship or exposure flag in an in-memory copy). Do not change actual routes, firewall, devices or permissions; simulation is not prevention proof. Report before/after paths and assumptions deterministically.
6. Build the missing production Twin view using existing visual components, snapshot and evidence links, coverage badges and scoped read contracts. Test foreign scopes, future evidence, unknown destination, retired credential, partial graph, stale data, deletion, replay, inferred provenance, simulation immutability and native/renderer bounds.

## Workstream acceptance gates

- [ ] Twin shows committed flow, stored assets and inference as distinct evidence types.
- [ ] Historical cutoff and unknown identity preserved; no invented edges.
- [ ] Read-only counterfactuals cannot modify actual system.
- [ ] Advisory and conditional exposure claims disclose limits.
- [ ] Typed view, snapshot replay and retention tested.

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
