# 07 — Device/fleet and analyst functional parity audit

**Priority:** P1  
**Prerequisites:** 01–06 where their controls are exposed; independent stored-read work can start earlier  
**Requirement cross-reference:** DN-F04, DN-A03–A05, DN-U01–U03, DN-D04; V8 D01–D05, F01–F05, A01–A06, U01–U06  
**Suggested change set:** PR #16 — Device and analyst integration

## Starting point

PR #9 exposes remote flow history (four windows per page), cutoff graph, native incident workflows and restart-safe enrollment. V8 matrix still distinguishes desktop projections from legacy analyst functions. Determine actual unmet capabilities before implementation; do not recreate existing capture, inventory or renderer features.

## Source entry points

`docs/FEATURE_PARITY_MATRIX.md`, `frontend/src/desktop/`, `PeerFlowEvidence.tsx`, `peerFlowClient.ts`, `PeerConnectionControls.tsx`, `danie-alerts/`, `CapturePreviewPanel.tsx`, `backend/app/local_runtime/desktop_inventory.py`, `live_flow_history.py`, `danie_runtime/flow_reads.py`, `frontend/src-tauri/src/danie_peer_flow.rs`.

## Implementation steps

1. Trace each existing V8 analyst and device workflow from UI through typed IPC, platform allowlist and native/private route. Reconcile stale parity statements with committed source. Classify registered/projection/unavailable/trust-blocked. Do not copy legacy JWT/server assumptions into desktop.
2. Complete confirmed gaps for bounded device/fleet history, scoped telemetry, per-device coverage, retained evidence selection, reference warm-up and review; display original source, credential and authorization. Do not infer identity from IP, combine counters with flows as if independent packet counts, or treat missing device as offline proof. A bounded multi-device view may aggregate only compatible authorized records with honest coverage.
3. Preserve existing PCAP/PCAPNG, flow CSV, local passive observations, topology and offline evidence workflows. Where requirements demand additional analyst features, use bounded local metadata, native file grants, validation, cancellation, privacy and exact provenance. Active scanning is not a default capability and must not be enabled without an explicit supported owned scope and authorization; prefer passive evidence.
4. Wire new P/G/fusion, adaptation, consent renewal and pairing states only after their actual contracts exist. Show laboratory/shadow and abstention explicitly. Separate model status from inference qualification, native notification acceptance from delivery, incident feedback from learning consent.
5. Audit generation/selection races, out-of-order replies, stale credential, failed IPC, uncertain receipts, pagination, recovery and keyboard/a11y. Preserve the existing design system and Windows tester command scope. Run renderer tests, strict lint/build and existing Chromium/WebKit layout checks; synthetic IPC is not native acceptance.
6. Reconcile public website claims only where factual status or security documentation is incorrect; no rebranding, visual redesign or hosting changes. Keep legacy browser features separate and do not advertise unsupported parity.

## Workstream acceptance gates

- [ ] Confirmed remaining analyst workflows integrated or accurately unavailable.
- [ ] Fleet/device data is attributable, bounded and coverage-aware.
- [ ] New runtime controls are typed and generation-fenced.
- [ ] Existing desktop design and legacy behavior preserved; visual and regression checks pass.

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
