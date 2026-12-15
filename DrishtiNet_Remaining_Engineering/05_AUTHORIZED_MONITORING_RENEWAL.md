# 05 — Continuous consented monitoring and session renewal

**Priority:** P0  
**Prerequisites:** PR #9 baseline; independent of 01–04  
**Requirement cross-reference:** DN-A01, DN-C01–C05, DN-F01–F05, DN-U03, DN-D03–D04; V8 M01–M06, F01–F05  
**Suggested change set:** PR #14 — Consent-bound monitoring renewal

## Starting point

PR #9 persists enrollment host pins in Keychain and requires new session file and fresh native approval after restart. Flow grants expire after 30 minutes. Automatic grant renewal remains open; saved identity is not monitoring authority.

## Source entry points

`frontend/src-tauri/src/endpoint_monitoring_identity.rs`, `desktop_endpoint_telemetry.rs`, `desktop_endpoint_flow.rs`, `endpoint_telemetry.rs`, `endpoint_flow.rs`, `endpoint_flow_capture.rs`, `backend/app/local_runtime/danie_runtime/authorization.py`, `peer_permission.py`, `flow_grants.py`, `frontend/src/desktop/danie-device/PeerConnectionControls.tsx`.

## Implementation steps

1. Specify native consent semantics for an explicitly opted-in monitoring duration, sources, interfaces, approved addresses, host pin, enrolled credential, workspace, retention and expiry. Separate counters and flow collection. Default remains off. Define conditions that may renew an in-scope session versus those requiring fresh human approval.
2. Reuse current authenticated session transport. Design bounded renewal and reconnect with fresh challenge/grant binding, no reusing expired authority, no cross-generation or post-recovery silent restoration. A saved Keychain anchor authenticates a host, not a grant. Provide explicit stop/pause/revoke and visible state at both ends.
3. Implement bounded backoff, deadline and resource ownership; cancellation, temporary link loss, sleep/wake, address/interface changes, source permission loss, grant expiry, credential rotation, revocation and engine replacement. Reject late packets under retired periods and preserve gaps rather than zeros. Do not extend consent duration beyond the native operator's approved limit.
4. Inspect current one-session resource arbitration. If simultaneous counter/flow collection is required, coordinate separate sources/queues/permissions without double-counting or hidden escalation. If not safely supported, expose clear mode exclusion and document capability; do not bypass OS capture restrictions.
5. Make frontend lifecycle controls accurately reflect native status, including pending renewal, expiry, cancellation, disconnected, source unavailable, monitoring and reauthorization. No background service by default; any platform background mode needs explicit supported permission, visibility and stop controls.
6. Test timing boundaries, renewal races, lost ACK, old scope, denial, pin mismatch, session reuse, duplicate grant, sleep/wake, runtime restart, rotation, source changes and stop latency using disposable native process fixtures. Re-run packaged counters and flows. Physical installed-app qualification stays in 15.

## Workstream acceptance gates

- [ ] Renewal cannot extend or expand consent silently.
- [ ] Fresh grant and exact credential checks fence expired sessions.
- [ ] Reconnect, pause, revoke, rotation and restart behavior verified.
- [ ] Counters/flows remain separate and bounded; no covert collection.
- [ ] Renderer reflects actual native state, and packaged tests pass.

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
