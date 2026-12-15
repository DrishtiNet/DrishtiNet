# 15 — Installed two-Mac, real BPF and OS notification qualification

**Priority:** P0 / external  
**Prerequisites:** Begin once installable candidate exists; repeat on final candidate after 05/06/07/13  
**Requirement cross-reference:** DN-C05, DN-F05, DN-A06, DN-P02–P05, DN-Q05; V8 P01–P05, M01–M06, Q01–Q07  
**Suggested change set:** Qualification lane — physical two-device evidence

## Starting point

Packaged two-process tests passed: measured Darwin loopback counters and synthetic capture flow. Actual installed two-Mac journey, BPF device access, camera and OS notification delivery are not qualified. Build host lacked second Mac, BPF read permission and Developer ID.

## Source entry points

`docs/IMPLEMENTATION_STATUS.md#stabilization-after-pr-8`, `docs/L10_NATIVE_MONITOR.md`, `docs/DANIE_BACKEND_API.md`, native packaged test modules and release instructions.

## Operator prerequisites

Two owned/explicitly authorized Apple Silicon Macs, a controlled private LAN, exact candidate installer and digest, disposable workspaces, visible native camera/capture/notification permissions, and operator availability. Do not change device permissions or install software without explicit approval. Do not capture other users' traffic. If prerequisites absent, prepare the matrix and mark physical execution BLOCKED; continue software tests elsewhere.

## Execution steps

1. Record OS/hardware, candidate tree and executable/installer hashes, clean install status, app signature type, network scope and source limitations. Open isolated fresh workspaces, confirm offline readiness and no mandatory account/LLM. Verify sidecar private loopback.
2. Enroll Mac B on Mac A using file and then QR/camera paths as applicable. Confirm exact fingerprint and code where required, verify committed receipt. Test cancel/deny and expired invite. Confirm no collection begins merely from enrollment.
3. Grant counter collection and retention separately on host and endpoint. Observe actual measured authorized counter interval and matching durable evidence/ACK with grant and credential provenance. Exercise denied approval and unavailable interface; no fabricated zero samples.
4. Grant separate flow capture on a permitted interface using supported macOS BPF mechanism. Generate benign controlled traffic only within the authorized lab; verify recorded directional metadata, source scope, actual loss/coverage and graph cutoff. Verify counter-only grants cannot send flows. If BPF unavailable, explicitly block this lane; do not bypass permissions.
5. Exercise reference warm-up and explicit approval; use a labeled controlled laboratory fixture to check D incident path (no real attack claim). Verify persisted incident and outbox, permission denial, OS acceptance, visible delivery, click navigation and human acknowledgment separately. Record only redacted timings and receipt IDs.
6. Exercise pause/stop, sleep/disconnect/reconnect, renewal if implemented, expired grants, permission loss, interface changes, rotation and revocation. Verify old keys/grants stop admitting observations. Restart both devices, verify saved identity and fresh required consent; recovery cannot resurrect authority. Verify authorized backup/restore with disposable data.
7. Record expected vs observed for every case, artifact digest, redacted evidence ID, time, pass/fail/blocked and precise reason. Repeat failed cases after fixes. Never describe synthetic capture as physical BPF or acceptance callback as visible delivery. Repeat applicable cases for the final signed release candidate.

## Workstream acceptance gates

- [ ] Candidate-bound physical counter journey verified or blocked.
- [ ] Actual BPF, camera and installed OS notification outcomes separately recorded.
- [ ] Negative controls prove denied/revoked/retired collection stops.
- [ ] Rotation, restart and recovery tested without restored old grants.
- [ ] No real-world detection claim from controlled laboratory fixture.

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
