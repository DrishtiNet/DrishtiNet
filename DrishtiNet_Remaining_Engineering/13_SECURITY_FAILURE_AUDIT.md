# 13 — Independent security, privacy and failure regression audit

**Priority:** P0  
**Prerequisites:** Run after each sensitive change; full pass after 01–10  
**Requirement cross-reference:** DN-B03, DN-D02–D04, DN-Q04, DN-P04, DN-R04; V8 B01–B05, R01–R05, Q01–Q07  
**Suggested change set:** PR #22 — Security and failure hardening

## Starting point

Existing controls and Gitleaks final-diff scan are recorded. Neither a clean secret scan nor passing fixtures establishes comprehensive security or physical qualification.

## Source entry points

Root/nested threat model and AGENTS, `execution-pack-danie/06_THREAT_MODEL_AND_PRIVACY.md`, native broker/IPC, private routes, telemetry/rotation, SQLite/recovery, notification/model/provider modules; `backend/tests/test_l04_runtime.py`.

## Implementation steps

1. Build an authorized defensive threat-model matrix mapping each trust boundary, assets, attacker assumptions, existing controls and test evidence. Inspect exact code and dependency paths, not only documentation. Use controlled disposable environments; no testing against unrelated third-party systems.
2. Audit local sidecar bind/authentication, browser/forwarding header denial, native IPC allowlists, workspace/writer/generation fencing, secret handling, native approval, TLS pinning, pairing/rotation, signed transcript scope, replay, revoked/expired grants, retries, source attribution and capture/retention/export permissions. Keep private APIs inaccessible from LAN.
3. Test concurrent and interrupted writes, migration/recovery/rollback, evidence retention, full disk, artifact tampering, stale approvals, notification duplicate/uncertain outcomes and model/data provenance. Audit parser bounds, resource exhaustion, credential and log redaction and optional provider egress. Preserve historical data without restoring old authority.
4. Review cross-device and cross-workspace isolation, temporal leakage, shadow profile isolation, data poisoning, untrusted input and AI output. Confirm no unauthorized capture or active security mutation is reachable.
5. Inspect dependency lockfiles, third-party inventory and supported vulnerability/secret scan workflows. Classify findings by severity, reproducibility, affected versions, mitigation and residual risk; no disclosure of secrets. Fix verified issues, add regressions, rerun supported suites and record exact source digest. No fake clean bill of health or suppressed failing checks.
6. Define release-blocking risks and independent review handoff. Preserve negative-control evidence and explicit remaining platform/hardware dependencies.

## Workstream acceptance gates

- [ ] Boundary matrix and concrete regressions tied to actual code.
- [ ] No bypass of private loopback, consent, identity, retention or model gates.
- [ ] Confirmed actionable defects corrected; residual risks documented.
- [ ] Secret/dependency scan results tied to exact candidate.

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
