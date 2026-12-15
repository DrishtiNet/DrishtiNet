# 06 — Secure manual-code discovery and onboarding completion

**Priority:** P0  
**Prerequisites:** PR #9 baseline; coordinate with 05 only if native contracts overlap  
**Requirement cross-reference:** DN-P01–P05, DN-U01, DN-C01; V8 P01–P05  
**Suggested change set:** PR #15 — Secure code-only onboarding

## Starting point

Invitation files, QR/PNG/camera and eight-digit transcript-bound SPAKE2 on pinned TLS exist. Code-only discovery is explicitly open. Camera and Keychain physical acceptance remain unqualified.

## Source entry points

`frontend/src-tauri/src/desktop_pairing.rs`, `endpoint_pairing_qr.rs`, `endpoint_pairing_camera.rs`, `danie_pake.rs`, `danie_pake_wire.rs`, `endpoint_pairing_tls_client.rs`, `endpoint_pairing_tls_server.rs`, `endpoint_pairing_host.rs`, `frontend/src-tauri/danie-pairing/`, `frontend/src/desktop/EndpointPairingPanel.tsx`.

## Implementation steps

1. Document the existing file/QR pin and PAKE trust boundary. Design a code-only discovery mechanism using reviewed primitives, bounded local discovery and explicit host identity confirmation. Discovery data is untrusted. A short code must not be a bearer credential, must not authorize monitoring, and cannot silently replace an independently authenticated host binding.
2. Define explicit local-network scope, invitation expiry, attempt quotas, rate limits, cancellation, replay resistance and ambiguous-host handling. Do not expose secrets in advertisements, logs, renderer state or diagnostics. Bind PAKE and enrollment proof to exact intended invitation/session and peer identities according to the reviewed protocol. If the existing protocol cannot safely establish initial trust from only eight digits, retain the safe long-form/QR fallback and mark short-code-only blocked rather than weaken trust.
3. Implement native discovery service and native confirmation using supported platform APIs. Require explicit user interaction and show exact host/peer identity before committing. Keep FastAPI private. The durable enrollment receipt, registry, rotation and revocation contracts stay authoritative.
4. Integrate manual pairing input and native discovery status into the existing desktop design. Preserve file, PNG and camera fallbacks and current cancellation behavior. Enrollment alone leaves device unauthorized for monitoring.
5. Add protocol and UI tests: malformed code, wrong code, wrong pin/host, multiple candidates, invitation expiry, attempts, stale generation, replay, cancellation during native dialog, late receipt, wrong workspace, malicious discovery data, and successful enrollment receipt. Reverify QR and camera path without claiming physical camera execution.

## Workstream acceptance gates

- [ ] No weaker trust path than existing enrollment; reviewed protocol and bounded attempts.
- [ ] Code-only discovery is safe or explicitly blocked with working fallback.
- [ ] Enrollment receipt authoritative; no monitoring granted by pairing.
- [ ] Cancellation, ambiguity, replay and stale-generation tests pass.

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
