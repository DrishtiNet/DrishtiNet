# 14 — Windows, Linux and mobile/gateway capability qualification

**Priority:** P2  
**Prerequisites:** Primary macOS stable; 13 before enabling new privileged capabilities  
**Requirement cross-reference:** DN-U04–U05, DN-B03; V8 W01–W06  
**Suggested change set:** PR #23 — Platform-specific qualification and parity

## Starting point

Windows x64 is a restricted tester with Inventory, Graph and Diagnostics; native installer qualification is not complete. Linux/Intel macOS are unavailable in the recorded parity matrix. Mobile/gateway are expansion work, not current support.

## Source entry points

`frontend/src-tauri/tauri.windows.conf.json`, `capabilities/windows-primary.json`, `main.rs`, `monitor_source.rs`, Windows private paths/lease/supervisor, `docs/FEATURE_PARITY_MATRIX.md`, `execution-pack/15_WINDOWS_PARITY.md`, `execution-pack-danie/08_PLATFORM_AND_DEPLOYMENT.md`.

## Implementation steps

1. Start with native Windows x64 tester: on an authorized clean Windows host, build the exact candidate installer, verify bundled offline WebView2 and local fixed workspace, standard-user ACL, process Job Object/shutdown, private loopback, recovery, install/uninstall and four-command allowlist. A cross-build on macOS is not a native test. Missing host => precise blocker and repeatable procedure.
2. Reconcile staged platform parity requirements. Add capabilities only where supported by native OS APIs, protected credential stores, explicit permissions and platform-specific tests. Keep unsupported monitoring, pairing, provider, recovery or notification operations unavailable until their complete trust boundary exists. Never enable all macOS commands wholesale.
3. For Linux/Intel macOS, determine intended support from the canonical product scope. Evaluate toolchain, local permissions, signed packaging, private storage/credentials and collector capability. Implement bounded testable foundations only where authorized and supported; otherwise document capability gaps and prerequisites.
4. For Android/iOS/IoT/gateway, specify separate endpoint or authorized gateway capability contracts, visible user authorization, platform permission and lifecycle limits. Reuse reviewed enrollment/protocol primitives; no sandbox bypass, hidden monitoring, unauthorized packet interception or mandatory relay. Do not claim device-level visibility from gateway observations alone.
5. Update feature parity and platform support documentation only with evidence. Record native vs cross-compile vs fixture qualification, hardware/entitlements needed, and safe unavailable states. Keep primary macOS regression and release stable; avoid open-ended cross-platform expansion within the macOS milestone.

## Workstream acceptance gates

- [ ] Windows native acceptance run or concrete hardware blocker recorded.
- [ ] No unsupported privileged commands enabled.
- [ ] Additional platforms have explicit consent/capability scope and evidence.
- [ ] Cross-build never labeled native qualification.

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
