# 16 — Distribution, SBOM, signing and commercial readiness

**Priority:** P0 for release  
**Prerequisites:** 12, 13, 15 and applicable 14; independent packaging work can start earlier  
**Requirement cross-reference:** DN-Q05–Q06, DN-Z02; V8 R01–R05, Q01–Q07, Z01–Z05  
**Suggested change set:** PR #24 — Candidate distribution readiness

## Starting point

PR #9 has internal ad hoc DMGs and an incomplete draft CycloneDX inventory of 934 components. No verified public release, Developer ID signing or notarization. Existing packaging must be reused.

## Source entry points

`packaging/engine/drishtinet_engine.spec`, native Tauri configs and entitlements, `docs/L19_QUALIFICATION.md`, `docs/L20_DISTRIBUTION.md`, `docs/L20_OFFLINE_UPDATE.md`, `docs/FEATURE_PARITY_MATRIX.md`, existing release/SBOM scripts.

## Implementation steps

1. Produce exact clean candidate archive, pinned dependency environment, native ARM64 release build, frozen sidecar and installer. Verify runtime/sidecar compatibility, schema, health, CPU checkpoint smoke and opt-in packaged transport tests. Check package paths, executable permissions, camera usage description/entitlements, offline startup and installed recovery. Repeat if executable source changes.
2. Build a complete component inventory and SBOM for native Rust, Python/frozen sidecar, renderer and bundled binaries/assets/models. Resolve known coverage gaps; record versions, hashes, licenses and redistributability decisions. Flag missing model/dataset/advisory rights; do not distribute material without rights.
3. Implement or verify signed release manifest, artifact SHA-256, offline update trust verification, rollback and recovery rules. Keep signing material outside repository and renderer; reject tampered, incompatible or unsigned updates. No mandatory hosted backend, account or payment system.
4. On authorized release operator's machine with actual Developer ID identity and credentials, follow repository-supported signing/notarization workflow, verify signature, entitlements, notarization ticket and clean Gatekeeper install. Do not fabricate or substitute ad hoc signing for release signing. Without identity/credentials, label distribution BLOCKED.
5. Validate clean install/uninstall, upgrade, backup/restore, offline use, supported OS/hardware and security/physical qualification using exact final installer digest. Provide user-facing setup, consent, privacy, troubleshooting and release notes with known limitations. Windows requires native installer test before it is advertised as qualified.
6. Prepare private-beta/release candidate evidence; do not upload, publish, notarize with user credentials, or merge without explicit authorization. Keep unavailable independent empirical claims blocked; disclose product scope precisely.

## Workstream acceptance gates

- [ ] Dependency-complete packaged candidate verified.
- [ ] SBOM, licenses, checksums and release manifest complete or precise blockers.
- [ ] Signed/notarized installed artifact qualification only when observed.
- [ ] Update and rollback fail closed; offline behavior preserved.
- [ ] No public release claim before all applicable gates pass.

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
