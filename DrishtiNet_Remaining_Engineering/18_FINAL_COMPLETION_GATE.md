# 18 — Final dependency-closed acceptance and continuation audit

**Priority:** P0  
**Prerequisites:** All applicable workstreams; external blockers remain explicit  
**Requirement cross-reference:** DN-Z01–Z03, DN-Q05–Q06, DN-B01–B03; V8 Z01–Z05  
**Suggested change set:** Final acceptance — independently verified candidate

## Starting point

No release is qualified at the reviewed baseline. PR #5 omitted required source and PR #8 merged before full verification. PR #9 improves isolated candidate evidence. Final completion must use actual canonical requirement coverage, not an estimated percentage.

## Source entry points

Both execution manifests and every referenced phase acceptance file, `docs/IMPLEMENTATION_STATUS.md`, feature parity, source tree, release qualification, test and benchmark artifacts.

## Execution steps

1. Fetch latest main; compare candidate against it. Enumerate every V8/V9 requirement and exact acceptance criterion from the original manifests. Map each to actual source, registration, tests, verification level, artifact revision and unresolved dependency. Do not assume completion because a file or earlier PR exists; avoid a duplicate persistent tracker.
2. Reconcile all workstream handoffs, including core storage, historical migrations, local/private authorization, counters and flows, D/P/G/fusion, learning, Twin, Copilot, defensive review, device UX, platform capabilities, performance, security, independent evaluation and distribution. Identify unfulfilled requirements that can still be implemented; return to the responsible workstream and resolve them.
3. Create an isolated dependency-complete candidate; verify no untracked implementation dependency, no omitted new source, migration, IPC/permission registration or lockfile. Run full supported backend/Rust/renderer, standalone crate, packaged sidecar, packaged counter/flow, migration/recovery, visual and security lanes. Record actual outcomes and exclusions. Re-run any lane invalidated by source changes.
4. Verify final physical test and release evidence against exact installer digest, including native consent, BPF, camera, notifications, rotation, recovery, signing/notarization, supported-platform results and license/SBOM. Independent scientific evidence must separately meet data rights, calibration and evaluation gate. A fixture or old candidate result cannot qualify a changed final artifact.
5. Classify status and blockers honestly. `BLOCKED` is not verified; distinguish software implementation complete from production model promotion, installed product qualification and commercial release. Do not claim 100% when actionable or required qualification gaps remain. Use existing release gate logic and strengthen only if needed, not flags that impersonate evidence.
6. Prepare proposed PR sequence, exact candidate manifest and redacted review report; no automatic publication or release. If execution ends while work remains, leave the exact next actionable operation and failing command in the canonical tracker. If all software gates pass but hardware/data/signing block release, make that explicit and provide operator procedure.

## Workstream acceptance gates

- [ ] Every canonical V8/V9 criterion reconciled with exact evidence.
- [ ] Mandatory supported regression lanes pass on exact candidate.
- [ ] All remaining actionable defects resolved or routed to specific workstream.
- [ ] Hardware, empirical and distribution blockers separately identified.
- [ ] No unsupported completion or release claim.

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
