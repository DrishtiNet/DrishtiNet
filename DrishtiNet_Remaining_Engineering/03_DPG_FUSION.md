# 03 — Time-aligned D/P/G fusion and shadow decision profiles

**Priority:** P0  
**Prerequisites:** 01 and 02; existing PR #9 G shadow path  
**Requirement cross-reference:** DN-G01–G04, DN-A02, DN-E03; V8 ML01–ML06, E01–E05  
**Suggested change set:** PR #12 — Evidence-constrained D/P/G shadow fusion

## Starting point

PR #9 added G shadow read on committed endpoint flows. It uses direction/protocol category novelty, not a qualified GNN. Existing D lab thresholds remain 0.50/0.25, two of three eligible windows. Fusion is not a production runtime.

## Source entry points

`backend/app/local_runtime/danie_runtime/flow_shadow.py`, `flow_reads.py`, `intelligence.py`, `coordinator.py`, `backend/ml_engine/danie_graph/novelty.py`, `fusion.py`, `prediction.py`, `backend/ml_engine/adaptive_network/`.

## Implementation steps

1. Read the canonical ECRND mathematics and profile definitions. Implement only supported combinations (D, P, G, D+P, D+G, D+P+G; any additional combination requires a versioned contract). Preserve component semantics: D counter deviation, P prospective residual, G cutoff-visible category novelty. Do not label G as graph neural inference.
2. Define a common target interval alignment and policy compatibility contract. D/P should refer to the exact counter target; G must use eligible authenticated flow windows covering the declared interval with bounded uncertainty. Reject cross-device, stale credential, incompatible grants, mixed policy revisions, misaligned intervals and partial/truncated graph when the profile requires completeness. Counter and flow grants remain independently authorized.
3. Reuse G reference bounds and cutoff semantics; ensure reference windows were available before target start and contradictory categories remain excluded. Expand graph structural features only with distinct versioning and independent evaluation; unknown destinations remain unknown.
4. Build profile-specific normalization, weights, score bounds, eligibility and coverage reporting. Weighted combination is valid only for comparable eligible components and the declared profile. Missing score is unknown, not zero. Do not silently renormalize into a different policy or reuse D's thresholds. Retain shadow-only profiles without production thresholds unless a separate independent calibration gate has passed.
5. Persist or expose bounded, deterministic shadow decision records keyed to target, component evidence/forecast IDs, algorithm and policy digests. Provide explanatory component values and abstention reason. Make replay idempotent and ensure no side effect on incident outbox, reference memory or production decision cursors.
6. Verify golden alignment, missing P/G, empty vs unavailable graph, partial coverage, capped dictionaries, conflicting observations, stale scopes, late evidence, retries, restart, numeric edge cases, no future leakage and exact shadow/production separation. Exercise same fixture through offline evaluation and runtime where contracts match.
7. Document qualification criteria and profile-specific calibration; do not tune on final holdout. Prepare renderer-facing status without claiming active GNN or attack probabilities.

## Workstream acceptance gates

- [ ] All component intervals are compatible or fusion abstains.
- [ ] Each profile has explicit normalization, policy and provenance.
- [ ] Missing components never become zero or an implicit threshold fallback.
- [ ] Runtime shadow replay deterministic and bounded.
- [ ] Existing D-only incidents unaffected; no unqualified production fusion.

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
