# 17 — Research manuscript and invention-disclosure preparation

**Priority:** P1 / parallel documentation  
**Prerequisites:** 01–04 for final method; 11 for empirical claims; can draft methods earlier  
**Requirement cross-reference:** DN-Q06; V8 E01–E05, Q01–Q07 as relevant  
**Suggested change set:** Documentation lane — research and invention disclosure

## Starting point

ECRND is a proposed research framework, not a proven new mathematical law or AGI. Current D laboratory scoring, G shadow category novelty, synthetic evaluation and local-first architecture can be documented. Independent empirical results and novelty have not been established.

## Source entry points

`docs/danie/RESEARCH_AND_CLAIMS.md`, `execution-pack-danie/04_ECRND_MATHEMATICS.md`, `07_RESEARCH_AND_EVALUATION.md`, canonical implementation tracker, existing IEEE manuscript if available.

## Implementation steps

1. Separate implemented contributions, fixture evidence, proposed extensions and open research questions. Draft an explicit research-gap and motivation subsection grounded in verifiable prior work: local evidence ownership, recoverability, causal availability/approval cutoffs, evidence-constrained graph/prediction and separation of advisory AI from deterministic authority.
2. Formalize existing five-feature D, causal prediction/residual P, G category novelty and eligible fusion with definitions, units, hypotheses, assumptions, abstention and limitations. Use the versioned source math and exact implementation; distinguish old temporal model contract from DANIE. Include threat model, system architecture and trust boundaries. Do not claim mathematical novelty from naming or fusion alone.
3. Use 11's pre-registered methodology, baselines, ablations, metrics, data rights and splits. Insert measured tables only when independently obtained and reproducible; use explicit `not evaluated` otherwise. Describe native and system verification separately from ML effectiveness.
4. Prepare an invention-disclosure draft: technical problem, concrete implemented mechanism, alternatives, sequence/architecture diagrams, dates and contributor/ownership record to be verified, supporting commits, known limitations and candidate claims for professional review. Prior-art search and patentability are separate from engineering; cite actual verified references, do not assert novelty, inventorship or grant likelihood. Consult qualified patent counsel before filing or public disclosure; repository publication may affect rights and deadlines.
5. Keep sensitive source/evidence private and do not upload or file anything on the user's behalf. Prepare an IEEE-style manuscript draft and separate disclosure material only within existing documentation scope; no fabricated citations/results. Ask operator to supply any missing manuscript, contributor or legal details rather than invent them.

## Workstream acceptance gates

- [ ] Manuscript accurately separates implemented, proposed and empirically validated work.
- [ ] Research gap, methods and claims trace to code/evidence.
- [ ] No fabricated results, citations or novelty claims.
- [ ] Invention disclosure prepared for human/professional review, not legal filing.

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
