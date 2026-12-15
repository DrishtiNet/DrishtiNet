# 09 — Optional workspace-evidence Copilot and provider qualification

**Priority:** P1  
**Prerequisites:** PR #9 baseline; 08 for Twin-specific explanations  
**Requirement cross-reference:** DN-B03, DN-D04, DN-A05; V8 AI01–AI06, C01–C05  
**Suggested change set:** PR #18 — Scoped optional Security Copilot

## Starting point

Existing provider settings and explicit authorized generic assistance exist. Workspace-evidence Copilot is explicitly pending. Core local security results must work without an LLM or internet.

## Source entry points

Existing `frontend/src-tauri/src/ai_provider_*` modules, provider request/audit contracts, `backend/app/local_runtime/` evidence and provider routes, `frontend/src/desktop/` provider and evidence explanation views. Discover exact paths from AGENTS.

## Implementation steps

1. Inventory supported provider adapters (Ollama, OpenAI, Anthropic, Gemini, Groq, NVIDIA NIM, custom OpenAI-compatible where present). Confirm actual models, credentials, endpoint policies, cancellation, timeouts and disabled-state behavior; do not duplicate connectors or invent credentials.
2. Design a bounded deterministic context assembler from exact workspace/evidence references. Retrieve only approved facts, preserve provenance, minimize and redact sensitive values, distinguish observed/inferred/predicted data. Show a native request-specific preview of exact provider, destination, context, model and sensitive fields before external transmission. Use local explanations or approved local Ollama where possible; local endpoint policy still applies.
3. Preserve native credential storage and exact request authorization. Prevent stale or expanded context, prompt injection from evidence or provider response, arbitrary renderer URL or secret access, automatic retries that expand data, and unauthorized tool execution. No raw payload or credential export. If a service is unavailable, report disabled/unavailable rather than claim inference.
4. Validate structured advisory responses with bounded schema, citations back to saved evidence, explicit unknowns and limitations. AI cannot write authoritative findings, scores, credentials, policies, firewall, model promotion or financial exposure. No automatic execution of generated instructions.
5. Provide UI for evidence selection, preview, consent/cancel, provider state and read-only explanation. Keep audit records local and minimize content. Add tests for denial, altered request, cross-workspace reference, prompt injection, malformed response, cancellation, endpoint validation, offline core behavior, missing credentials and no implicit external evidence transmission.
6. Qualify each provider only when user-owned credentials and explicit live test authorization exist. Record mocked vs actual provider calls separately. No paid/hosted dependency added to the core.

## Workstream acceptance gates

- [ ] Core product functions with providers disabled.
- [ ] Exact request-specific native approval precedes any external context.
- [ ] Evidence references and response schema validated; no security write authority.
- [ ] Credentials, logs, cancellation and privacy tested.
- [ ] Live provider gates honestly classified.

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
