# Shared engineering contract

Apply this contract to every execution file. Read the root and directory-specific project instructions first. If the current source is newer than the recorded baseline, verify it and preserve completed work. Never reset the checkout to the baseline.

## Product boundary

DrishtiNet is a standalone, local-first cybersecurity workstation. Preserve Tauri 2 + Rust + React/TypeScript, the supervised private-loopback frozen Python/FastAPI engine, SQLite and durable telemetry spool. Keep the legacy browser console separate; keep `website/` a static product/docs/download site. No developer-hosted backend, mandatory account/internet/cloud, central telemetry, developer-owned AI gateway, subscription, payment, billing or licensing enforcement. Customer installation must not require development runtimes or a separate application server. Ollama is optional; external BYOK uses user-supplied credentials and is off by default.

## Evidence and source authority

Read `AGENTS.md`, applicable nested `AGENTS.md`, `GEMINI.md`, `README.md`, `INSTALL.md`, `docs/MASTER.md`, `docs/PRODUCTION_PLAN.md`, `docs/IMPLEMENTATION_STATUS.md`, `docs/FEATURE_PARITY_MATRIX.md` and topic-specific L00–L22 specs. Treat the historical `DrishtiNet-Local-First-Blueprint/` as archival, not an active tracker. Inspect actual code and tests, not just documents. Preserve historical evidence with its commit, artifact and environment scope. Do not manufacture a new competing master tracker.

Baseline reviewed on 29 Nov 2026: `b153340`. Seven macOS provider source paths are wired (Ollama plus six BYOK options); their live qualification is pending. Offline bounded Ethernet PCAP/PCAPNG and flow CSV review, transient directional flow summaries, aggregate capture history (v5), deterministic advisory decisions (v6), topology checkpoints (v7) and passive neighbor snapshots have fixture evidence. Live per-device flows, pairing, fleet, cutoff-aligned GNN, complete contextual Copilot and native Windows parity remain open. Recorded checkpoints include 197 Rust tests, 117 renderer tests at a recent checkpoint, 171 focused Python tests for topology and 103 paired recovery tests. Counts overlap and are not a fresh all-suite result. Confirm the latest local state.

## Non-negotiable safety and scope

- Preserve existing changes; no reset, clean, force-push, secret exposure, unauthorized remote operations or public release. Work on the existing checkout. Do not overwrite the only workspace or backup.
- Default-deny external traffic. Native typed IPC, explicit grants, generation binding, writer lease, bounded resources, redacted errors, local audit and secure OS credential facilities. Never enable arbitrary shell/HTTP/filesystem bridges.
- Monitoring only on explicitly authorized devices/interfaces and within granted scope. No covert monitoring or collection from unrelated devices. Prefer metadata; raw payload retention is off by default. No active probing without separate scope and approval. Do not assert whole-network visibility from one host.
- Do not auto-install system software, request elevation, download large models, use paid APIs, read credentials outside the granted scope, disclose customer evidence, approve licensing or sign/publish artifacts without authorization. Mark missing prerequisites and move on. Agent autonomy does not waive product-user consent, tool permissions or OS protections.
- Copilot proposals are untrusted. No autonomous system changes. Only typed, independently qualified defensive actions after explicit native approval; all unsupported operations remain advisory-only.
- No synthetic metrics presented as live, no fabricated evidence, unsupported model accuracy or fabricated pass records. Validate imported data and model output; do not silently substitute external providers.
- Inspect new executable tooling/hook provenance before execution; retain disabled shared hooks unless deliberately authorized. Do not export development tools, keys, logs or customer workspaces in installers.

## Working rhythm for each requirement

1. Inspect current code, acceptance contract, dependencies and actual user workflow.
2. If already satisfied, identify supporting evidence and perform only relevant regression checks; do not reimplement it.
3. Implement the smallest useful end-to-end slice: native UI, typed boundary, service/store, failure states, tests and documentation where relevant.
4. Verify success and denial/failure paths. Test in disposable fixtures; no live external requests without authorization. Fix root causes, not tests that correctly reveal defects.
5. Update the canonical implementation status and parity matrix. Use exact observed results; preserve historical results as history.
6. Select the next actionable acceptance case or next file immediately. Do not stop for a routine progress summary.

## Verification ladder

`NOT_STARTED` -> `IN_PROGRESS` -> `IMPLEMENTED` -> `FIXTURE_VERIFIED` -> `NATIVE_VERIFIED` -> `RELEASE_QUALIFIED`.

`BLOCKED` is an additional state with a named unmet prerequisite; record the strongest verified level separately. A cross-target check is not native verification. A build is not installed-product verification. A passing fixture is not live provider or production qualification. A prior installer result is not evidence for a new artifact digest.

Use the repository's actual commands, after checking the local instructions and available tooling. Typical commands (not assumed to pass):

- `npm --prefix frontend test -- --run`
- `npm --prefix frontend run build -- --mode desktop-release`
- `cargo test --locked --offline --release --target aarch64-apple-darwin --features custom-protocol --manifest-path frontend/src-tauri/Cargo.toml` on a suitable Apple Silicon build host.
- From `backend/`, `.venv/bin/python -B -m unittest discover -s tests -p '<pattern>' -q` in fresh interpreters, per suite.
- From `backend/`, `.venv/bin/python -B test_all.py` (record exclusions).
- `npm --prefix website run build`, and `node --test website/publicInstallers.test.mjs` if still the repository's appropriate commands.

Do not claim an unavailable command ran. Verify package staging and exact artifact identities through documented scripts, not invented commands. Keep tests, migration behavior, documentation and native capability registrations consistent with the code.

## Checkpoint format

Append or update an appropriately scoped V8 entry in `docs/IMPLEMENTATION_STATUS.md`, without erasing previous evidence. Update `docs/FEATURE_PARITY_MATRIX.md` where capabilities change. Record:

- Pack file ID and requirement IDs; current commit and dirty-tree context (no secrets).
- Acceptance case states and verification level; changed files; design/security decisions.
- Commands actually run, exact pass/fail/skip/excluded results, target OS/architecture and artifact identity where relevant.
- Known limitations, blocker ID/prerequisite, and independently actionable remaining work.
- **NEXT:** exact file ID, requirement ID and first concrete action.

No fake completion percentages. Report separate source, verification and release coverage against the stable applicable requirements. Additional findings discovered during implementation receive IDs, acceptance criteria and dependencies; they are not ignored just to reach 100%.
