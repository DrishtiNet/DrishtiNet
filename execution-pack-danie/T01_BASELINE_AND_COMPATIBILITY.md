# T01 — Reconcile current code and protect existing product

Read the binding contract and audit; inspect latest local work, V8 phases and root/directory instructions. Link B01–B05, R01–R05, M01–M06, P01–P05, ML02, E03 and other overlapping IDs. The pinned audit is a snapshot, not a demand to roll back to it. Preserve working code. No changes to remote repo.

## Requirements and acceptance criteria

### DN-B01 — Reconcile repository and feature status
**Depends on:** Current authoritative checkout.

Record commit, dirty state, source/fixture/native scope, supported schemas, exact generation and lease boundaries. Confirm current docs and actual files named in 01. Look for newer DANIE-like work and reuse it. Identify existing legacy endpoint/traffic/fleet logic without assuming it is a safe native path.

**Acceptance:** A concise canonical checkpoint identifies exact reuse, gaps, V8 overlaps, and next actionable IDs. No duplicate status tracker or repeated completed implementation.

### DN-B02 — Establish scoped regression baseline
**Depends on:** DN-B01.

Run the currently relevant Rust release, renderer and backend suites using the actual environment. Reproduce existing peer, counter, flow, migration, recovery, model and route fixtures. Inspect current dependency locks and toolchain; use populated caches, no unauthorized downloads. Record failures before changing code.

**Acceptance:** Actual commands and exits recorded; known failures investigated, actionable regressions repaired, blocked platform runs labeled. Recorded historical counts are not rerun results.

### DN-B03 — Protect compatibility and source boundaries
**Depends on:** DN-B01.

Map migrations/readiness/backup/recovery, monitor lifecycle, consent, endpoint transport, legacy browser and optional AI. Decide new pure model modules versus extensions using existing layout. Write minimal architecture decision in canonical docs with current schema and version constraints; do not create parallel databases or authority.

**Acceptance:** Existing app, legacy routes, provider disabled-state and previous workspaces remain supported; explicit tests identify boundaries and no accidental LAN sidecar exposure.

## Verification and evidence

Representative commands from current repo (adapt only if actual local instructions differ):

```sh
cargo test --locked --offline --release --target aarch64-apple-darwin --features custom-protocol --manifest-path frontend/src-tauri/Cargo.toml
npm --prefix frontend test -- --run
npm --prefix frontend run build -- --mode desktop-release
# From backend/ in existing environment:
.venv/bin/python -B -m unittest discover -s tests -p 'test_endpoint_counter*.py' -q
```
Run peer registry/proof/routes, live-flow history, device observation, migrations, recovery and forecast/evaluation test modules in isolated interpreters as instructed in AGENTS.md; record exact module set. Do not assume a macOS command works on other build hosts.

## Handoff

Proceed to T02 pure engine even when BPF, native LAN or signing is blocked. Preserve original V8 backlog.

Update the canonical checkpoint and immediately continue all independent work. Mark unavailable native prerequisites precisely; never convert fixture results into native qualification.
