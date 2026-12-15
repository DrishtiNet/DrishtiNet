# 02 / Technical requirements and architecture

## Decisions

| ID | Decision | Reason / revisit trigger |
|---|---|---|
| ADR-01 | Tauri 2 desktop shell + existing React/TypeScript/Vite | Preserve interface; native lifecycle; revisit only on demonstrated platform blocker |
| ADR-02 | Rust orchestrates local Python/FastAPI sidecar | Preserve Python ML/NetworkX; migrate measured hot paths incrementally |
| ADR-03 | Typed Tauri IPC + Rust-only loopback adapter | Renderer cannot hold session secret or choose arbitrary URL; native pipes possible later |
| ADR-04 | SQLite authoritative, optional DuckDB/Parquet for analytics | One local owner; introduce columnar store after measured need |
| ADR-05 | CPU-first local ML; ONNX only after parity | No GPU or external model service required; acceleration optional |
| ADR-06 | Visible user-session collector first; privileged helper opt-in later | Minimize privilege and startup complexity |
| ADR-07 | Read-only defensive guidance, no automatic changes | Safety and trustworthy evaluation |
| ADR-08 | Offline default; separate explicit online acquisition boundary | Sensitive evidence stays on device |
| ADR-09 | **Planned** — optional generative advice through typed Rust broker operations for local Ollama or explicitly authorized bring-your-own-key (BYOK) access | Preserve ADR-05, ADR-07, and ADR-08. Core processing stays local and advisory output grants no action authority. |

ADR-01 through ADR-08 record the original decisions. ADR-09 and the provider paths below are planned. The current desktop command registry and sidecar entry point expose the offline core. Follow delivery and qualification in the [canonical implementation tracker](../../../docs/IMPLEMENTATION_STATUS.md).

## Runtime architecture

```text
Tauri 2 desktop app (one OS user, one active workspace)
  React WebView (dashboard, graph, forecast, review)
    | typed Tauri invokes and bounded events
    v
  Rust native broker (lifecycle, policy, native consent, OS permissions)
    |-- authenticated numeric loopback, generation-scoped session
    |     Bundled Python/FastAPI sidecar (fixed routes, SQLAlchemy)
    |       |-- SQLite (authoritative workspace, single writer)
    |       +-- Local CPU predictive ML (verified model packs)
    |-- Visible native collector -> bounded local spool -> sidecar
    +-- Planned typed advisory operations (separate provider transport)
          |-- Local Ollama on approved numeric loopback (installed models)
          |-- External BYOK over authorized HTTPS (off-device)
          |     +-- Rust resolves scoped keys from the OS credential store
          +-- Typed advice -> deterministic local policy -> preview and review
```

The offline core runs on the customer device with its bundled sidecar. It requires no separate application server, database daemon, message broker, or inference provider. DuckDB/Parquet analytics remain optional under ADR-04. An authenticated, explicitly paired LAN helper remains a later option. Monitoring coverage depends on the authorized interfaces and available observations. The collector and analysis engine must continue useful offline workflows when a network interface is unavailable.

## Readiness and provider policy

- **Core readiness.** The existing `runtime_status` command publishes the local engine phase and generation. Rust admits the generation after validating the sidecar startup announcement and an authenticated health response for the offline desktop profile, workspace capability, and supported SQLite schema. It revokes admission when that generation retires. Individual features report their own availability, including missing predictive model artifacts. Provider availability never gates startup, core readiness, or authoritative local results. [Native registration](../../../frontend/src-tauri/src/main.rs), [sidecar entry point](../../../backend/app/local_runtime/sidecar.py).
- **Provider readiness (planned).** Rust tracks a separate status for the explicitly selected connection and model. Start every session with providers disabled. Saving a profile or opening settings initiates no traffic. Admit Ollama only on user-enabled numeric loopback with verified off-host egress denial and a qualified installed model. External BYOK requires an approved release capability, session opt-in, a qualified credential store, and single-use native approval for each exact HTTPS operation before DNS or other provider traffic. Connection, model, and capability status determine provider availability. Each BYOK request still needs its own grant. [Provider architecture](../../../docs/AI_PROVIDER_ARCHITECTURE.md).
- **Credentials and redaction (planned).** Accept BYOK keys in masked native UI and persist them in the qualified OS credential store. Only Rust resolves the opaque reference for the current OS user, installation, workspace, and profile. Keep keys out of the renderer, sidecar, config, environment, process arguments, archives, and diagnostics. Preview the exact permitted context and destination in native UI with the authentication value redacted. External requests carry only explicitly entered, previewed context. Keep workspace evidence and identifiers local. Return redacted typed status and errors and omit secrets and raw provider content from logs, diagnostics, and exports. [BYOK security](../../../docs/BYOK_SECURITY.md).
- **Failure and cancellation (planned).** Report disabled, unavailable, denied, cancelled, or failed advice explicitly. Never silently switch providers or models, retry through another connection, or present deterministic local guidance as a provider result. Returning to offline mode cancels provider work and leaves core workflows available.

## Advisory and action authority

Planned model output is untrusted advice. Only the authorized local provider can suggest evidence-scoped remediation proposals. External BYOK is limited to generic guidance. A versioned, default-deny local policy validates each typed proposal against current scoped evidence, allowlisted operations, and preconditions before the local engine computes a read-only simulation for human review. Provider output cannot change findings, scores, forecasts, exposure, or authoritative workspace state. Any separately planned allowlisted local action requires its own typed native operation, fresh user approval, and deterministic broker checks at execution. A proposal or review decision supplies no execution authority. [Remediation proposals](../../../docs/AI_REMEDIATION_ENGINE.md), [local action policy](../../../docs/SAFE_ACTION_EXECUTION.md).

## Component boundaries

- **WebView:** render typed view models; no shell or filesystem access, no remote scripts/fonts, no raw credentials or direct requests to the engine. Use development transport only in explicit dev builds.
- **Rust broker:** own app lifecycle, secure config, capability checks, native file selection, fixed IPC dispatch, local session secret and cancellation. Planned provider operations cover connection checks, discovery, explicit model selection, advisory requests and cancellation through a separate broker-owned transport. The WebView and sidecar get no provider network access. Keep the broker small; do not move every Python module to Rust.
- **Sidecar:** internal request authentication and workspace scope on every route, bounded job manager, model/runtime version handshake, migrations, storage writes. No release public docs/debug routes or worker fan-out. Use compatible APIs behind broker mapping instead of exposing existing routes wholesale.
- **Collector:** metadata from supported native APIs, authorized scope and visible state; deliver local bounded batches. Separate elevated helper only for necessary operations, never the whole application as root/admin.
- **Storage:** one process owns writes and schema; queries and exports go through typed services. Explicit transaction and recovery rules.
- **Offline intelligence:** immutable signed model/intel pack verification; no dynamically fetched dependencies or arbitrary scripts. Optional updater separated from data plane.

## Proposed repository layout (adapt to existing tree)

```text
frontend/                     # existing React and typed API models
  src/api/transport/          # desktop/dev adapters (new)
  src-tauri/                  # Tauri config, Rust broker, capabilities
backend/
  app/                        # preserve services and schemas
  app/local_runtime/          # local bootstrap, auth, jobs, health (new)
  ml/                         # existing training/inference research
  ml_engine/                  # current served engine until unified
  migrations/                 # versioned local DB changes (new)
agent/                        # legacy prototype + future native collector
  native/                     # scoped Rust crate if justified
scripts/                      # local dev/package/verification tasks
packaging/                    # per-target manifests and build scripts
tests/                        # integration/fixture/release verification
```

Choose Tauri location after confirming current workspace and build conventions. Existing frontend route names and backend contracts should remain where compatible; add adapters and typed v2 operations incrementally. Do not duplicate whole apps. Release profile must not start Docker, Vite preview, Redis, a dev proxy or externally bound server.

## Runtime profiles

`development`: existing web frontend and local API allowed only by explicit config, synthetic fixtures; bind loopback unless explicitly isolated lab. `desktop-release`: compiled assets, private authenticated sidecar, SQLite, default deny external requests, no demo seed, no Swagger. Planned provider support is a separately gated broker capability within the desktop profile. `demo-workspace`: isolated synthetic DB and explicit banners; same desktop safety checks. Offline import mode operates inside release, not as a different build. Test all profiles for non-overlapping secrets/data paths.

## Platform and integration references

See [Tauri v2 sidecar docs](https://v2.tauri.app/develop/sidecar/), [Tauri capabilities](https://v2.tauri.app/security/capabilities/), [SQLite WAL](https://www.sqlite.org/wal.html) and [DuckDB concurrency](https://duckdb.org/docs/stable/connect/concurrency). Verify exact APIs against pinned installed versions, not examples copied from other versions. Proposed design does not require every listed technology in first release.
