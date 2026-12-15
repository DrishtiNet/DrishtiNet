# Technical requirements and architecture

## Topology and boundaries

```mermaid
flowchart TB
  subgraph END[Authorized endpoint / same app first]
    C[Native consent + source capability] --> S[Counter adapter / optional flow collector]
    S --> Q[Bounded metadata queue]
    K[Platform secure key store] --> Q
  end
  subgraph HOST[DrishtiNet desktop host]
    UI[React/TS Devices and Alerts] --> B[Tauri Rust broker]
    B --> L[Scoped LAN peer listener]
    L --> B
    B -->|authenticated private loopback| E[Bundled Python engine / writer lease]
    E --> DB[(SQLite evidence + model metadata + alert inbox)]
    DB --> W[Committed-evidence reader / cursor]
    W --> F[Feature contract and masks]
    F --> A[ECRND per-device detector]
    A --> G[Coverage and alert decision policy]
    G --> DB
    DB --> N[Native notification dispatcher]
    N --> OS[OS notification center]
    DB --> R[Isolated local candidate trainer]
    R --> V[Independent validator + manual promotion]
    V --> A
    B -. optional reviewed generic requests .-> AI[Existing isolated AI providers]
  end
  Q -->|authenticated pinned TLS / bounded reports| L
  E -->|commit receipt| B
  B -->|matching receipt| Q
```

The LAN endpoint listener is not the privileged loopback sidecar, is off before consent, binds an exact approved interface/address, and admits only narrowly typed enrollment/telemetry messages. New trusted data reaches the writer lease through fixed broker operations. The host and collector may be the same machine for local sources. Use native OS permission and consent; no packet forwarding or packet modifications by this engine. The public website remains outside runtime. Optional LLMs neither calculate security decisions nor gate essential functionality.

## Ownership / implementation plan

| Layer | Existing ownership | Proposed extension (names illustrative; adapt to existing module conventions) |
|---|---|---|
| Capture | Rust `monitor_source`, `live_flow_source`, `capture_flow_metadata`, `live_flow_window`, `live_flow_session` | Narrow endpoint capture adapter and scope-bound sender reusing shared decoder. Keep source-specific limitations. |
| Pairing | `desktop_pairing`, `endpoint_*` | Native QR/code transfer adapters, resumable consented telemetry session, typed states, rotation/recovery. Reuse registry. |
| Evidence | `backend/app/local_runtime` existing stores, migrations, lease and route contracts | Read adapters, per-device committed evidence cursor, bounded feature/alert tables as needed, new schemas only with migrations. No duplicate DB or competing writer. |
| Model | `backend/ml_engine/` | Proposed package `adaptive_network/` with pure feature/schema, robust baseline, score, eligibility, predictor/graph, model state and replay evaluation modules. Keep `production_forecast.py` existing contract until separately qualified change. |
| Scheduler | Engine lifecycle / native broker | One bounded detection worker, fair per-device admission, cooperative stop, no independent unbounded service. Inference is pure over bounded snapshots; commits use canonical writer authority. |
| Training | Existing evaluation tooling | Separate explicit candidate run; local artifacts in confined directory, immutable manifest and digest, no live trainer inside ingestion transaction. |
| UI | `frontend/src/desktop` | Device detail, monitoring policy, evidence/alert inbox, model health, diagnostics, scoped native actions. |
| Notifications | Native broker / supported OS API | Durable delivery outbox, privacy-preserving text, per-incident rate controls and fallback in-app inbox. No arbitrary app launch links or external webhooks. |

## Runtime lifecycle

- Primary launch verifies package, workspace and model, then opens workspace with current generation. Inference and capture start disabled or warm-up until the applicable consent; no external service initialization.
- Enrollment is separate from intake/capture. Persistent enrolled identity may outlive launch; a monitoring grant may not. A session capability is bound to workspace, endpoint/key, generation, source scope, retention, policy revision and expiry. Confirm both device and host policies and current OS permissions. Existing launch-scoped grants remain so.
- Accepted evidence enters the canonical DB once. Store immutable evidence identifier and source/coverage. ACK only after commit, matching sequence and digest. Detection uses committed cursor, not uncommitted packets or renderer assertions. Missing windows and rejected late evidence do not create zeros.
- Inference admission never holds the writer lease for long compute. Copy bounded snapshot under proper read scope, release it, run model, then recheck workspace/generation/consent/model/evidence/cursor for decision transaction. Acknowledge durable alert/cursor together; dedup across retry/restart. For stateful baseline updates also bind checkpoint to decision and cursor or perform replay-safe deterministic state transitions. Notification delivery is separate, idempotent at logical incident level; OS delivery may be at-least-once, so do not claim exactly-once external notification.
- Pause/revoke cancels worker, queues, sockets and grant. Stop accepting stale results; close source even on host loss. For endpoint outbox, choose explicit drop-on-revoke, never replay revoked queued observations into a recovered workspace. Clean shutdown and interrupted writes use existing recovery path.

## State machines

```mermaid
stateDiagram-v2
  [*] --> Unpaired
  Unpaired --> InvitationPending: explicit host and join
  InvitationPending --> Enrolled: proof + native approvals + committed receipt
  InvitationPending --> Unpaired: expiry or cancel or mismatch
  Enrolled --> ConsentPending: choose monitoring scope
  ConsentPending --> Monitoring: both grants + OS permission + authenticated session
  ConsentPending --> Enrolled: deny or cancel
  Monitoring --> Paused: pause or scope loss
  Monitoring --> Stale: host unreachable / no committed data
  Stale --> ConsentPending: reauthorize if required
  Paused --> ConsentPending: resume under current policy
  Enrolled --> Revoked: committed revocation
  Monitoring --> Revoked: committed revocation or local grant withdrawn
  Revoked --> [*]
```

Use separate state axes internally: identity (unpaired/enrolling/enrolled/revoked), authorization, reachability, collector source capability, coverage, detector (cold/warming/shadow/active/abstaining/unavailable), notification delivery. Avoid making a single state enum hide combinations; diagram simplifies the journey. Local withdrawal immediately stops that local source even before host is reachable. Host revocation immediately refuses intake even if endpoint cannot be contacted. Do not falsely claim the remote process stopped before it knows.

## Engineering budgets / boundedness

Start with existing 5s live windows, 256 tuples, 64 local addresses and 128 KiB window bound; preserve 4-window native queue and v10 retention unless separately justified. Counter-only reports follow v1 max 1,024 bytes and actual validated interval/sequence contract. Proposed initial experimental scoring budget: one worker, max 32 concurrently active endpoints, ≤200 ms p95 per eligible window at representative 8 GiB Apple Silicon, ≤3s p95 alert commit after observation commit, bounded model-memory and DB quotas from L19. These are targets, not claims. When overloaded, signal coverage gaps and defer/downgrade capability rather than weaken limits. Evaluate actual sustained offered/accepted windows and queue saturation. No global unlimited histories or per-remote-address unbounded maps. Distinguish resource ceilings from capacity measured on hardware.

## Compatibility

Do not reinterpret schema v11 as complete native peer telemetry. New schema(s) require monotonic migration, existing backup path, historical read-only recovery, exact paired recovery binding, startup readiness update, corruption tests and retention. Derived models are reproducible from authorized data or explicitly unavailable; never restore old peer grants from backup automatically. Retain legacy file/forecast workflows and fixture/native evidence distinctions. Keep existing V8 execution checkpoint authority.
