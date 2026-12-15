# 05 / Embedded intelligence engine lifecycle

## Packaging boundary

Preserve `backend/app/`, `ml/`, `ml_engine/`, schema and graph services. Introduce explicit desktop entrypoint that starts the FastAPI internal app with desktop configuration and no external clients. Build packaged per-target Python runtime/launcher (evaluate PyInstaller one-dir vs relocatable embedded runtime with native dependencies); prove Torch, PyG, parsers, models and dynamic libraries load on clean machine. Do not assume one-file bundling of scientific packages works or require end-user pip install. Bundle only needed inference dependencies; keep training tools and legacy external integrations out of release if not needed. Pin and verify model artifacts. Choose packaging strategy via spike; no speculative rewrite.

## Supervisor state machine

`NOT_STARTED -> STARTING -> HANDSHAKING -> MIGRATING -> READY | DEGRADED -> STOPPING -> STOPPED`; startup failures enter `FAILED`; crash enters `RECOVERING` then retry or `FAILED`. Engine generation increments on restart, never reuse credentials or stale job events. State is emitted from actual checks, not delays.

1. Native process acquires single-instance/workspace lock and resolves private paths. Verify engine executable/artifact manifest before launch.
2. Generate session nonce/secret and pass bootstrap configuration via private inherited channel; safe sanitized environment, no user-controlled PYTHONPATH, arguments restricted, explicit cwd, no shell interpolation.
3. Engine binds numeric loopback with OS-selected port using socket bind to port 0; retain bound socket and pass to server to avoid a probe-close-bind race. Send structured handshake (protocol version, PID, port, generation, nonce) via pipe. Validate expected process and nonce; authenticate readiness through broker. Avoid arbitrary host resolution and redirect following.
4. Run storage migration with lock and backup as appropriate; no automatic seed, no default external alerts. Check DB schema and artifacts. Basic app ready without ML if model unavailable; advertise each capability independently. Keep protected routes closed until ready. Import-time configuration must respect desktop profile before services load.
5. Broker sends typed requests via fixed route mapping and authenticated headers. Bounded timeout per operation. Jobs asynchronous inside engine with queue limits; CPU-heavy inference must not block health and cancellation. One process owns SQLite; no uncontrolled multi-worker fanout.
6. On quit/pause, stop admission and collectors, drain committed data within deadline, mark unfinished jobs interrupted, checkpoint safely, close storage, acknowledge then terminate verified child process tree. Native OS mechanisms handle descendants (e.g. process group/Job Object where appropriate). Force terminate only after grace timeout; record recovery state.

## Failure semantics

| Failure | User-visible response |
|---|---|
| Protocol mismatch or integrity failure | Block startup, show release repair action; never start unverified binary |
| Database migration failure | Preserve backup, open diagnostics/read-only if safe; do not recreate database |
| Model missing/incompatible | Inventory and import continue where possible, forecasting unavailable |
| Port conflict | OS-selected fresh port; bounded retry, never bind all interfaces |
| Permission denied | Collector unavailable; import-only mode remains usable |
| Engine exits | Discard session; retry with backoff and crash cap; no infinite restart storm |
| Disk full | Pause ingestion, protect DB, explain cleanup choices; no fake success |

Set proposed limits: handshake 15s, cold engine readiness 30s excluding explicitly shown migration, 10s graceful shutdown, at most three automatic restarts per 5 minutes. Validate with reference hardware and adjust through an ADR. Model warmup runs lazily with cancel/progress. Logs bounded and redacted; separate human stderr and framed machine stdout. No raw capture or secrets. Do not reveal detailed exceptions to renderer except safe codes.

## Acceptance

Fresh signed/internal build launches on clean reference machine without Python/Node installed. Verify native handshake, unauthorized HTTP denial, no external binding, version mismatch, corrupted model, killed engine, interrupted migration, forced quit, stale job response, child cleanup and app restart. Test release executable with OS firewall/network disconnected. Record real artifact sizes and startup time.
