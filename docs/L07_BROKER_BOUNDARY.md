# L07 authenticated desktop runtime

Open the bundled `DrishtiNet.app` on Apple Silicon to start the desktop workspace. The native supervisor starts the packaged engine and publishes its readiness to the bundled status page. Use the L06 build procedure to produce the app and the fixed `--model-smoke` command to check the bundled CPU checkpoint and PyG operator. Model smoke runs separately from workspace startup. [Native build and model smoke](L06_NATIVE_SPIKE.md#local-build-procedure).

## Inherited startup pipes

The supervisor starts the fixed bundle launcher with a cleared environment and supplies the desktop profile and workspace path. It generates a fresh 32-byte token with OS randomness for each engine generation. It writes one UTF-8 JSON line to the child's inherited stdin and closes the pipe. The frame is at most 1,024 bytes including the newline. It contains `type` set to `drishtinet-bootstrap-v1`, a positive unsigned 64-bit `generation`, and a `token` encoded as 64 lowercase hexadecimal characters. The engine requires EOF after that frame and rejects invalid input before binding a socket. The token stays in the native processes, the inherited pipe, and their authenticated loopback exchange. [Native protocol](../frontend/src-tauri/src/sidecar_protocol.rs), [bootstrap parser](../backend/app/local_runtime/broker_session.py).

The engine binds `127.0.0.1` on port `0` and hands the same socket to Uvicorn. After ASGI startup, it writes one non-secret JSON line to inherited stdout. The `drishtinet-sidecar-v2` announcement carries only the record type, child PID, assigned port, and generation. The supervisor requires the expected type, the spawned PID, a valid nonzero port, and the current generation before it probes readiness. [Engine entrypoint](../backend/app/local_runtime/sidecar.py), [native protocol](../frontend/src-tauri/src/sidecar_protocol.rs).

## Authenticated readiness and renderer status

The supervisor uses a direct TCP connection to `127.0.0.1` at the announced port. It sends only `GET /health` with `Authorization: Bearer …` and `X-Drishti-Generation`. The engine rejects unauthenticated requests and requests for a stale generation. The supervisor requires HTTP 200, the matching response generation, `desktop-release`, offline egress, `ready: true`, the workspace capability, and schema version 2. The announcement has a 15-second deadline within the 30-second readiness window. [Native readiness probe](../frontend/src-tauri/src/sidecar_protocol.rs), [desktop health route](../backend/app/main.py).

L07 exposed `runtime_status` to the renderer. It takes no arguments and returns a typed snapshot of `phase` and `generation`. The phase is `starting`, `ready`, `restarting`, `unavailable`, or `stopping`. Rust owns the sidecar endpoint, the credential, and all loopback requests. L08 adds three fixed feature reads. [Runtime status command](../frontend/src-tauri/src/runtime_status.rs), [desktop workspace](L08_DESKTOP_WORKSPACE.md).

## Single instance, restart, and quit

A second launch sends a fixed activation datagram to the existing window and exits. The application holds an exclusive lock in its private data root until quit. It binds the activation socket at `.run/focus` when the path fits Darwin's socket limit. For longer data paths, it binds the socket in a root-scoped directory inside Darwin's private per-user temporary directory. Activation carries no arguments, credentials, or requests to the engine. The engine holds a separate workspace writer lease. [Native instance boundary](../frontend/src-tauri/src/single_instance.rs).

If a ready engine exits, the supervisor attempts one replacement after 250 milliseconds. The replacement starts with a new generation and token and must pass authenticated readiness. An initial startup failure or exhausted restart budget reports the engine as unavailable. Quit cancels startup and pending restarts, stops and reaps the child, and releases the app lock. [Native app](../frontend/src-tauri/src/main.rs), [supervisor](../frontend/src-tauri/src/sidecar_supervisor.rs).

## Rollback

Quit `DrishtiNet.app` and let the supervised engine stop before changing bundles or workspace roots. Set aside the L07 app and retain its `workspace-data` directory. Restore the previous compatible app as a complete bundle so its launcher, engine, and supervisor use the same protocol. Launch it with a workspace root at a schema revision that build supports. If it needs a pre-upgrade revision, stage the verified backup in a separate, empty root and open that recovery copy with the compatible app. Keep the L07 workspace for recovery. [Workspace recovery procedure](../INSTALL.md#stage-a-migration-recovery-copy).
