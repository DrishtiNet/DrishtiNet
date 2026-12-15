# L06 native desktop spike

L06 targets a local macOS Apple Silicon (`aarch64-apple-darwin`) `DrishtiNet.app` with the provisional identifier `dev.drishtinet.desktop.spike`. The identifier is for spike data. Approve the release identifier and its data path policy before admitting user workspaces. Resolve user data through platform APIs so the launch directory and checkout location cannot change which workspace opens. The app embeds the static `desktop-release` frontend. Browser development continues through `npm run dev` in `frontend/`. [Desktop workspace read path](MASTER.md#how-a-workspace-read-works), [L06 implementation](IMPLEMENTATION_STATUS.md#l06-implementation-on-2026-11-28), [L07 authenticated readiness and renderer status](L07_BROKER_BOUNDARY.md#authenticated-readiness-and-renderer-status).

## Launcher and historical L06 readiness

Tauri bundles a native launcher as `Contents/MacOS/drishtinet-sidecar` and stages the PyInstaller one-directory runtime under `Contents/Resources/sidecar/runtime/`. The launcher resolves the fixed `drishtinet-engine` path from its own location and replaces itself with that executable. This preserves the child PID and inherited standard streams. The Rust supervisor starts the launcher directly, clears the inherited environment, and supplies the desktop profile and the selected L05 workspace root. [Tauri external binaries](https://v2.tauri.app/develop/sidecar/), [bundle configuration](../frontend/src-tauri/tauri.conf.json), [native launcher](../packaging/engine/sidecar_launcher.rs), [supervisor](../frontend/src-tauri/src/sidecar_supervisor.rs).

Open the bundled `DrishtiNet.app` for current desktop startup. The L07 supervisor sends a private bootstrap over inherited stdin, reads a non-secret startup record on stdout, and verifies readiness with an authenticated loopback request. [L07 authenticated runtime](L07_BROKER_BOUNDARY.md).

The *Native desktop shell* design restricts the local main window to fixed typed operations and a restrictive content security policy. Deny remote navigation, dropped HTML, and untrusted inline scripts in the WebView. Validate external documentation links before an explicit user action opens them in the system browser. [Renderer and platform boundary](FEATURE_PARITY_MATRIX.md#execution-and-platform-boundary).

The L06 build left stdin closed. Its engine handed an ephemeral `127.0.0.1` socket to Uvicorn and emitted a `drishtinet-sidecar-v1` stdout announcement with its PID and port. The supervisor checked the announcement within 15 seconds and used unauthenticated `GET /health` within a 30-second readiness window. A passing response required HTTP 200, `desktop-release`, offline egress, a ready workspace capability, and schema version 2. These details describe the archived L06 protocol. [L06 runtime decision and evidence](IMPLEMENTATION_STATUS.md#l06-implementation-on-2026-11-28), [L07 inherited startup pipes](L07_BROKER_BOUNDARY.md#inherited-startup-pipes).

## Local build procedure

Use an Apple Silicon build host with the frontend dependencies, Rust 1.95.0, Tauri CLI 2.12.0, macOS build tools, uv, and arm64 CPython 3.12.13. Install the Python build requirements into a dedicated environment. A dedicated environment keeps optional legacy dependencies out of the freezer. From the checkout root, stage the frozen engine and target-specific launcher, then build the Tauri `app` bundle. The Tauri build runs the configured `desktop-release` Vite build.

```bash
l06_scratch="$(cd "$(mktemp -d)" && pwd -P)"
uv venv --python 3.12.13 "$l06_scratch/build-python"
uv pip install --python "$l06_scratch/build-python/bin/python" -r packaging/engine/requirements-build.txt
"$l06_scratch/build-python/bin/python" -m PyInstaller \
  --distpath "$l06_scratch/dist" \
  --workpath "$l06_scratch/pyinstaller" \
  packaging/engine/drishtinet_engine.spec
bash scripts/sidecar/stage-sidecar.sh "$l06_scratch/dist/drishtinet-engine"
(
  cd frontend
  CARGO_TARGET_DIR="$l06_scratch/tauri-target" \
    cargo tauri build --target aarch64-apple-darwin --bundles app --ci --no-sign -- --locked
)
```

The staging script copies `drishtinet-engine` and `_internal` into `frontend/src-tauri/binaries/runtime/` and compiles `frontend/src-tauri/binaries/drishtinet-sidecar-aarch64-apple-darwin`. Open the resulting `.app` from `tauri-target/aarch64-apple-darwin/release/bundle/macos/`. It uses the provisional application's `workspace-data` directory under macOS Application Support, separate from the developer database. Use the launcher inside the bundle to exercise the packaged baseline checkpoint and a synthetic PyG graph operation on CPU. The model smoke command opens no workspace or listener. [PyInstaller spec](../packaging/engine/drishtinet_engine.spec), [staging script](../scripts/sidecar/stage-sidecar.sh), [model smoke entrypoint](../backend/app/local_runtime/sidecar_model_smoke.py).

```bash
l06_app="$l06_scratch/tauri-target/aarch64-apple-darwin/release/bundle/macos/DrishtiNet.app"
"$l06_app/Contents/MacOS/drishtinet-sidecar" --model-smoke
```

## Historical L06 direct engine probe

This procedure applies only to an archived L06 bundle. It launched the engine with a disposable canonical data root and used the announced port for unauthenticated `GET /health` on `127.0.0.1`. Open the bundled app to check readiness on L07 and later.

```bash
APP_ENV=desktop-release DRISHTI_DESKTOP_DATA_ROOT="$l06_scratch/probe-app-data" \
  "$l06_app/Contents/MacOS/drishtinet-sidecar"
```

## Packaging tradeoffs and qualification

| Option | Spike decision |
| --- | --- |
| PyInstaller one-directory | Use it for L06. Keep the bundled interpreter, native libraries, and checkpoint in an inspectable tree. Preserve the relative layout for library and resource lookup. |
| PyInstaller one-file | Defer. Startup extraction adds temporary disk use and changes the bootloader process lifecycle. The supervisor would need to requalify PID matching and cleanup. |
| Relocatable embedded Python | Retain as an alternative if scientific libraries cannot be packaged reliably. It gives direct control of interpreter and wheel layout, with more work to pin dependencies, fix native library search paths, and qualify the result per target. |
| Host Python with a virtual environment | Use for development only. It requires an external interpreter and dependencies on the destination machine. |

This app bundle is for local spike use. Developer ID signing of nested code, notarization, signed artifact and model manifests, and redistribution review remain release gates. Clean-machine offline installation and launch without developer tools, native dependency closure on a clean host, minimum macOS version, Intel macOS, Windows, and Linux remain unqualified. [Signed artifact and evidence chain](L20_DISTRIBUTION.md#artifact-and-evidence-chain), [clean offline qualification](L20_DISTRIBUTION.md#qualification-prerequisites-and-outcomes), [platform evidence](MASTER.md#platform-scope-and-recorded-evidence).

The Apple Silicon build-host run verified the bundled CPU model and app lifecycle. Tauri's resource copy materialized library symlinks, increasing the 596 MiB frozen Python directory to a 1.01 GiB application bundle. [Measured L06 verification](IMPLEMENTATION_STATUS.md#l06-implementation-on-2026-11-28).

## Rollback

Keep the provisional app workspace separate from legacy data. For an archived L06 build, quit the app and stop any separately launched probe before setting aside the bundle and its workspace root. Resume browser development or launch a previously compatible native build with its own root. For the current authenticated runtime, follow the L07 app rollback procedure. [L07 rollback](L07_BROKER_BOUNDARY.md#rollback), [workspace recovery procedure](../INSTALL.md#stage-a-migration-recovery-copy).
