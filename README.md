<a id="drishtinet"></a>

# ![DrishtiNet — Offline network evidence workspace](docs/assets/readme-cover.svg)

**Review network evidence offline.** DrishtiNet lets you follow a connection from one device to the next, inspect a saved capture and hand a teammate a redacted report. The desktop app keeps evidence in a local SQLite workspace. The browser console gives an analyst team a shared view of its organization's inventory, findings and exposure paths.

[Run the console](#run-the-browser-console) · [Try a sample capture](#try-a-sample-capture) · [Build the desktop app](#desktop-app) · [Team & code map](#the-team)

## Choose your workspace

| If you want to… | Start here | What to expect |
| --- | --- | --- |
| Explore the project from source | [Browser console](#run-the-browser-console) | Run FastAPI and Vite locally, create an organization account and sign in. Works on macOS, Linux or Windows 11 via WSL2. |
| Review a capture offline | [Apple Silicon desktop](#build-and-open-the-apple-silicon-app) | The app starts its own engine and opens without an account. CSV import and redacted HTML export have run on the build Mac. This is an internal build. |
| Test the Windows interface | [Windows x64 tester](#build-the-windows-x64-tester) | The source exposes engine status, Inventory, Graph and read-only Diagnostics. Native installer verification is still pending. |

## Inside the workspace

**Which device did the laptop connect to?** In this example, select **Workspace laptop** in Graph. Its details show one outgoing connection to **Lab gateway**. The archive server is another hop away. The arrows show the direction of each stored connection, so you can check the relationship yourself.

[![DrishtiNet Graph with Workspace laptop selected and Lab gateway listed as its outgoing neighbor](docs/danie/renderer-v10/graph-1160-dark.png)](docs/danie/renderer-v10/graph-1160-dark.png)

*The desktop renderer is showing synthetic records. A new workspace starts with an empty graph.* [More interface screenshots](docs/danie/renderer-v10/AGENTS.md)

| On Apple Silicon | What you can learn |
| --- | --- |
| **Monitoring** | How many bytes and packets crossed an interface after you approved collection. History distinguishes a measured zero from a gap in the recording. |
| **Capture review** | Which protocols appear in a saved PCAP, PCAPNG or flow CSV. Save the aggregate summary to revisit it later. |
| **Incidents & evidence** | What observation led to a saved incident and what evidence was available when it opened. Security Copilot can explain selected evidence locally. |
| **Files and backups** | What the experimental model returns for a flow CSV, and how to export a redacted HTML summary for a teammate. |

### Try a sample capture

With the Apple Silicon app open, try a complete review using the [1,000-row sample CSV](backend/test_data/benign_traffic.csv).

1. When **Local workspace ready** appears, choose **Open local workspace**.
2. Go to **Files and backups → Import flow CSV** and select `backend/test_data/benign_traffic.csv` from your checkout.
3. Inspect the five forecast steps. Each score belongs to a model step. The elapsed time per step, accuracy on independent data and calibration still need validation.
4. Choose **Export workspace report**, save a new `.html` file and open it locally to read the redacted summary.

CSV import adds a forecast to the workspace. For a graph with real assets and connections, open a supported workspace export through Recovery. [Workspace import guide](docs/L12_STORAGE_RECOVERY.md#import-a-workspace-export) · [Forecast model card](docs/L15_MODEL_CARD.md)

<a id="first-run-from-source-browser-console"></a>

## Run the browser console

Use Git, Python **3.11 or 3.12** with `venv` and `pip`, and **Node.js 22** with npm. On Windows 11, use these commands inside WSL2 with the Linux tools installed. On Debian or Ubuntu, install the matching `python3-venv` package if needed.

```sh
git clone https://github.com/soumyachk101/DrishtiNet.git
cd DrishtiNet
```

**Terminal 1 · API.** From the checkout root, create the virtual environment and install the API dependencies. Use `python3.11` below if that is your installed version. The auth schemas require the extra `email-validator` package.

```sh
cd backend
python3.12 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt email-validator
```

For a fresh checkout, generate the signing secret once. If you already have a `backend/.env`, keep its private `JWT_SECRET` or add one if it is missing.

```sh
(umask 077; set -C; .venv/bin/python -c 'import secrets; print("JWT_SECRET=" + secrets.token_hex(32))' > .env)
```

```sh
APP_ENV=development ALLOW_REGISTER=true .venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

**Terminal 2 · Console.** Open a second terminal at the checkout root. Once the health check returns `"status":"ok"`, start Vite.

```sh
cd frontend
curl -fsS http://127.0.0.1:8000/health
npm ci --include=dev
npm run dev -- --host 127.0.0.1 --strictPort
```

Open the signup page. Enter your name, organization, email and a password of at least eight characters. **Create account** opens `/app`. The API saves your workspace in `backend/drishtinet.db`. Keep both terminals open while you work. [Create account](http://127.0.0.1:5173/signup) · [API reference](http://127.0.0.1:8000/docs)

<details>
<summary><strong>Stop and restart with your existing account</strong></summary>

Press `Ctrl+C` in each terminal to stop the app. From the checkout root in two terminals, restart with registration closed and use the [sign-in page](http://127.0.0.1:5173/login).

```sh
# Terminal 1
cd backend
APP_ENV=development ALLOW_REGISTER=false .venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

```sh
# Terminal 2
cd frontend
npm run dev -- --host 127.0.0.1 --strictPort
```

</details>

## Desktop app

The React window sends a named command to the Tauri broker. Rust starts the bundled Python engine and gives it a private loopback connection. The engine reads and writes the local SQLite workspace. Quitting the app stops the engine. [Desktop architecture](docs/MASTER.md#how-a-workspace-read-works)

Apple Silicon also has optional AI providers. **AI settings** starts with every provider off. Ollama uses a local model. Hosted providers use your own key in macOS Keychain and require native approval for each outbound request. Live provider and signed credential checks remain open. [Provider guide](docs/AI_PROVIDER_ARCHITECTURE.md)

If you already have an internal artifact, go straight to the [desktop installation guide](INSTALL.md#desktop-workspace). Intel macOS, Linux and Windows ARM64 desktop installers await qualification. [Platform status](docs/MASTER.md#platform-scope-and-recorded-evidence)

### Build and open the Apple Silicon app

<details>
<summary><strong>Apple Silicon toolchain and build commands</strong></summary>

Use a native arm64 Mac with Xcode and the macOS SDK, arm64 CPython **3.12.13**, Node.js 22 with npm, Rust 1.95.0 with the `aarch64-apple-darwin` target, and Tauri CLI 2.12.0 available as `cargo tauri`. The builder needs access to dependency registries or populated caches. From the checkout root, run the following. The output directory must be new, outside the checkout and under an existing parent.

```sh
python3.12 -m venv .venv-build
.venv-build/bin/python -m pip install -r packaging/engine/requirements-build.txt
bash scripts/installer/build-internal.sh .venv-build/bin/python ../drishtinet-macos-tester
open ../drishtinet-macos-tester/DrishtiNet.app
```

The builder produces the app, an internal ad hoc DMG, checksums and a bundle inventory. After the app opens, [try the sample capture](#try-a-sample-capture). For missing npm archives, see the builder's [dependency cache instructions](scripts/installer/AGENTS.md#offline-npm-dependencies).

</details>

### Build the Windows x64 tester

<details>
<summary><strong>Windows x64 toolchain and PowerShell commands</strong></summary>

Use native x64 Windows and a **64-bit Visual Studio Developer PowerShell configured for x64**. Install the MSVC C++ tools and Windows SDK (`cl.exe`, `link.exe`, `rc.exe`), x64 CPython 3.12.13 with the `py` launcher, Node.js 22 with npm, stable native Rust/Cargo with the `x86_64-pc-windows-msvc` standard library, and Tauri CLI 2. The build needs access to dependency registries, the Tauri NSIS tools and the offline WebView2 installer, or populated caches. Clone the repository in Developer PowerShell. From the checkout root, run these commands.

```powershell
py -3.12 -m venv .venv-build
.\.venv-build\Scripts\python.exe -m pip install "torch==2.15.0+cpu" --index-url https://download.pytorch.org/whl/cpu --extra-index-url https://pypi.org/simple
.\.venv-build\Scripts\python.exe -m pip install -r .\packaging\engine\requirements-build.txt
npm.cmd --prefix frontend ci --include=dev
$outputDir = Join-Path $env:TEMP ("drishtinet-tester-" + [guid]::NewGuid())
.\scripts\installer\build-internal-windows.ps1 -PythonBuilder .\.venv-build\Scripts\python.exe -OutputDirectory $outputDir -PrivateHandoff
```

Use Git on PATH and a private, local, unsynced temporary directory. Keep the current-user NSIS installer, `SHA256.txt`, `WEBVIEW2-HANDOFF.json` and `SOURCE-COMMIT.txt` together. Record any local source changes separately. Follow the [Windows tester checklist](docs/MASTER.md#accept-the-windows-installer) before installation.

</details>

<a id="repository-layout"></a>

## The team

We’re a team of five building DrishtiNet. To follow a feature through the code, start with Graph. Its React panel renders the arrows, the Rust broker requests the topology and the Python engine reads the stored connections. [Graph panel](frontend/src/desktop/DesktopTopologyPanel.tsx) · [Native commands](frontend/src-tauri/src/desktop_features.rs) · [Engine routes](backend/app/local_runtime/desktop_routes.py)

| Where to work | Start with |
| --- | --- |
| Interface and interaction | [Desktop views](frontend/src/desktop/) · [Browser console](frontend/src/) |
| Desktop runtime | [Tauri and Rust broker](frontend/src-tauri/) · [Bundled engine recipe](packaging/engine/) |
| Evidence and storage | [Local SQLite workspace](backend/app/local_runtime/) · [Browser API](backend/app/) · [Telemetry sensor](agent/) |
| Forecasting and evaluation | [CPU forecasting engine](backend/ml_engine/) · [Evaluation protocol](docs/L15_OFFLINE_EVALUATION.md) |
| Testing and packaging | [Backend regression tests](backend/tests/) · [Installer scripts](scripts/installer/) · [Qualification records](docs/IMPLEMENTATION_STATUS.md) |

[Project map](GEMINI.md) · [Open issues](https://github.com/soumyachk101/DrishtiNet/issues) · [Pull requests](https://github.com/soumyachk101/DrishtiNet/pulls)

## Command reference

Run these commands from the directory named in each row. Python examples use the virtual environment created in the browser walkthrough.

### Verification

<details>
<summary><strong>Frontend, backend and native test commands</strong></summary>

| Directory | Command | Purpose |
| --- | --- | --- |
| `frontend/` | `npm test` | Watch renderer tests during development. |
| `frontend/` | `npm test -- --run` | Run the renderer tests once. |
| `frontend/` | `npm run lint` | Type-check with TypeScript. |
| `frontend/` | `npm run build` | Type-check and build the browser console into `dist/`. |
| `frontend/` | `npm run preview -- --host 127.0.0.1` | Serve the built console on port 5173. Keep the API running and stop the Vite dev server first. |
| `frontend/` | `npm run build -- --mode desktop-release` | Build the renderer for Tauri in `build/desktop-release/`. Open the native app to use its workspace commands. |
| `backend/` | `.venv/bin/python -B test_all.py` | Exercise the browser API against a disposable SQLite fixture in process. |
| `backend/` | `.venv/bin/python -B -m unittest discover -s tests -p test_legacy_baseline.py` | Run one backend regression file. Use a fresh process for each file because the import-boundary checks require it. |
| `frontend/src-tauri/` | `cargo test --locked --release --target aarch64-apple-darwin --features custom-protocol` | Run native broker tests on Apple Silicon after the native build has staged the sidecar and renderer. |

</details>

### Forecast evaluation

<details>
<summary><strong>Plan or score a capture manifest</strong></summary>

The bundled CPU model returns five forecast steps with uncalibrated scores. The time horizon and accuracy on independent data are unverified. From `backend/`, give the evaluator the path to a local capture manifest. Use `--plan` to inspect the split before scoring. [Manifest format and evaluation procedure](docs/L15_OFFLINE_EVALUATION.md) · [Model card](docs/L15_MODEL_CARD.md)

```sh
.venv/bin/python -m ml_engine.evaluation_cli /path/to/manifest.json --seed 42 --plan
.venv/bin/python -m ml_engine.evaluation_cli /path/to/manifest.json --seed 42
```

</details>

### Local sensor

<details>
<summary><strong>Report local neighbor-table entries</strong></summary>

To report the Mac's neighbor-table entries to your running browser workspace, set `DRISHTI_EMAIL` and `DRISHTI_PASSWORD` in the sensor terminal. From the checkout root, run the command below. Press `Ctrl+C` to stop reporting. [Sensor options](agent/drishti_watch.py)

```sh
backend/.venv/bin/python agent/drishti_watch.py --mode devices
```

</details>

### Prepare a desktop workspace from SQLite

<details>
<summary><strong>Import a legacy export or stage a migration backup</strong></summary>

Quit the desktop app first. On macOS, from `backend/`, choose one command below. Replace the quoted paths with absolute local paths. Each destination must be empty or new and have an existing parent. The first command imports a closed, single-organization legacy export. The second stages a versioned migration backup at its recorded schema. [Input requirements](INSTALL.md#import-a-legacy-sqlite-export)

```sh
APP_ENV=desktop-release DRISHTI_DESKTOP_DATA_ROOT='<new-import-root>' .venv/bin/python -m app.local_runtime import-legacy '<legacy-export.sqlite3>'
APP_ENV=desktop-release DRISHTI_DESKTOP_DATA_ROOT='<new-recovery-root>' .venv/bin/python -m app.local_runtime restore-backup '<migration-backup.sqlite3>'
```

</details>

### Docker Compose

Docker Compose runs the legacy browser console, FastAPI, TimescaleDB and Redis. Follow the [Compose setup](INSTALL.md#option-a-docker-compose) to prepare the API dependency, signing secret, first signup and frontend proxy. The [two-terminal setup](#first-run-from-source-browser-console) uses SQLite and runs without Docker.

<a id="license"></a>

## License and distribution

The repository has no project-wide license file. The redistribution inventory tracks approval for the model, runtime and bundled assets. Third-party artwork has its own notices. [Redistribution inventory](docs/L20_REDISTRIBUTION_INVENTORY.md) · [Artwork notices](frontend/src/features/landing/stageshow-kit/brands/)
