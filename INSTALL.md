# DrishtiNet installation guide

Use the legacy browser console with a running API and an organization account. Use the packaged desktop app for an account-free workspace with a bundled local engine.

---

## System Requirements

- **Browser from source.** Use Git, Python 3.11 or 3.12 with `venv` and `pip`, and Node.js 22 with npm. Use a macOS or Linux terminal, or a Linux distribution in WSL2 on Windows 11. First setup needs access to the Git, Python and npm dependencies or populated caches. [Browser walkthrough](README.md#first-run-from-source-browser-console)
- **Browser with Docker.** Use Git and a running Docker Engine with the `docker compose` command. Allow access to the service images and build dependencies or provide caches.
- **Packaged desktop.** The internal Mac artifact targets Apple Silicon. Windows x64 is a tester target pending a native installer build and clean-machine qualification. The installers bundle the engine, Python and renderer. Python, Node.js, Rust and platform build tools are build-host prerequisites. Supported desktop OS versions and reference-hardware limits await qualification. [Platform evidence](docs/MASTER.md#platform-scope-and-recorded-evidence)

---

## Deployment Options

1. [Option A: Docker Compose](#option-a-docker-compose) for the legacy browser stack
2. [Option B: Local Bare-Metal](#option-b-local-bare-metal) for local browser development
3. [Desktop workspace](#desktop-workspace) for the local SQLite runtime

---

## Option A: Docker Compose

This local development setup runs FastAPI, the browser console, TimescaleDB and Redis.

### Step 1: Clone

```bash
git clone https://github.com/soumyachk101/DrishtiNet.git
cd DrishtiNet
```

### Step 2: Prepare the local Compose configuration

1. Add `email-validator` to your local `backend/requirements.txt`. The API image installs this file and the auth schemas require the package at startup.
2. Add the entries below to the `api` service's `environment` list in your local `docker-compose.yml`. Set `JWT_SECRET` to a private random value of at least 32 characters in a root `.env` file or export it in your shell. Reuse the secret on later starts.
3. In the `frontend` service's `environment` list, replace `VITE_API_BASE=http://localhost:8000` with `VITE_API_PROXY=http://api:8000`. The Vite preview server forwards the browser's same-origin API requests to the Compose service.
4. Bind the published ports to loopback. Prefix each existing `ports` mapping with `127.0.0.1:`, for example `"127.0.0.1:8000:8000"` for the API. [Compose configuration](docker-compose.yml) · [API image](backend/Dockerfile) · [Frontend proxy](frontend/vite.config.ts)

```yaml
- JWT_SECRET=${JWT_SECRET:?Set JWT_SECRET in the root .env or shell}
- ALLOW_REGISTER=${ALLOW_REGISTER:-false}
```

### Step 3: Build and launch

```bash
APP_ENV=development ALLOW_REGISTER=true docker compose up --build -d
```

### Step 4: Verify service health

```bash
docker compose ps
curl --fail --silent --show-error http://127.0.0.1:8000/health
```

In `docker compose ps`, confirm that `api`, `db`, and `redis` are healthy and that `frontend` is running. The API returns HTTP 200 with `"status":"ok"` when it can connect to the database.

### Step 5: Open the console

Open the signup page and create an organization account. Once it works, recreate the API container with registration disabled. Return to the login page on subsequent starts. [Sign up](http://127.0.0.1:5173/signup) · [Sign in](http://127.0.0.1:5173/login)

```bash
APP_ENV=development ALLOW_REGISTER=false docker compose up -d api
```

Use `docker compose logs -f api` to inspect API startup logs.

### Shut down

```bash
docker compose down
```

The named volumes retain the data. Use `docker compose down -v` only to discard the local stack's database and Redis data.

---

## Option B: Local Bare-Metal

Use the README's two-terminal walkthrough to create the backend virtual environment, set the signing secret, start FastAPI on port 8000, and start Vite on port 5173. The walkthrough covers the health check, first signup and subsequent sign-in. The local API uses `backend/drishtinet.db` by default. [Browser walkthrough](README.md#first-run-from-source-browser-console) · [Optional development checks](README.md#verification)

---

## Login Credentials

Sign in with your workspace account. To provision a developer sample sandbox, use a separate, disposable database with `APP_ENV=development` and `AUTO_SEED=true`. Only an administrator of that sandbox can refresh its sample data.

## Desktop Workspace

The installed app starts its own engine and opens a private SQLite workspace offline, without a browser account, hosted API or provider key. Install on the platform named by the artifact. The build toolchains are listed in the source build recipes. [Apple Silicon build](README.md#build-and-open-the-apple-silicon-app) · [Windows x64 build](README.md#build-the-windows-x64-tester)

### Install the Apple Silicon internal DMG

Compare the DMG's SHA-256 with the reference supplied by the builder. On a match, open the DMG in Finder, drag the complete `DrishtiNet.app` into Applications, eject the DMG and open the installed app. The internal DMG is ad hoc signed. Record any approval prompt or blocked launch with macOS security settings enabled. [Installer verification and clean-machine procedure](docs/L09_INTERNAL_INSTALLER.md#inspect-and-install-the-dmg)

When **Local workspace ready** appears, select **Open local workspace**. Choose **Import flow CSV** to run and save a CPU forecast from a UTF-8 flow CSV with up to 5,120 data rows. Choose **Export workspace report** and select a new `.html` filename to save a redacted summary. Quit through the app or its menu bar icon to stop the engine and release the workspace. [Desktop workspace guide](docs/L08_DESKTOP_WORKSPACE.md)

To try optional Gemini, open **AI Settings → Gemini** after the local workspace is ready. Enable the provider, enter your API key in the native dialog, and approve the connection check. Select a model and choose **Compose and review** to enter generic text and review the exact Google API request. You can cancel generation, disable Gemini, or remove the workspace key in the same pane. Signed Keychain and live Gemini qualification remain pending. [BYOK boundary](docs/BYOK_SECURITY.md)

The **OpenAI**, **Claude**, **Groq** and **NVIDIA NIM** panes offer the same credential and request controls. After checking the connection and selecting a compatible model, choose **Compose and review**. Enter hardening, monitoring, incident response, or a public CVE identifier in the native dialog. Review the exact request before authorizing it. Signed Keychain and live hosted-provider qualification remain pending. [BYOK boundary](docs/BYOK_SECURITY.md)

In **AI Settings → Custom compatible**, enable the provider and enter a public HTTPS base in the native sheet. The selected base scopes the Keychain credential. Approve each connection check and generation in its native dialog.

In **Capture review**, choose an Ethernet PCAP file or Ethernet PCAPNG file with Enhanced Packet Blocks to see packet totals, timestamp range and protocol counts. The preview reads up to 32 MiB and 250,000 packets locally. Choose **Save summary** to store the aggregate in the current schema v5 workspace. **View capture history** opens saved summaries.

In **Monitoring**, choose one local interface and approve the native prompt to count packets and bytes. Pause freezes the displayed totals. Revoking consent or quitting clears the display. Committed interval counts remain in the local workspace. The L11 qualification record covers the v2 backup and upgrade to schema v3. While an approved non-loopback session is running, choose **Read cached neighbors** and approve one local snapshot. The view shows visible cached IPv4 and link addresses until the session ends. macOS can hide link addresses. [Native monitor scope](docs/L10_NATIVE_MONITOR.md) · [Telemetry recovery and rollback](docs/L11_DURABLE_TELEMETRY.md)

The current runtime uses workspace schema v4 and saves a private copy before migrating an older workspace. In **Encrypted workspace backup**, pause monitoring and save a `.dnbackup` file, or recover it using the original Keychain key. Recovery publishes a separate copy. Use **Recovery** to choose the copy for the next launch. [Storage and recovery procedure](docs/L12_STORAGE_RECOVERY.md#backup-and-recovery)

On macOS, **Recovery → Import workspace export** accepts a closed legacy DrishtiNet SQLite export and saves it as a separate selectable workspace. Open **Graph** after selecting the copy and relaunching to see its stored assets and links. [Workspace export instructions](docs/L12_STORAGE_RECOVERY.md#import-a-workspace-export)

The app selects `workspace-data` under its macOS Application Support directory. The runtime stores `workspace/state.sqlite3` under that root, requires private directories (`0700`) and files (`0600`), and holds one writer lease until shutdown. It keeps workspace identifiers internal and creates no legacy accounts. The desktop profile ignores legacy dotenv, database, provider, and seed settings. SQLite files and migration backups use plaintext storage protected by OS access controls and any enabled disk encryption.

### Accept the Windows x64 tester

The build recipe targets a current-user NSIS installer with an embedded offline WebView2 installer. The clean test target needs a native Windows x64 machine, a disposable standard-user profile, and the candidate and checksum from the builder. The tester covers workspace readiness, Inventory, Graph and read-only Diagnostics. A native installer build and clean-machine qualification remain pending. [Windows installer checklist](docs/MASTER.md#accept-the-windows-installer)

### Historical L05 direct health check

The following developer procedure applies only to an L05 checkout. It used the installed development dependencies from `backend/` and a disposable data root.

```bash
drishti_check_dir="$(cd "$(mktemp -d)" && pwd -P)"
APP_ENV=desktop-release DRISHTI_DESKTOP_DATA_ROOT="$drishti_check_dir/app-data" \
  .venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --no-proxy-headers
```

From a second terminal, the L05 procedure used `curl --noproxy '*' http://127.0.0.1:8000/health`. A validated workspace returned HTTP 200 with `ready: true`, `schema_version: 2`, and `egress: offline`. An unset root reported `ready: false`. A configured workspace that failed validation or was open in another process returned HTTP 503 with a safe error code. Open the bundled app for current authenticated readiness.

The L05 procedure supplied both settings through the process environment and selected a canonical absolute path beneath an existing parent directory on a local filesystem. It built the standalone status page from `frontend/` with the following command.

```bash
npm run build -- --mode desktop-release
```

The standalone command writes the renderer to `frontend/build/desktop-release`. The app supplies the local Tauri commands and native file dialogs. [L04 runtime inventory](docs/L04_RUNTIME_INVENTORY.md), [internal installer qualification](docs/L09_INTERNAL_INSTALLER.md).

### Import a legacy SQLite export

On macOS, quit the desktop app. Select a clean, closed SQLite export in rollback journal mode with no `-wal`, `-shm`, or `-journal` companion files. The supported export uses the exact unversioned legacy schema and contains one non-demo organization. Choose an empty or new destination root with an existing parent. Run from `backend/` with the virtual environment from the browser walkthrough and replace both absolute paths.

```bash
APP_ENV=desktop-release DRISHTI_DESKTOP_DATA_ROOT=/absolute/new-app-data \
  .venv/bin/python -m app.local_runtime import-legacy /absolute/export.sqlite3
```

The command converts a private copy. It preserves the organization ID and evidence tables, clears legacy credentials and pairing records from the copy, and leaves the source export unchanged. Import runs only on explicit selection and refuses to overwrite a workspace.

### Stage a migration recovery copy

Before upgrading an older versioned workspace, the macOS runtime saves a SQLite snapshot under `workspace/backups/schema-v<prior-version>-*.sqlite3`. Select the backup explicitly and choose a separate, empty or new recovery root with an existing parent. Quit the desktop app, then run from `backend/` with the same virtual environment and replace both absolute paths.

```bash
APP_ENV=desktop-release DRISHTI_DESKTOP_DATA_ROOT=/absolute/recovery-app-data \
  .venv/bin/python -m app.local_runtime restore-backup /absolute/backup.sqlite3
```

The command stages the backup at its recorded revision and leaves the existing workspace intact. Keep backups private because they can contain data and credentials from before migration. [Native backup and recovery](docs/L12_STORAGE_RECOVERY.md#backup-and-recovery)

### Roll back the desktop app

Quit the app and preserve its workspace and spool before restoring the previous compatible `DrishtiNet.app` bundle. If the previous build requires a pre-upgrade schema revision, stage the verified backup in a separate, empty recovery root. Full rollback also requires the matching spool and any applicable signed packs. [Compatible app rollback](docs/L07_BROKER_BOUNDARY.md#rollback) · [Paired rollback qualification](docs/PAIRED_ROLLBACK.md)

---

## Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `APP_ENV` | `development` | Legacy development, legacy production, or `desktop-release` |
| `DRISHTI_DESKTOP_DATA_ROOT` | unset | Process-only desktop storage root. Requires a canonical absolute path. |
| `DATABASE_URL` | SQLite at `backend/drishtinet.db` | Legacy database connection string |
| `JWT_SECRET` | `change-me-drishtinet` | Legacy JWT signing secret. Production requires a non-default value of at least 32 characters. |
| `JWT_ACCESS_MINUTES` | `15` | Access token TTL (minutes) |
| `JWT_REFRESH_DAYS` | `7` | Refresh token TTL (days) |
| `ALLOW_REGISTER` | `false` | Enable browser signup for the first account. |
| `CORS_ORIGINS` | `http://localhost:5173,http://localhost:8080` | Comma-separated allowed origins |
| `AI_PROVIDER` | `nvidia` | `nvidia`, `groq`, or `anthropic` |
| `AI_MOCK` | `false` | `true` to bypass external LLM calls |
| `LEGACY_EGRESS` | empty | Comma-separated network grants for development |
| `AUTO_SEED` | `false` | Provision sample data in an empty development database |

Development accepts `external-inference`, `external-intelligence`, `external-alerts`, `url-network`, `legacy-monitoring`, and `legacy-active-scan`. Reputation checks need both `url-network` and `external-intelligence`. `AI_MOCK=true` keeps AI on the local fallback. Legacy production and desktop deny these grants regardless of configuration. [Grant details](docs/L04_RUNTIME_INVENTORY.md#development-grants).

---

## ML Engine Architecture

The bundled checkpoint in `backend/ml_engine/` runs an experimental five-step temporal forecast over a selected capture. The active path uses the LSTM and Transformer components. Graph-aware inference and a validated time horizon are unavailable.

In the forecast console, select a PCAP or flow CSV and run the forecast. The authenticated `POST /api/v1/forecast` endpoint requires a file in the multipart `file` field. A successful upload saves the result in the workspace. Capture endpoints match exact, unique workspace assets. Unknown or ambiguous endpoints remain unresolved.

Select a bundled sample to preview the model. The benchmark and demo GET routes are read-only previews with no job ID or workspace graph matches. Unknown scenarios return HTTP 404.

The results report confidence in the selected class and an uncalibrated non-normal score. Calibrated threat probability is unavailable. The first step includes gradient saliency when the engine can calculate it. Forecasts are informational and carry no remediation action.

---

## Security Notes

- **Optional network integrations** are disabled by default. Grant capabilities only on authorized development systems.
- **Data stores** include TimescaleDB for Docker, SQLite for browser development, and a separate private SQLite workspace for desktop.
- **Account scope** uses organization-bound browser sessions. Desktop commands read through the local workspace principal. [Runtime profiles](docs/L04_RUNTIME_INVENTORY.md#profile-boundary)
