# DrishtiNet local-first desktop

Apple Silicon has an internal installer with recorded build-host results. Windows x64 has a four-command tester interface and [hosted build evidence](#windows-x64-build-evidence) from both repositories. Clean-machine qualification and distribution approval remain pending. [Implementation status and evidence](IMPLEMENTATION_STATUS.md) · [Distribution gate](L20_DISTRIBUTION.md)

## How a workspace read works

1. The account-free React window loads bundled assets and invokes a named Tauri command. For example, opening **Inventory** sends `desktop_inventory`.
2. The Rust broker checks the window capability and calls the bundled Python/FastAPI engine on private IPv4 loopback. The broker owns the child process, port and per-launch credential. It discards replies from a replaced engine. [Broker boundary](L07_BROKER_BOUNDARY.md)
3. The engine holds the workspace writer lease. It derives the read scope from the local principal, reads SQLite and returns a bounded result through the broker. A fresh workspace has zero assets and zero stored connections. The browser console has a separate login, organization-scoped REST API and server. [Workspace reads](L08_DESKTOP_WORKSPACE.md) · [Runtime profiles](L04_RUNTIME_INVENTORY.md)

On Apple Silicon, native consent grants access to one interface's byte and packet counters. Rust spools intervals locally. The engine commits them to SQLite before acknowledging them, so history can distinguish a measured zero from a gap. Inventory and Graph read stored assets and links. To use topology from a legacy DrishtiNet SQLite export, import a separate copy in Recovery and select it for the next launch. [Monitoring](L10_NATIVE_MONITOR.md) · [Durable telemetry](L11_DURABLE_TELEMETRY.md) · [Import a workspace export](L12_STORAGE_RECOVERY.md#import-a-workspace-export)

On the primary Mac, open **Incidents** or **Notification status** for the persisted incident inbox. Use **Load more incidents** to continue the same snapshot. Select a row to read retained evidence and request native review. **DANIE Intelligence** shows the served profile, laboratory artifact, selected-peer evidence and workspace collection settings. **Security Copilot** opens deterministic explanations from selected evidence and links to the context-specific views. Use **⌘K** or **Ctrl+K** to find a supported workspace view. [Native and broker contracts](DANIE_BACKEND_API.md)

## Platform scope and recorded evidence

| Target | What maintainers and testers can rely on |
| --- | --- |
| macOS Apple Silicon | L08 recorded offline account-free startup, agreement between stored inventory and graph fixtures, and a packaged synthetic CPU forecast. The L09 internal DMG passed build-host installation, CSV import, HTML export, duplicate activation, engine cleanup and rollback. L10 observed consented loopback counters. L11 replayed a seeded spool and L12 exercised the packaged archive path with an injected key. Clean-machine installation, consent through saved history, actual Keychain interaction, recovery and reference-hardware measurements remain open. [L08 workspace](L08_DESKTOP_WORKSPACE.md) · [L09 installer](L09_INTERNAL_INSTALLER.md) · [L10 monitor](L10_NATIVE_MONITOR.md) · [L11 replay](L11_DURABLE_TELEMETRY.md) · [L12 recovery](L12_STORAGE_RECOVERY.md) · [L19 qualification](L19_QUALIFICATION.md) |
| Windows x64 | Source exposes engine status, Inventory, Graph and read-only Diagnostics for a fixed primary workspace. The [original Windows build](#windows-x64-build-evidence) passed on a hosted runner. This does not establish an installed-app result on a clean machine. [Windows evidence record](IMPLEMENTATION_STATUS.md#windows-x64-tester-foundation) · [Windows command permissions](../frontend/src-tauri/capabilities/windows-primary.json) |
| macOS Intel, Linux x64 and Windows ARM64 | These targets have no qualified desktop installer. The native monitoring implementation targets Darwin on the Apple Silicon candidate. OS support, permissions, packaging and lifecycle require target-specific evidence. [Platform matrix](FEATURE_PARITY_MATRIX.md#execution-and-platform-boundary) |
| Legacy browser console | With its local server and database, the console provides stored analyst workflows including asset details, ranked paths and dashboards. The recorded baseline passed 17/17 checks with six live, external or excluded workflows outside that run. [Baseline results](IMPLEMENTATION_STATUS.md#production-directive-phase-0-follow-up) · [Workflow-by-workflow parity](FEATURE_PARITY_MATRIX.md) |

## Work still open

- **Workspace and recovery.** On Apple Silicon the broker can select a recovered SQLite copy for the next launch. A bundled-engine run opened a synthetic backup point and rejected a second writer. The native picker journey still needs a tester. A frozen helper captured a matching spool on the build host. Private replay restored signed packs and their revision history in a fixture target. The macOS tray offers separate approvals for inspection and replay. The app can schedule the completed copy after separate native consent. A frozen-engine fixture opened the paired target under its writer lease. Signed-app click-through on a clean Mac remains open. [Recovery evidence](IMPLEMENTATION_STATUS.md#production-directive-phase-1-recovery-selection) · [Paired rollback](PAIRED_ROLLBACK.md)
- **Monitoring and analyst tools.** macOS Capture review displays aggregate PCAP, PCAPNG and flow CSV observations. Monitoring saves visible IPv4 neighbor snapshots after native approval. Devices shows scoped Fleet coverage, retained signed flow windows, a cutoff-based communication graph and prospective counter shadow results. With separate native approval for each source, enrolled peers can renew signed monitoring leases up to the approved deadline. First-time code-only pairing requires an independent host trust anchor. Installed two-Mac qualification remains open. Windows tester scope excludes monitoring, backup, recovery, forecast, import and export. [Feature parity and fixture cases](FEATURE_PARITY_MATRIX.md) · [DANIE runtime contracts](DANIE_BACKEND_API.md)
- **Forecast, evidence graph and simulation.** Apple Silicon packages an experimental CPU temporal forecast, stored graph reachability, conditional exposure and two read-only defensive previews. Graph-conditioned inference remains open. Calibration, timing and accuracy claims need approved held-out data. Signed advisory import and rollback need approved public trust roots and signed test packs. [Forecast contract](L14_FORECAST_CONTRACT.md) · [Model card](L15_MODEL_CARD.md) · [Evaluation](L15_OFFLINE_EVALUATION.md) · [Advisory packs](L16_OFFLINE_INTEL_PACK.md) · [Evidence graph](L17_EVIDENCE_GRAPH.md) · [Simulation](L18_COUNTERFACTUAL_SIMULATION.md)
- **AI and remediation.** The local evidence summary works independently of providers. On macOS, AI Settings offers isolated Ollama, Gemini, OpenAI, Claude, Groq, NVIDIA NIM and custom compatible endpoints. Each starts off. External providers use separate user-owned keys in Keychain and require native review of each outbound request. Local defensive proposal decisions have durable review receipts bound to the exact evidence. Live provider qualification and installed verification of the separately approved monitor pause remain open. [Provider evidence](IMPLEMENTATION_STATUS.md#v7-openai-and-repository-hygiene) · [Provider architecture](AI_PROVIDER_ARCHITECTURE.md) · [Ollama](OLLAMA_INTEGRATION.md) · [BYOK](BYOK_SECURITY.md) · [Remediation](AI_REMEDIATION_ENGINE.md) · [Action execution](SAFE_ACTION_EXECUTION.md)
- **Release and pilot.** The release lead still needs clean-target offline and recovery evidence, measured capacity, approved redistribution rights, Developer ID signing, notarization and final-installer verification for Apple Silicon. Pilot enrollment also needs written device scope and candidate-specific approval. [Native journey](L19_NATIVE_E2E.md) · [Offline proof](L19_OFFLINE_PROOF.md) · [Recovery qualification](L19_RECOVERY.md) · [Redistribution inventory](L20_REDISTRIBUTION_INVENTORY.md) · [Private beta gate](L21_BETA_GATE.md)

## Windows x64 build evidence

[F06 #2](https://github.com/DrishtiNet/DrishtiNet/issues/2) tracks two different checks:

- **Build host, DrishtiNet/DrishtiNet.** The [organization build at `b920184`](IMPLEMENTATION_STATUS.md#windows-x64-tester-foundation) passed. [Run 50066073481](https://github.com/DrishtiNet/DrishtiNet/actions/runs/50066073481) retained receipts only. Its receipts identify a different installer from the historical build below. Keep each build's checksum and WebView2 handoff together.
- **Clean Windows x64, standard user: BLOCKED.** No authorized clean host or retained setup executable is available for this record. The [acceptance procedure](#accept-the-windows-installer) needs the executable, its checksum and the matching WebView2 handoff from the same build.

### Original repository build history

The [failed run](https://github.com/soumyachk101/DrishtiNet/actions/runs/48257294855/job/148142069118) installed `torch==2.15.0+cpu` from the CPU index on CPython 3.12.13. The subsequent `torch.cuda.is_built()` call raised `AttributeError`. [PR #101](https://github.com/soumyachk101/DrishtiNet/pull/101) corrected the check to `torch.backends.cuda.is_built()` and fixed subsequent packaging failures.

At `73d03378c8b4cc0f560e2ed65cfa6e06feb097c4`, the [original main job](https://github.com/soumyachk101/DrishtiNet/actions/runs/49615525048/job/152796303028) verified 336/336 npm archive records, installed the locked frontend offline, ran the Windows renderer fixture, passed the frozen CPU model smoke and built the unsigned NSIS setup. The checksum and offline WebView2 handoff matched. All 27 native Rust/IPC tests passed. The candidate-bound CycloneDX inventory was **incomplete**.

| Object | SHA-256 |
| --- | --- |
| `DrishtiNet_0.1.0_x64-setup.exe` | `c653e5fc8ed5b007b8ff23479ed4b21cac50874f16061b3162fbdd585264b1f3` |
| [Build-host receipts ZIP](https://github.com/soumyachk101/DrishtiNet/actions/runs/49615525048/artifacts/16918666220) | `894383d2c51b2aaf2f6d24568d93d43936441280ec64a4fcf273eb637f168125` |

The [native workflow](../.github/workflows/native.yml) at the organization import `a26e47f1cf644cd07709e4c865d7619ac3986253` matches the original workflow. It uploads receipts for three days, not the executable. This is **not** an organization build, a signed release or permission to redistribute. For a new build, use its own digests, not these historical values.

**Portable verifier check.** Against the import above plus this change, `python3 -B -m unittest backend/tests/test_windows_webview2_handoff.py -v` passed 7 tests on Linux with CPython 3.12.16. Before the change, a synthetic receipt off by one byte in either direction was accepted as structurally valid when the digest matched. These are fixture results only.

## Build the Windows x64 tester

Use **64-bit PowerShell in a native Windows x64 Visual Studio developer shell** configured for x64, with stable Rust. The x86_64 build rejects prerelease Rust while the pairing dependency uses dalek 4.1.3. [RustSec advisory](https://rustsec.org/advisories/RUSTSEC-2026-0620.html)

- MSVC C++ build tools and Windows SDK, with `cl.exe`, `link.exe` and `rc.exe` on PATH.
- Native Rust and Cargo with the `x86_64-pc-windows-msvc` host toolchain and target standard library, and the Tauri 2 CLI available as `cargo tauri`.
- Node.js 22 and npm. From the checkout root run `npm.cmd --prefix frontend ci --include=dev` to install the locked dependencies, including TypeScript and Vite.
- A dedicated native x64 CPython 3.12.13 virtual environment with the PyTorch `2.15.0+cpu` wheel and the pinned packaging requirements. Use the Windows quick start to prepare `.venv-build`. The freeze takes the CPU checkpoint and bundled sample from the checkout. [Windows quick start](../README.md#build-the-windows-x64-tester) · [Python requirements](../packaging/engine/requirements-build.txt) · [Engine packaging spec](../packaging/engine/drishtinet_engine.spec) · [Checkpoint](../backend/ml_engine/checkpoints/baseline_weights.pt) · [Sample](../backend/test_data/benign_traffic.csv)
- Build-time access to the Tauri NSIS tools and offline WebView2 installer, or populated caches. Use a new output directory under an existing parent. [Build instructions](../scripts/installer/AGENTS.md#windows-x64-tester) · [Windows installer configuration](../frontend/src-tauri/tauri.windows.conf.json)

For a private tester build, put Git on PATH and choose a new directory under an existing private local parent outside the checkout and any synced folders. Restrict access to authorized participants. From the checkout root, run the builder with the source held fixed.

```powershell
.\scripts\installer\build-internal-windows.ps1 -PythonBuilder .\.venv-build\Scripts\python.exe -OutputDirectory C:\private\tester-01 -PrivateHandoff
```

The [builder](../scripts/installer/build-internal-windows.ps1) runs the staged engine's model smoke, builds the current-user NSIS installer and checks its header. The default output contains `DrishtiNet_0.1.0_x64-setup.exe`, `SHA256.txt` and `WEBVIEW2-HANDOFF.json`. The JSON links the setup to the exact offline WebView2 input from the generated NSIS script. `-PrivateHandoff` checks the recorded setup name, size and digest, then includes `SOURCE-COMMIT.txt` in the same directory move.

A missing parent, existing destination, UNC path or mapped network drive blocks the private handoff. Missing Git, an unreadable or changed HEAD, failed smoke, missing setup or failed receipt check stops the build before that move. Never use scratch files or merge outputs. Resolve the blocker and retry with a fresh path.

Keep the four files together. Record the full commit, any packaged local changes, expected workspace schema and builder's setup SHA-256 separately for the tester. HEAD alone cannot identify uncommitted changes. Each rebuild needs its own record, even at the same commit. Keep GitHub uploads limited to receipts.

## Accept the Windows installer

**All seven checks and the uninstall below need an authorized clean Windows x64 machine.** Use a disposable standard-user profile with no previous DrishtiNet workspace and no separate development runtimes. Deny off-host networking and retain loopback through uninstall. Record how you isolated the machine. Transfer the complete four-file directory unchanged via approved offline media. From that directory, independently hash the received setup before running it.

```powershell
$setup = Get-Item -LiteralPath .\DrishtiNet_0.1.0_x64-setup.exe
(Get-FileHash -LiteralPath $setup.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
$setup.Length
Get-Content .\SHA256.txt
Get-Content .\SOURCE-COMMIT.txt
(Get-Content .\WEBVIEW2-HANDOFF.json -Raw | ConvertFrom-Json).installer
Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, BuildNumber, OSArchitecture
```

Match the full SHA-256 against the separate builder record, `SHA256.txt` and JSON `installer.sha256`. Match the filename and byte count to the JSON and the commit to the builder record. If the host, authorization, record, schema or any file is missing, unreadable or inconsistent, **stop before install** and record the blocker. Never substitute hosted receipts. [Windows evidence record](IMPLEMENTATION_STATUS.md#windows-x64-tester-foundation)

| Check | What to do and record |
| --- | --- |
| 1. Install | Run `.\DrishtiNet_0.1.0_x64-setup.exe` as the test user while offline. Expect the per-user installation to complete with WebView2 available. Record any prerequisite download, elevation request or installer error. |
| 2. First launch | Start the installed app offline. Wait for the engine to become ready and select **Open local workspace**. Expect the workspace to open without an account, a hosted backend or a separate runtime install. |
| 3. Inventory | Open **Inventory**. A new workspace shows “No assets in this workspace yet”. Record the displayed result. |
| 4. Graph | Open **Graph**. Expect “No stored topology in this workspace” for the same empty workspace. |
| 5. Diagnostics | Open **Diagnostics**, then **Refresh diagnostics**. Record engine readiness, runtime profile `desktop-release`, egress `Offline`, the candidate's workspace schema, and the absence of a recorded interval or session. Schema 21 adds locally attested package history. The Windows view offers a read-only preview. |
| 6. Quit and check cleanup | While the app runs, note the installed app's `drishtinet-engine.exe` PID in Task Manager's **Details** tab. Close the main window normally. Confirm that PID exits and that no engine from this instance remains. Record the outcome before reopening. |
| 7. Reopen | Launch the installed app again as the same user, still offline. Expect the existing primary workspace to open. Revisit Inventory, Graph and Diagnostics and compare with the first run. Record whether the existing database was retained, the schema and the displayed counts. Quit and confirm the new engine PID exits too. |

**Uninstall (W06).** After the reopen check, stay offline as the same disposable standard user. Uninstall the tester and record whether it completed without elevation, removed the app files and registration, and left no app engine running. The [evidence validator](../scripts/qualification/verify-windows-installer-evidence.py) requires separate install, launch, reopen and uninstall results. Its installer check compares both the byte count and SHA-256 with the builder handoff. Only a record with all four cases passing is eligible for review. It is not release approval.

Separate Windows qualification still needs evidence for least-privilege ACLs and file admission, second-launch activation, child cleanup after interruption, and interrupted SQLite publication. Keep those results distinct from normal quit and reopen. [Pending native qualification](IMPLEMENTATION_STATUS.md#windows-x64-tester-foundation)

### What to hand back

Use `SOURCE-COMMIT.txt` for `source_commit` and the unchanged JSON's `webview2.artifact_id` and `webview2.sha256` for the offline input. On the review host, supply the same setup to the [validator](../scripts/qualification/verify-windows-installer-evidence.py) with `--installer`, its JSON with `--webview2-handoff`, the expected workspace schema number with `--workspace-schema` and the redacted record on standard input.

Use one record per installer digest. Include the builder's full source commit and any packaged changes, installer filename, expected and observed SHA-256, Windows edition/version/build and architecture, UTC run time, and network isolation method. For each checklist row and the uninstall, record **Pass**, **Fail**, **Blocked** or **Not run**, the observed result, and any redacted error. If setup fails, record the failing step and leave subsequent checks unrun.

For an error, keep the operation, the visible error text or code, and whether it reproduced. Replace usernames, hostnames, private paths, addresses, credentials and workspace identifiers with `[redacted]`. A result such as “Diagnostics opened, schema 20, no interval recorded” identifies what the tester saw. A screenshot or log excerpt should contain only the detail needed to explain the result. [Candidate evidence fields](L19_QUALIFICATION.md#bind-the-evidence-to-the-candidate) · [Redaction guide](L19_OFFLINE_PROOF.md)
