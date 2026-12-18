# scripts/installer/

> L2 | Parent: [Project map](../../GEMINI.md)

`build-internal.sh` builds the L09 Apple Silicon app and DMG from its own
checkout. It freezes the engine with `packaging/engine/drishtinet_engine.spec`
and stages it with `scripts/sidecar/stage-sidecar.sh`. It refreshes frontend
dependencies from the lockfile before freezing the engine. It skips dependency
lifecycle scripts, uses temporary Python and Cargo build directories, and passes
`--locked` to Cargo through Tauri.
It clears Apple signing credentials before inspecting the builder interpreter or
running PyInstaller and npm.

`npm-lock-cache.mjs` audits the native npm cache against an exact v3 lockfile and
can seed missing archives from its pinned npm registry URLs. It verifies each
archive's SHA-512 before placing downloaded bytes in the npm cache.
`npm-lock-cache.test.mjs` tests registry URL admission, download integrity,
platform filtering, missing or corrupt archives, and a clean offline installation.

## Build host

Use native Apple Silicon macOS with Xcode and the macOS SDK, Rust 1.95.0 with the
`aarch64-apple-darwin` target, Tauri CLI 2.12.0, and Node.js with npm. The L06–L08
host used Node.js 22.22.3 and npm 10.9.8. Allow disk space for the frozen engine,
compilation, and both artifacts. The build host needs registry
access or populated caches for dependencies. Prepare a dedicated arm64 CPython
3.12.13 venv with `packaging/engine/requirements-build.txt`.

## Offline npm dependencies

Use Node.js 22 with npm 10. From the checkout root, select a dedicated npm cache
outside the checkout. The verification command checks actual archive bytes in
npm's content-addressed cache and writes the lockfile digest and unavailable
records as JSON. It exits `1` for missing or corrupt content and `2` if the lock,
platform or cache cannot be evaluated. `inBundle` dependencies come from the
verified parent archive. Verify the frontend and website independently.

```bash
node scripts/installer/npm-lock-cache.mjs verify frontend/package-lock.json /absolute/npm-cache
node scripts/installer/npm-lock-cache.mjs verify website/package-lock.json /absolute/npm-cache
```

The verifier also runs on Linux for source CI. It checks optional archives
matching the host OS and CPU; Linux verification does not qualify a desktop
installer or enable the macOS-only registry acquisition helper.

On an authorized network, run acquisition for any incomplete lane on macOS.
Acquisition requests only the lock-pinned HTTPS tarballs on `registry.npmjs.org`.
It refuses redirects, verifies SHA-512, and invokes npm offline against the
verified local tarballs with lifecycle scripts disabled. It can resume missing
downloads on the next invocation. Use a fresh cache if existing content is corrupt.

```bash
node scripts/installer/npm-lock-cache.mjs acquire frontend/package-lock.json /absolute/npm-cache
node scripts/installer/npm-lock-cache.mjs acquire website/package-lock.json /absolute/npm-cache
```

Repeat verification with network denied. In a clean disposable checkout, run
both installs before running the release builds. Use the native lockfile packages
for esbuild, Rollup and Tailwind. Keep dependency lifecycle scripts disabled.
Retain each lockfile digest and command result. The independent install is the
evidence that npm can use the cache.

```bash
npm_config_cache=/absolute/npm-cache npm_config_ignore_scripts=true npm_config_audit=false npm_config_fund=false \
  npm --prefix frontend ci --offline --include=dev
npm_config_cache=/absolute/npm-cache npm_config_ignore_scripts=true npm_config_audit=false npm_config_fund=false \
  npm --prefix website ci --offline --include=dev
```

From the checkout root, supply the venv interpreter and a new output directory
under an existing parent outside the checkout.

```bash
bash scripts/installer/build-internal.sh /path/to/build-python/bin/python /path/to/drishtinet-l09-internal
```

For clean offline reproduction, run with networking denied and point the builder
at the verified npm cache. Use the prepared Python environment and populated
Cargo cache.

```bash
npm_config_cache=/absolute/npm-cache npm_config_offline=true npm_config_ignore_scripts=true CARGO_NET_OFFLINE=true \
  bash scripts/installer/build-internal.sh /path/to/build-python/bin/python /path/to/drishtinet-l09-internal
```

## Source CI evidence (#56)

[Core Verification run 48257294938](https://github.com/soumyachk101/DrishtiNet/actions/runs/48257294938)
on `37627a8e0f9fc569e97a8eac4a3d6da21f6cc863` failed both “Verify … archives
and reinstall offline” steps on Ubuntu with exit 2: `npm-lock-cache: Run on
the native macOS or Windows build target`. The platform guard ran before any
cache check. Both failures reproduced locally against populated caches.

On that base plus the #56 patch, Linux x64, Node 22.22.3 and npm 10.9.8, the
`renderer` and `website` shell steps in
[core-verification.yml](../../.github/workflows/core-verification.yml) were
replayed from clean source directories. Each job used a new `RUNNER_TEMP` and cache;
`npm_config_offline=true` was set after acquisition. Both SHA-512 checks and
`npm ci --offline` installs passed:

| Directory | Records verified | package-lock.json SHA-256 |
| --- | ---: | --- |
| frontend | 336/336 | `1716782b1d1374fa6abdb96d755a4e8887f3fe977cc21ec6de2eb60f24891cf1` |
| website | 86/86 | `526f910a3cd962f56ef7ead7fb1b33e0f27fc3338acb7be8466532d30ba40a1c` |

- Root: `node --test scripts/installer/npm-lock-cache.test.mjs` passed 4/4,
  including missing and corrupt applicable archives (exit 1) and OS/CPU exclusions.
- Frontend: `npm test -- --run` passed 663/663 in 57 files; `npm run lint`,
  `npm run build` and `npm run build -- --mode desktop-release` passed.
- Website: `node --experimental-strip-types --test publicInstallers.test.mjs siteSeo.test.mjs`
  passed 7/7; `npm run build` passed.

This local replay does not cover hosted setup actions, independent dependency
audits or native qualification. Require green hosted checks before closing #56.

## Output

- `/path/to/drishtinet-l09-internal/DrishtiNet.app`
- `/path/to/drishtinet-l09-internal/DrishtiNet_0.1.0_aarch64.internal-ad-hoc.dmg`
- `/path/to/drishtinet-l09-internal/SHA256.txt`
- `/path/to/drishtinet-l09-internal/BUNDLE-INVENTORY.json`
- `/path/to/drishtinet-l09-internal/.builder-evidence/`

The script prints absolute paths and SHA-256 hashes. The app hash covers a tar
stream of the complete bundle. From the output directory, regenerate it with
`COPYFILE_DISABLE=1 tar -cf - DrishtiNet.app | shasum -a 256`. The DMG hash covers
the installer file and is recorded as `artifact_sha256` in the bundle inventory.
The inventory records bundle-relative file paths, sizes, SHA-256 digests, and
internal symlink targets from the freshly built app. The script creates the
output directory only after inventory generation succeeds. A failure while
copying or hashing the app can leave a partial output directory. Use a fresh path
for the next run.

The private builder evidence directory keeps `PYZ-00.pyz`, `PYZ-00.toc`, `PYZ-ORIGIN.txt` and their checksums. `PYZ-ORIGIN.txt` records the path the TOC used before the archive was copied. `CANDIDATE.txt` binds the evidence to the installer and native engine digests. Use the evidence in the freeze environment to produce a redacted inventory for distribution review.

## Runtime

The target is Apple Silicon macOS. The bundle carries the compiled renderer,
Python interpreter, engine libraries, checkpoint, and offline preview fixture.
The desktop runtime is designed to work offline without separate Python, Node.js,
Rust, Xcode, Docker, or a hosted backend. Clean-machine install and offline
lifecycle smoke remain L09 acceptance gates.

Tauri applies an ad hoc signature. Before copying artifacts, the script checks
that the app contains the launcher, engine, checkpoint, and preview fixture at
their runtime paths. It verifies the complete app signature. Use the artifacts
for internal qualification. Developer ID and notarization belong to release qualification.
[Tauri macOS code signing](https://v2.tauri.app/distribute/sign/macos/#ad-hoc-signing).

## Windows x64 tester

`build-internal-windows.ps1` freezes the native x64 engine, generates the ICO, stages the runtime, runs the packaged model smoke, and builds the current-user NSIS installer with offline WebView2. It publishes the setup hash and redacted WebView2 builder input record. Run it in a native Windows x64 Visual Studio developer shell with MSVC, Windows SDK, the `x86_64-pc-windows-msvc` Rust target, Tauri CLI, a prepared CPython venv, and the frontend lockfile dependencies installed.

`windows_webview2_handoff.py` reads the generated Tauri x64 NSIS script and hashes its exact selected offline WebView2 input and resulting setup executable. The handoff contains the opaque input identity and hashes without private paths.

```powershell
.\scripts\installer\build-internal-windows.ps1 C:\build-venv\Scripts\python.exe C:\artifacts\drishtinet-l09
```

The default output contains `DrishtiNet_0.1.0_x64-setup.exe`, `SHA256.txt` and `WEBVIEW2-HANDOFF.json`. For a [private tester handoff](../../docs/MASTER.md#build-the-windows-x64-tester), use a new directory under an existing access-restricted local parent outside the checkout.

```powershell
.\scripts\installer\build-internal-windows.ps1 -PythonBuilder C:\build-venv\Scripts\python.exe -OutputDirectory C:\private\tester-01 -PrivateHandoff
```

`-PrivateHandoff` requires Git on PATH and rejects UNC paths and mapped network drives. It reads the checkout's full HEAD commit before the build and checks it again after the WebView2 helper succeeds. It adds `SOURCE-COMMIT.txt` to the same staging directory only if the commit is unchanged and the receipt matches the setup name, SHA-256 and size. A failed check stops publication. The final directory move refuses existing destinations. Record any packaged local changes separately.

Installation, first launch, existing-workspace reopen, duplicate activation, and job teardown need native Windows qualification. The tester exposes workspace inventory, graph and diagnostics reads.

### Windows npm preflight (#60)

[Native verification](../../.github/workflows/native.yml) seeds a new cache
under `NATIVE_WORK` from temporary copies of both frontend manifests. The
verifier reads the checkout lock and the same `NPM_CONFIG_CACHE` that npm used.
The first install in the checkout must use `npm ci --offline`. Keep optional
packages enabled and dependency lifecycle scripts disabled in both installs.

[Windows job 150687570518](https://github.com/soumyachk101/DrishtiNet/actions/runs/48991709976/job/150687570518)
at `d580b8aa408ea355b1c0343414753ca4d0e74ad6` passed the CPU wheel check,
then installed 336 packages but found 0/336 records in the reported cache.
The log does not identify where npm wrote the archives.

Local replay of the acquisition and offline install commands on that base
plus the #60 cache patch used Linux x64, PowerShell 7.6.9, Node 22.22.3 and
npm 10.9.8 (Linux npm in place of npm.cmd):

- With `npm_config_os=win32`, `npm_config_cpu=x64` and the runner's CRLF lock
  (SHA-256 `bd1139fead30748da2d99c3868a9067ec3abf111434b36f6d96c9a4ae203f476`),
  the exported `auditCache` checked the Windows records: 0/336 with an absent
  cache, 336/336 with the seeded cache (333 distinct SHA-512 digests). The
  offline install passed. No Windows executable ran.
- On Linux, using the Linux verifier from #100 at
  `289c33eb59869ce9d0572cd830099e365d7df0aa`, the full verify/install step
  passed and rejected a second run with existing modules. The workflow's
  `npm.cmd --prefix frontend test -- --run src/desktop/DesktopApp.test.tsx -t 'limits the Windows tester'`
  passed its one selected test. `python3.12 -B -m unittest backend/tests/test_windows_webview2_handoff.py`
  passed all four fixtures.

These checks cannot qualify a Windows build. Require a hosted Windows run,
candidate-bound receipts and separate clean-machine evidence before closing #60.

### Windows tool selection (#60)

[Windows job 150769716618](https://github.com/soumyachk101/DrishtiNet/actions/runs/49017107423/job/150769716618)
at `4cdf9ee59d88c4dc906831f29cb0a77250e35497` passed archive verification,
offline installation and the renderer IPC fixture. The builder then treated
two `npm.cmd` paths as one executable name. Use the first application on PATH
for npm, Cargo and rustc so the provisioned tools take precedence.

On Linux with PowerShell 7.6.9, a disposable harness ran the builder's command
assignments and `Invoke-Native` against executable stubs in paths with spaces.
The original `npm ls --all --include=dev` invocation failed with the joined
paths. With `Get-Command -CommandType Application -TotalCount 1`, all 15 cases
passed: both PATH orders, a single match, no match and propagation of exit 7
for each tool (`npm ls --all --include=dev`, `cargo tauri --version`,
`rustc -vV`). This tests command selection, not native packaging.

### Offline WebView2 handoff diagnostics (#60)

[Windows job 150787253060](https://github.com/soumyachk101/DrishtiNet/actions/runs/49022503754/job/150787253060)
at `e9bea083c64d98b90b3315d7a707dd1b3345802e` passed the frozen CPU smoke and
produced an NSIS executable, then failed to verify its offline WebView2 input.
The generic error did not identify which check failed. The verifier now reports
a fixed `[stage:reason]` without printing paths, script data or OS messages.
It still rejects unverified inputs and will not replace an existing receipt.

On Linux x64 CPython 3.12.16, `python3 -B -m unittest backend/tests/test_windows_webview2_handoff.py -v`
passed the four original tests. The new CLI fixture failed all eight diagnostic
cases before the change and passed them after it (five tests total). This is not
a verified handoff: rerun on Windows and require the exact candidate receipt.

### Generated NSIS script bound (#60)

[Windows job 150909536382](https://github.com/soumyachk101/DrishtiNet/actions/runs/49060141724/job/150909536382)
at `3982a566111317293a93f835da76584501579c73` failed with
`[script-check:oversize]` after bundling. The generated script exceeded 1 MiB;
the exact length was not logged. Tauri emits a copy and a delete line for each
frozen runtime resource. The 4 MiB cap allows about 10,000 pairs at 400 bytes
each plus roughly 190 KiB for template and directory entries. Read one byte past the
cap to reject truncation. The verifier still checks and hashes the entire script.

On Linux x64 CPython 3.12.16, the 4,096-resource fixture failed on that base
and passed with the new bound. All six tests passed with
`python3 -B -m unittest backend/tests/test_windows_webview2_handoff.py -v`,
including a late duplicate and a valid prefix exceeding the cap. Require a new
Windows run and candidate receipt before treating the handoff as verified.

The published [L09 build commands](../l09/AGENTS.md) forward to these builders. The earlier `packaging/l06/requirements-build.txt` path includes the same dependency pins as `packaging/engine/requirements-build.txt`.

[PROTOCOL]: Update this header on change, then check AGENTS.md
