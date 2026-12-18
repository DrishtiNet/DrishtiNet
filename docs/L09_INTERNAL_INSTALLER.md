# L09 internal installer qualification

Qualify one internal macOS Apple Silicon (`aarch64-apple-darwin`) DMG at a time. Keep the ad hoc signed DMG, the preserved complete L08 bundle, and qualification evidence in approved internal storage. Public distribution requires Developer ID signing, notarization, and other G5 evidence. [L09 build-host implementation](IMPLEMENTATION_STATUS.md#l09-build-host-implementation-on-2026-11-28), [ad hoc internal path](L20_DISTRIBUTION.md#ad-hoc-internal-path), [G5 gate decision and evidence retention](L20_DISTRIBUTION.md#gate-decision-and-evidence-retention).

Record **build-host smoke** and **clean-machine qualification** as two outcomes. Build-host smoke can exercise the mounted DMG, installed app, bundled model, and lifecycle on the development host. Clean-machine qualification requires the offline install and every evidence row below on the clean target using the same DMG SHA-256. Historical L06–L08 or build-host evidence cannot fill a clean-machine row. [L06 build and model smoke](L06_NATIVE_SPIKE.md#local-build-procedure), [L08 workspace](L08_DESKTOP_WORKSPACE.md).

On the build host, run `bash scripts/installer/build-internal.sh /absolute/builder-venv/bin/python /absolute/new-output-directory` from the checkout. The output includes the app, internal DMG, `SHA256.txt`, `BUNDLE-INVENTORY.json` and private freezer evidence under `.builder-evidence/`. The inventory records the app files and binds them to the DMG digest. [Build prerequisites and outputs](../scripts/installer/AGENTS.md).

<a id="verify-the-schema-v10-internal-candidate"></a>

## Verify the internal candidate

Preserve the original build output and provenance. From the checkout, use Python 3.11 or newer and the macOS system tar. Supply the original `DrishtiNet.app` and DMG, with the builder's `SHA256.txt` and `BUNDLE-INVENTORY.json` beside the DMG. Use the physical path to that directory, such as `/private/tmp` when the output is under `/tmp`. Keep the output idle during verification. The verifier recomputes the DMG SHA-256, inventories the app files and symlinks, and reproduces the builder's app tar-stream hash. Use the build host if tar behavior differs across hosts. The tar-stream hash also depends on bundle metadata.

```bash
python3 -B scripts/qualification/verify-v10-candidate.py \
  --app /absolute/build-output/DrishtiNet.app \
  --dmg /absolute/build-output/DrishtiNet_0.1.0_aarch64.internal-ad-hoc.dmg \
  < /absolute/evidence/v10-internal-smoke.json
```

Create a UTF-8 JSON record with exactly `schema_version` (integer `1`), `candidate_sha256` (the DMG SHA-256), `target_os` (the tested macOS release and build in `macos-<release>-<build>` form), and `checks`. Record exactly the three keys below in `checks`. Each check has `outcome` (`pass`, `fail`, `blocked`, or `not_run`), `observations` (a JSON object), and `evidence_ids` (an array of up to 32 distinct opaque IDs). For a pass, record every value in the middle column. Use the observations actually recorded for other outcomes, or `{}` when none are available.

| Check | Required observations for a pass | Evidence to retain |
| --- | --- | --- |
| `schema_v10_readiness` | `{"authenticated_ready": true, "workspace_schema": 10}` | Redacted startup or status output showing authenticated readiness of the packaged engine for the current generation and workspace revision 10. Keep the engine identity with the output. |
| `installed_launch` | `{"installed_app_matches_inventory": true, "workspace_ready": true}` | Mount and install record for the verified DMG, a [file inventory comparison](#compare-the-installed-bundle-without-python) between the installed app and verified builder app, and the Finder launch and ready workspace observation. |
| `reopen` | `{"replacement_processes": true, "same_workspace": true, "workspace_ready": true, "workspace_schema": 10}` | Quit and reopen the installed app. Retain cleanup and replacement process evidence, redacted workspace identity, ready status, and the schema revision of the reopened workspace. |

Each pass or fail requires at least one evidence ID specific to its check. Use 1–64 ASCII letters, digits, underscores, or hyphens per ID, starting with a letter or digit. Map each ID to a specific redacted observation for this run in the accompanying evidence index. Keep the DMG digest, run ID, host details, and observation times with that index. The verifier validates the references and recorded observations. The reviewer resolves each reference and checks the underlying evidence against the retained build provenance.

For a newer candidate, pass its expected revision from the build evidence with `--workspace-schema`, for example `--workspace-schema 22`. Use the key `schema_readiness` and record the observed workspace schema for readiness and reopen. A pass requires both observed values to match the expected revision.

Exit `0` reports `eligible_for_maintainer_review` when the artifacts match and all three checks have recorded passes. Exit `1` reports `blocked` when the artifacts and record are valid and an outcome remains open or failed. Exit `2` reports invalid inputs or invocation. Archive the JSON result with the evidence record. Track clean-machine qualification, Developer ID, and notarization as independent candidate-specific gates. [Clean-machine evidence](#clean-machine-evidence) · [Public distribution gates](L20_DISTRIBUTION.md#gate-decision-and-evidence-retention)

### Installed lifecycle smoke (F07)

The three checks above only cover launch, schema readiness and reopen. For an isolated installed run, add `--installed-lifecycle` and the **explicit** schema from this build to the same command. Supply the same candidate-bound JSON object, with the following additions to `checks`. Each check uses the same outcome, observations and evidence ID rules. All listed observations must be boolean `true` for a pass.

| Check | Additional observations | Evidence for this run |
| --- | --- | --- |
| `installed_launch` | `isolated_workspace`, `account_free`, `off_host_network_denied` | Disposable local account, fresh workspace and network isolation through final quit, with loopback available. |
| `csv_import` | `cancel_left_state_unchanged`, `fixture_forecast_saved` | Cancel, then import the synthetic CSV described below and record its digest and saved forecast. |
| `report_export` | `cancel_wrote_nothing`, `offline_report_matches_forecast`, `raw_inputs_omitted` | Cancel, then save a new HTML file. Record its digest and verify the offline summary omits input filename, addresses and raw rows. |
| `recovery` | `separate_copy_matches_backup`, `live_workspace_retained`, `denial_published_nothing` | Verify the forecast in a restored copy, the unchanged live workspace and a separate denied Keychain attempt as in [L19 step 7](L19_NATIVE_E2E.md#clean-machine-walkthrough). |
| `reopen` | `saved_forecast_retained` | Verify the same saved import persists once in the original workspace after reopening. |
| `shutdown` | `owned_processes_exited`, `engine_listener_closed`, `activation_socket_closed` | Observe cleanup at both quits per the table below. |

Use `not_run` for unattempted cases. The result scope is `internal_macos_installed_lifecycle`. This checks the record against the verified app and DMG; it does not perform the actions, establish a clean host, or qualify signing or two-device operation. Keep the exact source commit, toolchains, executable hashes and build provenance with the evidence index. Do not substitute the historical L19 installer digest for the new build.

### Build-host exercise on 2026-12-18

At `b920184a7b0d102c067b38b499c82ff0223b513f` on Apple Silicon, a fresh CPython 3.12.13 environment installed `packaging/engine/requirements-build.txt`. The command `uv pip check` accepted 51 packages. In a fresh destination, `python -I -B -m PyInstaller --distpath "$DIST" --workpath "$WORK" packaging/engine/drishtinet_engine.spec` produced engine SHA-256 `3a0a1a32e6945851c352b8c031218d2cdb5176c117de1120c70dd07c40bceae3`. The engine passed `--model-smoke` on CPU.

A disposable supervisor harness started that engine with separate inherited tokens for two launches. Both reported offline schema 22 and rejected an incorrect bearer with HTTP 401. The first launch imported the 500-row fixture below (SHA-256 `f28bb7bd7401a2637239c5a0482a21148060490f03a1257007a951014fa10b65`). The HTML report omitted the source filename and first row. After `--backup-export`, a wrong ephemeral key returned 11 from `--backup-recover` and published no copy. The correct key restored a separate copy. The stored forecast ID, status and result matched in that copy and on primary reopen. Both listeners closed after the harness sent SIGTERM.

With the [#50 verifier and tests](https://github.com/DrishtiNet/DrishtiNet/commit/107591f06662d8eb92b3fa252d2d6b04343bc5e6), `python3 -B -m unittest backend/tests/test_internal_candidate_verifier.py -q` passed four tests. The exercise covered the engine and synthetic records. It supplies no new DMG, signed installation, Keychain, native cancellation, ordinary GUI quit or clean-host evidence.

## Prepare the clean target and disposable fixture

1. Use an Apple Silicon Mac or a clean macOS VM on Apple Silicon. Start from a fresh OS install or pristine snapshot with a disposable local macOS account, no prior DrishtiNet install or workspace, and no separately installed Python, Node, Rust, or Docker. Leave Xcode, Command Line Tools, and package managers uninstalled. Record the OS build, hardware or VM, and tool inventory. An OS-supplied command or developer-tool stub is distinct from an installed interpreter or toolchain. Do not invoke stubs that prompt to install developer tools.
2. Stage the internal DMG, its reference SHA-256, the fixture, and the preserved complete L08 bundle on local storage or offline media. Disable external network access before mounting the DMG and keep it disabled through uninstall and rollback. Turn off Wi-Fi, disconnect Ethernet and other uplinks, and detach VM networking if applicable. Keep loopback available. Record the isolation method, start and end times, and interface or VM state. Keep macOS security settings enabled. Record any opening prompt, approval for the exact artifact, or blocked launch.
3. On a machine with the candidate's source checkout, run the following from the repository root to stage a fresh fixture. Transfer `l09-benign-500.csv` and its recorded hash to a disposable directory on the clean target. The fixture contains the original header and the first 500 flow records. Its bytes are distinct from the full bundled sample. The `reports` directory is local and empty at the start of each run.

   ```bash
   l09_fixture_dir="$(mktemp -d "${TMPDIR:-/tmp}/drishtinet-l09.XXXXXXXX")"
   mkdir "$l09_fixture_dir/reports"
   head -n 501 backend/test_data/benign_traffic.csv > "$l09_fixture_dir/l09-benign-500.csv"
   wc -l "$l09_fixture_dir/l09-benign-500.csv"
   shasum -a 256 backend/test_data/benign_traffic.csv "$l09_fixture_dir/l09-benign-500.csv"
   printf '%s\n' "$l09_fixture_dir"
   ```

   Record the fixture source commit, source CSV SHA-256, fixture filename, fixture SHA-256 after transfer, line count (expected 501), and test report directory. Use `l09-benign.html` as the report filename.

## Inspect and install the DMG

Before mounting, set `l09_dmg` to the staged DMG's absolute path and compare `shasum -a 256 "$l09_dmg"` with the internal reference. Stop on a mismatch. Mount the verified DMG in Finder and drag the complete `DrishtiNet.app` into `/Applications`. Record mount and copy outcomes, the installed path, elapsed time, and any prompts. Eject the DMG before first launch. Use Finder to open `/Applications/DrishtiNet.app` without running a development server or launching the sidecar separately.

Save the exact outputs and exit statuses from the artifact inspection. The app executable, launcher, and frozen engine must each contain an arm64 slice. Check the bundled Mach-O libraries for arm64 compatibility and record the checkpoint hash.

```bash
l09_app=/Applications/DrishtiNet.app
l09_plist="$l09_app/Contents/Info.plist"
l09_runtime="$l09_app/Contents/Resources/sidecar/runtime"
l09_executable="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleExecutable' "$l09_plist")"
sw_vers
uname -m
stat -f '%z' "$l09_dmg"
file "$l09_app/Contents/MacOS/$l09_executable" \
  "$l09_app/Contents/MacOS/drishtinet-sidecar" "$l09_runtime/drishtinet-engine"
find "$l09_runtime" -type f -exec /usr/bin/file {} + | awk '/Mach-O/'
shasum -a 256 "$l09_app/Contents/MacOS/$l09_executable" \
  "$l09_app/Contents/MacOS/drishtinet-sidecar" "$l09_runtime/drishtinet-engine" \
  "$l09_runtime/_internal/ml_engine/checkpoints/baseline_weights.pt"
codesign -dv --verbose=2 "$l09_app"
```

The default workspace database for `dev.drishtinet.desktop.spike` is `~/Library/Application Support/dev.drishtinet.desktop.spike/workspace-data/workspace/state.sqlite3`. Use the bundle ID from the installed app's `Info.plist` and record the resolved path. For process evidence, capture the app and packaged engine PIDs and their parent relationship with Activity Monitor or `ps -p "$l09_app_pid,$l09_engine_pid" -o pid=,ppid=,comm=`. Capture the engine listener with `lsof -nP -a -p "$l09_engine_pid" -iTCP -sTCP:LISTEN`. Keep PID, listener address and port, and timestamps in the record. [Authenticated lifecycle](L07_BROKER_BOUNDARY.md#single-instance-restart-and-quit).

### Compare the installed bundle without Python

After copying `DrishtiNet.app` into `/Applications` and ejecting the DMG, capture the inventory from the installed copy before the first launch. Keep the clean target offline and do not install Python or developer tools. Use this helper in both macOS shells:

```bash
l09_bundle_inventory() (
  umask 077
  /usr/bin/tar -c --format mtree --no-mac-metadata \
    --options 'mtree:!all,mtree:type,mtree:size,mtree:link,mtree:sha256' \
    -f "$2.unsorted" -C "$1" DrishtiNet.app &&
    LC_ALL=C /usr/bin/sort "$2.unsorted" > "$2" &&
    /bin/rm "$2.unsorted"
)
```

On the target, set `l09_evidence_dir` to a new private directory and run `l09_bundle_inventory /Applications "$l09_evidence_dir/installed.mtree"`. Record the file's SHA-256 with the run ID and the independently checked DMG SHA-256. Transfer only the manifest and its redacted evidence record on approved offline media. The manifest contains app-relative paths, entry types, regular-file sizes and hashes, and symlink targets without following them. It includes no app binaries, workspace data, file owners, or timestamps. Review it for private identifiers before sharing.

On the review host, verify the original builder app and DMG as above and check the received manifest hash against the tester's record. Set `l09_build_out` to the verified build output directory. Copy the received `installed.mtree` into a new private directory and set `l09_review_dir` to that directory. Generate the builder manifest with the same helper and compare it with the received one:

```bash
l09_bundle_inventory "$l09_build_out" "$l09_review_dir/builder.mtree" &&
  /usr/bin/cmp "$l09_review_dir/builder.mtree" "$l09_review_dir/installed.mtree"
```

Retain the comparison result and both manifest hashes under the same DMG digest. Do not record `installed_app_matches_inventory` as true if collection or comparison is incomplete or the manifests differ. Comparing the builder app alone does not verify the installed copy, and the inventory does not replace signature checks or native lifecycle observations.

## Clean-machine evidence

For each row record `started_at_utc`, `finished_at_utc`, `status` (`pass`, `fail`, `blocked`, or `not_run`), `actions_and_commands`, `actual_result`, `evidence_refs`, and `blocker_or_gap`. Include the command exit status or exact UI message where applicable. Mark a prerequisite or unavailable destination as `blocked` and leave unattempted steps `not_run`. A behavior that differs from the expected result is `fail`. Attach redacted screenshots, command output, or logs. Keep credentials, raw workspace data, and personal identifiers out of the evidence.

| Evidence row | Action and expected result | Additional fields |
| --- | --- | --- |
| Artifact architecture | Mount the verified DMG, copy the complete app, and inspect the installed native binaries and frozen payload. The DMG matches the reference hash, and the payload is compatible with arm64. | DMG filename, bytes, expected and observed SHA-256, app path, bundle ID/version/build, app/launcher/engine/checkpoint SHA-256, Mach-O output, signature status, install duration and prompts. |
| First launch and workspace | Open the installed app from Finder. Wait for **Local workspace ready** and select **Open local workspace**. The workspace opens without an account, downloads, or a developer process. Record the initial inventory/graph state and the private database created under Application Support. Observe the bundled engine and its numeric `127.0.0.1` listener. | Initial app and workspace absence, launch-to-ready time, status and onboarding screenshots, workspace/database path, app PID, engine PID/PPID, listener address and port. |
| Native CSV cancellation | With no imported selection, open the native CSV picker and click **Cancel**. The app returns to the same state with no new selection, forecast, or error. | Picker screenshot, cancellation action, selection and forecast state before and after. |
| Native CSV selection | Reopen the native CSV picker, select `l09-benign-500.csv`, and confirm. Confirm that the app uses the selected fixture as the forecast input. Record the selected source and flow count if shown. | Picker screenshot, selected filename and fixture SHA-256, displayed source, accepted flow count if shown. |
| Real CPU forecast | Selecting the CSV starts its forecast. Observe the imported rollout rows from the packaged engine while offline. The result labels class confidence and the uncalibrated threat score. Record the observed class. | Fixture hash, engine PID, checkpoint SHA-256, CPU evidence, elapsed time, rollout count, first-step class/confidence/threat score, result screenshot. |
| Native HTML report cancellation | With that forecast still displayed, open the native save panel and target the empty report directory. Cancel the save. Confirm the directory remains empty and the forecast remains available. | Save panel screenshot, target directory, directory listing before and after, forecast state after cancellation. |
| Native HTML report save | Reopen the native save panel and save `l09-benign.html` at a new destination. Open the file locally while offline. Check the saved forecast summary and verify that the document omits the original filename, host addresses, and raw rows. | Destination, file bytes and SHA-256, local open result, report screenshot, summary fields. |
| Tray focus | Minimize the main window and bring another app forward. Choose **Open DrishtiNet** from the menu bar tray. The existing window becomes visible and focused with the same app and engine PIDs. | PIDs before and after, window state before and after, menu and focused-window screenshots. |
| Quit cleanup | Choose **Quit DrishtiNet** from the tray. Recheck the recorded app and engine PIDs, engine port and app data root's `.run/focus` activation socket. The processes exit and the listener and activation socket are gone. Record elapsed quit time and inspect data without deleting lock files. | Tray action, before/after PID and listener output, socket state, quit duration, workspace path and presence. |
| Reopen | Open the installed app again from Finder. It reaches ready using the same workspace with replacement processes. Quit again through the tray before uninstalling. | New app and engine PIDs, ready status, workspace path and schema revision, final quit evidence. |
| Uninstall with data retained | After quit, record the workspace files and hash the database and any SQLite journal or WAL present. Move only the installed `.app` to Trash in Finder. Confirm the installed path is absent, the app and engine remain stopped, and the same workspace files and hashes are present. | Removed bundle path, uninstall duration, app/engine absence, workspace tree and `state.sqlite3` SHA-256 before and after, companion file hashes when present, report path and presence. |

For CPU evidence, capture the runtime device if the candidate reports it. Otherwise cite the candidate source that routes the selected CSV through the packaged CPU inference path and capture the live engine identity during that run. After quit and before uninstall, run the installed launcher's `--model-smoke` if collecting additional checkpoint and CPU operator evidence. Record its exact output separately from the selected-CSV result. [Bundled model smoke procedure](L06_NATIVE_SPIKE.md#local-build-procedure).

After quit, record the schema revision with `/usr/bin/sqlite3 -readonly "$l09_db" 'PRAGMA user_version;'`, with `l09_db` set to the observed database path. Use `shasum -a 256 "$l09_db"` for the uninstall comparison. Capture the absence of the recorded TCP listener with `lsof -nP -iTCP:"$l09_port" -sTCP:LISTEN` using the observed port. A reused port requires identifying the new owner before interpreting the output.

## Roll back to the preserved complete L08 bundle

1. Quit L09 if it is still installed. Confirm the app and engine have exited and the listener has closed. Record the current workspace revision and retain a private recovery copy of the entire `workspace-data` directory while the engine is stopped. Keep the original workspace and any exported report.
2. Set aside L09 as a complete bundle or retain its original DMG if the installed copy has already been removed. Check the preserved L08 artifact against its recorded provenance and hash. Restore the complete L08 `DrishtiNet.app` to the install location. Keep its launcher, frozen engine, renderer, and broker together.
3. Open the retained workspace with L08 only if its schema is compatible with the L08 schema-v2 runtime and the recovery copy is available. If compatibility is uncertain or L08 rejects the workspace, retain it and use a verified L08-compatible recovery copy in a separate isolated workspace root. Record rollback as blocked if a compatible copy cannot be staged. [Workspace recovery procedure](../INSTALL.md#stage-a-migration-recovery-copy).
4. Launch L08 offline and record readiness and the reopened workspace path and revision. Quit and record engine cleanup. Record the L08 artifact path and SHA-256, workspace and recovery-copy paths, compatibility decision, launch result, and quit result using the same evidence fields as above. [L08 behavior](L08_DESKTOP_WORKSPACE.md), [compatible app rollback](L07_BROKER_BOUNDARY.md#rollback).

## Record the outcome

For each run record `run_id`, `run_kind` (`build_host_smoke` or `clean_machine_qualification`), `operator`, `started_at_utc`, `finished_at_utc`, `source_commit`, `local_patch_or_build_ref`, `target_triple`, `mac_model_or_vm_snapshot`, `macos_version_and_build`, `installed_tool_inventory`, `network_isolation`, `build_tool_and_dependency_versions`, `dmg_sha256`, `evidence_location`, `known_gaps`, and `outcome`. Link the build provenance for exact commands and lockfiles. Record rollback as its own row. A clean-machine pass requires the exact artifact, clean prerequisites, continuous offline isolation, and passing evidence for every row including rollback. State observed limits, including the target OS build and network observation window. Keep this internal result distinct from G5 and the release gates for other targets or features. [Release offline journey](L19_OFFLINE_PROOF.md#native-journey), [redacted evidence and disposition](L19_OFFLINE_PROOF.md#redacted-evidence-and-disposition).
