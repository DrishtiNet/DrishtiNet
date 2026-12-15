# scripts/sidecar/

> L2 | Parent: [AGENTS.md](../../AGENTS.md)

- `stage-sidecar.sh` validates and replaces the Apple Silicon Tauri runtime and compiles its separate launcher.
- `stage-sidecar-windows.ps1` checks the frozen x64 executable, runtime tree, and ICO, then stages them for the Windows resource bundle.

## Windows staging (#60)

[Windows job 150772058978](https://github.com/soumyachk101/DrishtiNet/actions/runs/49017831267/job/150772058978)
at `6111914745ee5112153fe6cbf078fe911ab89627` reported access denied
at `[IO.Directory]::Move($stagedRuntime, $runtime)`, before the model smoke
test. Materialize the two filtered file lists before selecting the first
match so that no lazy directory enumeration remains open at publication.

On Linux with PowerShell 7.6.9, a disposable fixture called the script's
`Assert-Runtime $stagedRuntime` and `Assert-Icon $stagedIcon` with multiple
matching DLLs and templates. Counting only staged-tree handles in
`/proc/self/fd` before finalization showed 2 after one call and 20 after ten
on the original code, versus 0 and 0 with `GetFiles`. An intentionally held
enumerator registered one handle. The local directory move and revalidation
passed. Both versions accepted single matches and rejected missing or empty
DLLs and templates, an empty runtime archive, an invalid engine and a bad icon.
Only a hosted rerun can confirm the Windows rename and subsequent build.

## macOS staging

Pass the one-directory output of `packaging/engine/drishtinet_engine.spec`. The script uses native arm64 macOS, Python 3, `otool`, and `rustc`. It reads `drishtinet-engine` and the complete `_internal/` tree from the supplied directory. Other top-level input entries are ignored. It builds a private runtime with exactly those two entries and matches the staged paths, types, and link targets against the source inventory.

The source and staged engine must be executable arm64 Mach-O files. Both trees must contain the nonempty Python 3.12 library and standard library archive, baseline checkpoint, benign sample, `libc10.dylib`, `libtorch_cpu.dylib`, PyG `gat_conv.py`, and a PyG operator template. Relative aliases to files or directories inside the selected runtime are preserved. Absolute links, paths that escape or target unselected entries, broken links, link cycles, and special files are rejected.

Publication replaces `frontend/src-tauri/binaries/runtime/` as a whole and installs `frontend/src-tauri/binaries/drishtinet-sidecar-aarch64-apple-darwin` beside it. The launcher is compiled from `packaging/engine/sidecar_launcher.rs` and checked as an executable arm64 Mach-O. The previous runtime and launcher are held in the invocation's private `.sidecar-stage-*` directory until both replacements succeed. A `.sidecar-stage.lock` directory excludes concurrent staging invocations.

An error or `HUP`, `INT`, or `TERM` observed before commit restores both prior outputs or their prior absence. A running copy or compiler can finish before the interruption is observed. If rollback fails, the script prints the recovery directory and retains it and the lock. `SIGKILL` or power loss can leave the lock, private files, and a partially published pair. Inspect the private directory and any `previous-runtime` and `previous-launcher` backups before clearing the lock or starting another stage. The two publication paths are separate renames, so bundle consumers must wait for the stager to exit successfully.

Lead validation cases include a fresh stage and a repeat stage with stale top-level and nested runtime entries. Confirm exact output and preservation of a relative library alias. Exercise malformed or non-executable engines, missing required resources, escaping or cyclic links, and a pre-existing lock. Force failure after the runtime is installed and confirm that both prior outputs are restored. Repeat with absent outputs and interrupt during publication to confirm the same rollback behavior.

[PROTOCOL]: Update this header on change, then check AGENTS.md

