#!/bin/bash
# [INPUT]: Uses the arm64 PyInstaller engine, its _internal tree, and the launcher source in packaging/engine.
# [OUTPUT]: Publishes a fresh Tauri runtime directory and a separate aarch64-apple-darwin launcher.
# [POS]: Validates the private staging tree and rolls back both Tauri inputs if publication fails.
# [PROTOCOL]: Update this header on change, then check AGENTS.md

set -euo pipefail

fail() {
    printf 'stage-sidecar: %s\n' "$1" >&2
    exit 1
}

[[ $# -eq 1 ]] || fail 'usage: scripts/sidecar/stage-sidecar.sh <pyinstaller-one-directory>'
[[ $(uname -s) == Darwin && $(uname -m) == arm64 ]] || fail 'requires arm64 macOS'
command -v python3 >/dev/null || fail 'python3 is required'
command -v rustc >/dev/null || fail 'rustc is required'
command -v otool >/dev/null || fail 'otool is required'

repo_root=$(CDPATH= cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P) || \
    fail 'cannot resolve the checkout directory'

exec python3 -I -B - "$repo_root" "$1" <<'PY'
from collections import defaultdict, deque
import os
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import sys
import tempfile


ENGINE = "drishtinet-engine"
INTERNAL = "_internal"
TARGET = "aarch64-apple-darwin"
REQUIRED_FILES = (
    "base_library.zip",
    "libpython3.12.dylib",
    "ml_engine/checkpoints/baseline_weights.pt",
    "test_data/benign_traffic.csv",
    "torch/lib/libc10.dylib",
    "torch/lib/libtorch_cpu.dylib",
    "torch_geometric/nn/conv/gat_conv.py",
)
interruption = None


class RecoveryRequired(OSError):
    pass


def record_interruption(signum, _frame):
    global interruption
    interruption = signal.Signals(signum).name


def check_interruption():
    if interruption:
        raise InterruptedError(f"interrupted by {interruption}")


def check_path(path, expected_type, required=True):
    try:
        mode = path.lstat().st_mode
    except FileNotFoundError:
        if not required:
            return
        raise
    if not expected_type(mode):
        raise OSError(f"unexpected file type: {path}")


def check_executable(path):
    check_path(path, stat.S_ISREG)
    if not os.access(path, os.X_OK):
        raise OSError(f"expected an executable file: {path}")
    header = subprocess.run(
        ["otool", "-arch", "arm64", "-hv", path.name],
        cwd=path.parent, check=True, stdout=subprocess.PIPE, text=True,
    ).stdout
    for line in header.splitlines():
        fields = line.split()
        if fields[:2] == ["MH_MAGIC_64", "ARM64"] and "EXECUTE" in fields:
            return
    raise OSError(f"expected an arm64 Mach-O executable: {path}")


def resolve_link(root, link):
    # Resolve each component so a link cannot leave the tree and re-enter it.
    path = root
    pending = deque(link.relative_to(root).parts)
    followed = 0
    while pending:
        name = pending.popleft()
        if name in ("", "."):
            continue
        if name == "..":
            if path == root:
                raise OSError(f"runtime link escapes the tree: {link}")
            path = path.parent
            continue
        if path == root and name not in (ENGINE, INTERNAL):
            raise OSError(f"runtime link targets an unselected entry: {link}")
        candidate = path / name
        mode = candidate.lstat().st_mode
        if stat.S_ISLNK(mode):
            target = os.readlink(candidate)
            if target.startswith("/"):
                raise OSError(f"runtime link has an absolute target: {candidate}")
            followed += 1
            if followed > 40:
                raise OSError(f"runtime link has too many expansions: {link}")
            pending.extendleft(reversed(target.split("/")))
        else:
            if pending and not stat.S_ISDIR(mode):
                raise OSError(f"runtime link traverses a non-directory: {link}")
            path = candidate


def runtime_inventory(root):
    check_path(root / INTERNAL, stat.S_ISDIR)
    check_executable(root / ENGINE)
    inventory = {Path(ENGINE): "file"}
    directories = defaultdict(list)

    def scan(path, parent_id):
        check_interruption()
        relative = path.relative_to(root)
        entry = path.lstat()
        mode = entry.st_mode
        if stat.S_ISDIR(mode):
            inventory[relative] = "directory"
            directory_id = (entry.st_dev, entry.st_ino)
            directories[parent_id].append((directory_id, path))
            for child in path.iterdir():
                scan(child, directory_id)
        elif stat.S_ISREG(mode):
            inventory[relative] = "file"
        elif stat.S_ISLNK(mode):
            inventory[relative] = ("symlink", os.readlink(path))
            resolve_link(root, path)
            target = path.stat()
            if stat.S_ISDIR(target.st_mode):
                directories[parent_id].append(((target.st_dev, target.st_ino), path))
            elif not stat.S_ISREG(target.st_mode):
                raise OSError(f"runtime link targets a special file: {path}")
        else:
            raise OSError(f"unexpected runtime entry: {path}")

    root_stat = root.stat()
    root_id = (root_stat.st_dev, root_stat.st_ino)
    scan(root / INTERNAL, root_id)
    active = set()
    visited = set()

    def check_cycles(directory_id, path):
        if directory_id in active:
            raise OSError(f"runtime directory link cycle: {path}")
        if directory_id in visited:
            return
        active.add(directory_id)
        for child_id, child in directories[directory_id]:
            check_cycles(child_id, child)
        active.remove(directory_id)
        visited.add(directory_id)

    check_cycles(root_id, root)
    internal = root / INTERNAL
    for relative in REQUIRED_FILES:
        path = internal / relative
        if not path.is_file() or path.stat().st_size == 0:
            raise OSError(f"missing or empty runtime file: {path}")
    if not any(path.is_file() and path.stat().st_size for path in
               (internal / "torch_geometric/nn/conv").glob("*.jinja")):
        raise OSError("runtime is missing a nonempty PyG operator template")
    return inventory


def publish(outputs):
    try:
        for staged, destination, previous in outputs:
            check_interruption()
            if os.path.lexists(destination):
                destination.rename(previous)
            check_interruption()
            staged.rename(destination)
        check_interruption()
    except OSError as error:
        failures = []
        for staged, destination, previous in reversed(outputs):
            try:
                if not os.path.lexists(staged):
                    destination.rename(staged)
                if os.path.lexists(previous):
                    previous.rename(destination)
            except OSError as rollback_error:
                failures.append(str(rollback_error))
        if failures:
            work = outputs[0][0].parent
            details = ", ".join(failures)
            raise RecoveryRequired(
                f"publication failed ({error}). Rollback failed ({details}). "
                f"Recovery files remain in {work}"
            ) from error
        raise


def cleanup(path, remove):
    try:
        remove(path)
    except OSError as error:
        print(f"stage-sidecar: could not remove {path}: {error}", file=sys.stderr)


def stage(repo, source):
    tauri = repo / "frontend/src-tauri"
    binaries = tauri / "binaries"
    runtime = binaries / "runtime"
    launcher = binaries / f"drishtinet-sidecar-{TARGET}"
    lock = binaries / ".sidecar-stage.lock"

    check_path(tauri.parent, stat.S_ISDIR)
    check_path(tauri, stat.S_ISDIR)
    check_path(binaries, stat.S_ISDIR, required=False)
    binaries.mkdir(exist_ok=True)
    lock.mkdir(mode=0o700)
    work = None
    keep_recovery = False
    try:
        check_path(runtime, stat.S_ISDIR, required=False)
        check_path(launcher, stat.S_ISREG, required=False)
        if (any(path.samefile(source) for path in (binaries, *binaries.parents))
                or (runtime.exists() and any(path.samefile(runtime) for path in
                                             (source, *source.parents)))):
            raise OSError("the frozen input and staging outputs must be separate")

        expected = runtime_inventory(source)
        check_interruption()
        work = Path(tempfile.mkdtemp(prefix=".sidecar-stage-", dir=binaries))
        staged_runtime = work / "runtime"
        staged_runtime.mkdir()
        subprocess.run(["/bin/cp", "-pRP", source / ENGINE, source / INTERNAL, staged_runtime],
                       check=True)
        if {path.name for path in staged_runtime.iterdir()} != {ENGINE, INTERNAL}:
            raise OSError("staged runtime must contain exactly drishtinet-engine and _internal")
        if runtime_inventory(staged_runtime) != expected:
            raise OSError("staged runtime inventory differs from the frozen input")

        staged_launcher = work / launcher.name
        check_interruption()
        subprocess.run(
            ["rustc", "--edition=2021", "--target", TARGET, "-C", "opt-level=2",
             repo / "packaging/engine/sidecar_launcher.rs", "-o", staged_launcher],
            check=True, env={**os.environ, "TMPDIR": str(work)},
        )
        check_executable(staged_launcher)
        publish((
            (staged_runtime, runtime, work / "previous-runtime"),
            (staged_launcher, launcher, work / "previous-launcher"),
        ))
    except RecoveryRequired:
        keep_recovery = True
        raise
    finally:
        if not keep_recovery:
            if work is not None:
                cleanup(work, shutil.rmtree)
            cleanup(lock, Path.rmdir)


for signum in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
    signal.signal(signum, record_interruption)
try:
    source = Path(sys.argv[2]).resolve(strict=True)
    check_path(source, stat.S_ISDIR)
    stage(Path(sys.argv[1]), source)
except (OSError, RuntimeError, subprocess.CalledProcessError) as error:
    sys.exit(f"stage-sidecar: {error}")
PY
