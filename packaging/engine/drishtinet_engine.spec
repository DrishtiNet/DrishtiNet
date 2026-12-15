"""
[INPUT]: Uses the desktop sidecar, baseline checkpoint, benign traffic CSV, and optional public trust roots pinned by SHA-256. Requires native Python on macOS ARM64 or Windows x64.
[OUTPUT]: Collects the drishtinet-engine executable and its private runtime directory.
[POS]: Freezes the workspace runtime, CPU model smoke mode, offline forecast preview, and macOS L20 rollback installer verifier.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

from contextlib import ExitStack
from hashlib import sha256
import os
import platform
from pathlib import Path
import re
from runpy import run_path
import stat
import sys
from tempfile import TemporaryDirectory

from PyInstaller.utils.hooks import collect_data_files

TRUST_ROOTS_FILENAME = "intel_trust_roots.json"


def open_trust_fd(path):
    if os.name != "nt":
        return os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)

    import _winapi
    import msvcrt

    # FILE_FLAG_OPEN_REPARSE_POINT prevents following a replaced input link.
    handle = _winapi.CreateFile(str(path), _winapi.GENERIC_READ, 0, 0, _winapi.OPEN_EXISTING, 0x00200000, 0)
    try:
        return msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
    except OSError:
        _winapi.CloseHandle(handle)
        raise


def is_regular_trust_file(info):
    return stat.S_ISREG(info.st_mode) and not (
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    )


def read_build_trust_roots(backend):
    trust_file = os.environ.get("DRISHTI_INTEL_TRUST_FILE")
    trust_sha256 = os.environ.get("DRISHTI_INTEL_TRUST_SHA256")
    if trust_file is None and trust_sha256 is None:
        return None
    if not trust_file or not re.fullmatch(r"[0-9a-f]{64}", trust_sha256 or ""):
        raise SystemExit("Set both DRISHTI_INTEL_TRUST_FILE and DRISHTI_INTEL_TRUST_SHA256 with a lowercase SHA-256.")

    trust_format = run_path(str(backend / "app/local_runtime/intel_trust_roots.py"))
    max_bytes = trust_format["MAX_TRUST_ROOT_BYTES"]
    path = Path(trust_file)
    try:
        if path.name != TRUST_ROOTS_FILENAME or not is_regular_trust_file(path.lstat()):
            raise ValueError
        with os.fdopen(open_trust_fd(path), "rb") as stream:
            if not is_regular_trust_file(os.fstat(stream.fileno())):
                raise ValueError
            raw = stream.read(max_bytes + 1)
        if len(raw) > max_bytes:
            raise ValueError
    except (OSError, ValueError):
        raise SystemExit("Supply a regular intel_trust_roots.json file up to 4096 bytes.") from None

    if sha256(raw).hexdigest() != trust_sha256:
        raise SystemExit("Advisory trust-root SHA-256 mismatch.")
    try:
        trust_format["parse_intel_trust_roots"](raw)
    except ValueError:
        raise SystemExit("Invalid advisory trust-root JSON.") from None
    return raw


def is_native_windows_x64():
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32")
    query_machine = getattr(kernel32, "IsWow64Process2", None)
    if query_machine is None:
        # Older Windows releases lack this API and x64 emulation on ARM64.
        return platform.machine().lower() in {"amd64", "x86_64"}

    get_current_process = kernel32.GetCurrentProcess
    get_current_process.argtypes = ()
    get_current_process.restype = wintypes.HANDLE
    query_machine.argtypes = (wintypes.HANDLE, ctypes.POINTER(wintypes.USHORT), ctypes.POINTER(wintypes.USHORT))
    query_machine.restype = wintypes.BOOL
    process_machine = wintypes.USHORT()
    native_machine = wintypes.USHORT()
    if not query_machine(get_current_process(), ctypes.byref(process_machine), ctypes.byref(native_machine)):
        return False
    # A native process reports IMAGE_FILE_MACHINE_UNKNOWN as its process machine.
    return process_machine.value == 0 and native_machine.value == 0x8664  # IMAGE_FILE_MACHINE_AMD64


if sys.platform == "darwin" and platform.machine() == "arm64":
    executable_options = {"target_arch": "arm64"}
elif sys.platform == "win32" and sys.maxsize > 2**32 and is_native_windows_x64():
    executable_options = {}
else:
    raise SystemExit("Build drishtinet-engine with native Python on macOS ARM64 or 64-bit x86 Python on Windows x64.")

repo_root = Path(SPECPATH).resolve().parents[1]
backend = repo_root / "backend"
trust_roots = read_build_trust_roots(backend)
checkpoint_dir = "ml_engine/checkpoints"
sample_dir = "test_data"
datas = [
    (str(backend / checkpoint_dir / "baseline_weights.pt"), checkpoint_dir),
    (str(backend / sample_dir / "benign_traffic.csv"), sample_dir),
]
# PyG uses these templates and inspects operator source when it constructs GATConv.
datas += collect_data_files("torch_geometric", includes=["nn/**/*.jinja"])

release_modules = []
release_excludes = []
release_paths = []
if sys.platform == "darwin":
    release_paths = [str(repo_root)]
    release_modules = [
        "scripts.release.release_artifacts",
        "scripts.release.release_manifest",
        "scripts.release.manifest_signature",
    ]
else:
    release_excludes = ["app.local_runtime.paired_rollback.release_command"]

with ExitStack() as build:
    if trust_roots is not None:
        try:
            trust_dir = build.enter_context(TemporaryDirectory(prefix="drishtinet-engine-trust-"))
            staged_trust = Path(trust_dir) / TRUST_ROOTS_FILENAME
            staged_trust.write_bytes(trust_roots)
        except OSError:
            raise SystemExit("Could not stage the validated advisory trust roots.") from None
        datas.append((str(staged_trust), "app/local_runtime"))

    analysis = Analysis(
        [str(backend / "app/local_runtime/sidecar.py")],
        pathex=[str(backend), *release_paths],
        datas=datas,
        hiddenimports=[
            "anyio._backends._asyncio",
            "app.local_runtime.desktop_forecast",
            "torch_geometric.nn",
            "uvicorn.lifespan.on",
            "uvicorn.loops.asyncio",
            "uvicorn.protocols.http.h11_impl",
            *release_modules,
        ],
        module_collection_mode={"torch_geometric": "pyz+py"},
        # PyInstaller follows function-local imports in the shared ASGI module.
        excludes=[
            "app.api",
            "app.db",
            "app.models",
            "app.seed",
            "app.services",
            "ml",
            "pytest",
            "tests",
            "torch_geometric.contrib",
            "torch_geometric.graphgym",
            "torch_geometric.testing",
            *release_excludes,
        ],
    )

    executable = EXE(
        PYZ(analysis.pure),
        analysis.scripts,
        exclude_binaries=True,
        name="drishtinet-engine",
        console=True,
        contents_directory="_internal",
        upx=False,
        **executable_options,
    )

    bundle = COLLECT(
        executable,
        analysis.binaries,
        analysis.datas,
        name="drishtinet-engine",
        upx=False,
    )
