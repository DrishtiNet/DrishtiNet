"""Record the offline WebView2 input selected by the isolated NSIS build.

[INPUT]: Uses the bounded Tauri installer script (up to 4 MiB), its WebView2 input and the resulting setup executable.
[OUTPUT]: Binds the builder input to the setup SHA-256 or emits a redacted failure stage and reason.
[POS]: Supplies the Windows tester handoff. Native install and extracted payload verification are separate.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path, PureWindowsPath
import re
from stat import S_ISREG


# Tauri emits File and Delete lines for each frozen runtime resource.
# Budget 10,000 pairs at ~400 bytes plus the NSIS template and directory entries.
_MAX_SCRIPT = 4 * 1024 * 1024
_MAX_BINARY = 1024 * 1024 * 1024
_DEFINITION = re.compile(r'^\s*!define\s+(ARCH|INSTALLWEBVIEW2MODE|WEBVIEW2INSTALLERPATH)\s+"([^"\r\n]*)"\s*$', re.M)
_PACKAGE = re.compile(r"\{?(?:[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12})\}?", re.I)
_OFFLINE_X64 = "microsoftedgewebview2runtimeinstallerx64.exe"


class _Rejected(ValueError):
    """Expose only fixed verifier codes to the build log."""

    def __init__(self, code: str, detail: str):
        super().__init__(detail)
        self.code = code


def embedded_input(script: bytes) -> PureWindowsPath:
    if not 0 < len(script) <= _MAX_SCRIPT:
        raise _Rejected("oversize" if script else "empty", "NSIS input script is outside the supported size")
    text = script.decode("utf-8-sig")
    matches = _DEFINITION.findall(text)
    fields = dict(matches)
    if len(matches) != 3 or fields.get("ARCH") != "x64" or fields.get("INSTALLWEBVIEW2MODE") != "offlineInstaller":
        raise _Rejected("definitions", "NSIS must select one x64 offline WebView2 installer")
    encoded = fields.get("WEBVIEW2INSTALLERPATH", "")
    if "$" in encoded.replace("$$", "") or not re.search(r'^\s*File\s+[^\r\n]*"\$\{WEBVIEW2INSTALLERPATH\}"\s*$', text, re.M):
        raise _Rejected("embedding", "NSIS does not embed the exact offline WebView2 input")
    selected = PureWindowsPath(encoded.replace("$$", "$"))
    parts = selected.parts
    if (
        not selected.is_absolute() or not re.fullmatch(r"[A-Za-z]:", selected.drive)
        or len(parts) < 4 or any(part == ".." or ":" in part for part in parts[1:])
        or selected.name.lower() != _OFFLINE_X64 or parts[-3].lower() != "x64"
        or not _PACKAGE.fullmatch(parts[-2]) or parts[-2].startswith("{") != parts[-2].endswith("}")
    ):
        raise _Rejected("path", "Invalid x64 WebView2 installer path")
    return selected


def _hash_file(path: Path) -> tuple[int, str]:
    with path.open("rb") as stream:
        initial = os.fstat(stream.fileno())
        if not S_ISREG(initial.st_mode) or not 2 <= initial.st_size <= _MAX_BINARY or stream.read(2) != b"MZ":
            raise _Rejected("format", "Expected a bounded regular Windows binary")
        stream.seek(0)
        digest = sha256()
        left = initial.st_size
        while left:
            chunk = stream.read(min(left, 1024 * 1024))
            if not chunk:
                raise _Rejected("changed", "Windows binary changed during the handoff")
            digest.update(chunk)
            left -= len(chunk)
        final = os.fstat(stream.fileno())
        if (initial.st_size, initial.st_mtime_ns, initial.st_ctime_ns) != (
            final.st_size, final.st_mtime_ns, final.st_ctime_ns,
        ):
            raise _Rejected("changed", "Windows binary changed during the handoff")
    return initial.st_size, digest.hexdigest()


def handoff(script: bytes, setup: Path, webview2: Path) -> dict:
    selected = embedded_input(script)
    if webview2.name.lower() != selected.name.lower():
        raise _Rejected("name", "WebView2 input does not match the generated NSIS script")
    size, digest = _hash_file(webview2)
    setup_size, setup_digest = _hash_file(setup)
    return {
        "schema_version": 1,
        "evidence_kind": "nsis_builder_input",
        "installer": {"filename": setup.name, "size_bytes": setup_size, "sha256": setup_digest},
        "nsis_script_sha256": sha256(script).hexdigest(),
        "webview2": {"mode": "offlineInstaller", "architecture": "x64",
                     "artifact_id": f"webview2-x64-{selected.parent.name.strip('{}').lower()}", "sha256": digest},
        "webview2_input_size_bytes": size,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--script", required=True, type=Path)
    parser.add_argument("--installer", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    arguments = parser.parse_args()
    if os.name != "nt":
        parser.error("Record the handoff on the Windows builder")
    stage = "script-read"
    try:
        with arguments.script.open("rb") as stream:
            script = stream.read(_MAX_SCRIPT + 1)
        stage = "script-check"
        selected = embedded_input(script)
        stage = "binary-check"
        result = handoff(script, arguments.installer, Path(selected))
        stage = "receipt-write"
        with arguments.output.open("x", encoding="utf-8") as stream:
            json.dump(result, stream, indent=2, sort_keys=True)
            stream.write("\n")
    except (OSError, ValueError) as exc:
        if isinstance(exc, _Rejected):
            reason = exc.code
        elif isinstance(exc, UnicodeDecodeError):
            reason = "encoding"
        elif isinstance(exc, FileNotFoundError):
            reason = "missing"
        elif isinstance(exc, PermissionError):
            reason = "access-denied"
        elif isinstance(exc, FileExistsError):
            reason = "already-exists"
        else:
            reason = "io-error" if isinstance(exc, OSError) else "invalid"
        parser.error(f"Offline WebView2 handoff failed [{stage}:{reason}]")


if __name__ == "__main__":
    main()
