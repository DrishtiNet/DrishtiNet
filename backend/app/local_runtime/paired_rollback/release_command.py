"""
[INPUT]: Reads one bounded V1 or V2 request from the macOS parent's inherited pipe with canonical release and root paths and an independent ReleaseApproval.
[OUTPUT]: Returns a bounded installer or media code identity receipt or a fixed redacted failure.
[POS]: Adapts the L20 verifier to the private maintenance sidecar before any workspace operation.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import json
import subprocess
from dataclasses import asdict
from pathlib import Path
from typing import BinaryIO

from scripts.release.release_artifacts import ReleaseApproval, verify_rollback_installer

from scripts.release.rollback_bundle_identity import verify_rollback_bundle_identity

from ..backup_crypto import BackupCryptoError, _read_exact, _require_eof, _write_all
from .manifest import (
    _fields,
    _MAX_I64,
    _positive_integer,
    _reject_constant,
    _text,
    _unique_fields,
    _version,
)

_MAX_FRAME_BYTES = 16 * 1024


def _absolute_path(value: object) -> Path:
    raw = _text(value)
    path = Path(raw)
    if path.anchor != "/" or str(path) != raw or ".." in path.parts or "\x00" in raw:
        raise ValueError
    return path


def run_verify_installer(source: BinaryIO, output: BinaryIO) -> int:
    """Read u32be length, V1 UTF-8 JSON and EOF, then send a framed receipt or ERROR LF."""
    try:
        length = _positive_integer(int.from_bytes(_read_exact(source, 4), "big"), _MAX_FRAME_BYTES)
        raw = _read_exact(source, length)
        _require_eof(source)
        request = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_unique_fields, parse_constant=_reject_constant,
        )
        fields = ("version", "release_directory", "trusted_root", "approval")
        with_bundle = isinstance(request, dict) and type(request.get("version")) is int and request["version"] == 2
        if with_bundle:
            _fields(request, *fields, "installer")
        else:
            _fields(request, *fields)
            _version(request["version"])
        approved = _fields(
            request["approval"], "release_id", "version", "workspace_schema", "bundle_identifier", "team_id",
        )
        approval = ReleaseApproval(
            release_id=_text(approved["release_id"]),
            version=_text(approved["version"]),
            workspace_schema=_positive_integer(approved["workspace_schema"], _MAX_I64),
            bundle_identifier=_text(approved["bundle_identifier"]),
            team_id=_text(approved["team_id"]),
        )
        directory = _absolute_path(request["release_directory"])
        root = _absolute_path(request["trusted_root"])
        if with_bundle:
            evidence = verify_rollback_bundle_identity(directory, installer=_text(request["installer"]),
                                                       trusted_root=root, approval=approval)
        else:
            evidence = verify_rollback_installer(directory, trusted_root=root, approval=approval)
        _positive_integer(evidence.byte_count, _MAX_I64)
        receipt = json.dumps(asdict(evidence), ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        _positive_integer(len(receipt), _MAX_FRAME_BYTES)
        frame = len(receipt).to_bytes(4, "big") + receipt
        status = 0
    except (BackupCryptoError, OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        frame = b"ERROR\n"
        status = 1

    try:
        _write_all(output, frame)
        output.flush()
    except (BackupCryptoError, OSError, ValueError):
        return 1
    return status
