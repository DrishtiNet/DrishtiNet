"""
[INPUT]: Reads a backup key, approved identities, and capture format selection from the native caller's private pipe.
[OUTPUT]: Returns inspection claims, replay V2 activation tickets, or fixed operation status. Only capture requests the stopped spool.
[POS]: Capture protocols 2 and 3 emit manifest versions 1 and 2 respectively. Replay V2 signs completion evidence under the target writer lease.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import json
from hashlib import sha256
from dataclasses import asdict
import re
import sys
from typing import BinaryIO

from ..backup_crypto import BackupCryptoError, _read_exact, _write_all
from ..identity import PrincipalError
from ..migrations import CURRENT_SCHEMA_VERSION
from ..paths import WorkspacePathError, WorkspacePaths
from ..recovery_open import RecoveryOpenError
from .capture import _capture_workspace_rollback_set
from .manifest import (
    MAX_PAIRED_MANIFEST_BYTES,
    _fields,
    _installer,
    _matching_text,
    _MAX_I64,
    _MAX_SPOOL_BYTES,
    _MAX_SPOOL_RECORD_BYTES,
    _MAX_SPOOL_RECORDS,
    _PACK_IDENTIFIER,
    _packs,
    _positive_integer,
    _reject_constant,
    _scope,
    _SESSION_ID,
    _SHA256,
    _text,
    _unique_fields,
    _version,
)
from .preflight import PairedRollbackError, StoredSpoolRecord
from .publication import _inspect_published_rollback_set, _require_set_id, verify_published_rollback_set
from .recovery_replay import _replay_published_rollback_set
from .recovery_target import PairedRecoveryTarget
from .startup_activation import _CDHASH, frame_activation_ticket

_HEADER_FIELDS = ("version", "set_id", "scope", "installer", "schema_version", "packs")
_MAX_PACK_ROOTS = 16
_PACK_ROOT_HEX = re.compile(r"[0-9a-f]{64}")


def _decode_pack_roots(value: object) -> dict[str, bytes]:
    if not isinstance(value, dict) or len(value) > _MAX_PACK_ROOTS:
        raise ValueError
    return {
        _matching_text(key_id, _PACK_IDENTIFIER): bytes.fromhex(_matching_text(public_key, _PACK_ROOT_HEX))
        for key_id, public_key in value.items()
    }


def _uint(source: BinaryIO, width: int) -> int:
    return int.from_bytes(_read_exact(source, width), "big")


def _send(output: BinaryIO, frame: bytes) -> None:
    _write_all(output, frame)
    output.flush()


def _stopped_spool(source: BinaryIO, output: BinaryIO) -> tuple[StoredSpoolRecord, ...] | None:
    _send(output, b"READY\n")
    present = _uint(source, 1)
    if present not in (0, 1):
        raise ValueError
    count = _uint(source, 2) if present else 0
    if count > _MAX_SPOOL_RECORDS:
        raise ValueError
    records = []
    previous = None
    total = 0
    for _ in range(count):
        session = _matching_text(_read_exact(source, 36).decode("ascii"), _SESSION_ID)
        sequence = _positive_integer(_uint(source, 8), _MAX_I64)
        size = _positive_integer(_uint(source, 4), _MAX_SPOOL_RECORD_BYTES)
        identity = (session, sequence)
        total += size
        if (previous is not None and identity <= previous) or total > _MAX_SPOOL_BYTES:
            raise ValueError
        records.append(StoredSpoolRecord(session, sequence, _read_exact(source, size)))
        previous = identity
    if _read_exact(source, 4) != b"DONE" or source.read(1) != b"":
        raise ValueError
    return tuple(records) if present else None


def run_capture(paths: WorkspacePaths, source: BinaryIO, output: BinaryIO) -> int:
    """Read key[32], u32be JSON length, and strict UTF-8 identity JSON.

    V2 adds pack_roots, an object mapping at most 16 L16 key IDs to
    lowercase hexadecimal raw Ed25519 public keys. The native parent
    provisions these independently. V2 verifies pack roles before READY LF.
    After READY LF, read u8 presence (0 missing, 1 present). If present, read
    u16be count, then session ASCII[36], u64be sequence, u32be length and raw
    bytes per record. Require DONE and EOF. OK LF follows durable publication.
    On any lost result the caller reverifies the same set UUID separately.
    """
    return _run_rollback_set(paths, source, output, verify=False)


def run_verify(paths: WorkspacePaths, source: BinaryIO, output: BinaryIO) -> int:
    """Read the V1 header with the original set UUID, then require EOF.

    Reply with OK LF after complete reverification, or ERROR LF on failure.
    """
    return _run_rollback_set(paths, source, output, verify=True)


def _read_metadata(source: BinaryIO) -> dict:
    length = _positive_integer(_uint(source, 4), MAX_PAIRED_MANIFEST_BYTES)
    metadata = json.loads(
        _read_exact(source, length).decode("utf-8"),
        object_pairs_hook=_unique_fields, parse_constant=_reject_constant,
    )
    if not isinstance(metadata, dict):
        raise ValueError
    return metadata


def run_inspect(paths: WorkspacePaths, source: BinaryIO, output: BinaryIO) -> int:
    """Return bounded authenticated claims for the selected UUID before native replay consent."""
    key = bytearray()
    try:
        if sys.platform != "darwin":
            raise ValueError
        key.extend(_read_exact(source, 32))
        request = _fields(_read_metadata(source), "version", "set_id")
        _version(request["version"])
        set_id = _text(request["set_id"])
        _require_set_id(set_id)
        if source.read(1) != b"":
            raise ValueError
        with paths.acquire_writer() as lease:
            read = _inspect_published_rollback_set(paths, bytes(key), writer_lease=lease, set_id=set_id)
        manifest = read.manifest
        payload = json.dumps({
            "version": 1, "manifest_version": manifest.version, "set_id": manifest.set_id,
            "manifest_sha256": read.manifest_sha256, "scope": asdict(manifest.scope),
            "installer": asdict(manifest.installer), "schema_version": manifest.sqlite.schema_version,
            "packs": [asdict(pack) for pack in manifest.packs],
        }, separators=(",", ":")).encode()
        _positive_integer(len(payload), MAX_PAIRED_MANIFEST_BYTES)
        _send(output, len(payload).to_bytes(4, "big") + payload)
        return 0
    except (BackupCryptoError, PrincipalError, WorkspacePathError, OSError, ValueError, RecursionError):
        _send(output, b"ERROR\n")
        return 1
    finally:
        key[:] = bytes(len(key))


def run_replay(paths: WorkspacePaths, source: BinaryIO, output: BinaryIO) -> int:
    """Replay the approved set and return OK LF for V1 or a framed ticket for V2."""
    key = bytearray()
    try:
        if sys.platform != "darwin":
            raise ValueError
        key.extend(_read_exact(source, 32))
        metadata = _read_metadata(source)
        version = metadata.get("version")
        fields = (*_HEADER_FIELDS, "manifest_sha256", "target_root", "pack_roots")
        cdhash = ""
        if type(version) is int and version == 2:
            header = _fields(metadata, *fields, "cdhash")
            cdhash = _matching_text(header["cdhash"], _CDHASH)
        else:
            header = _fields(metadata, *fields)
            _version(header["version"])
        set_id = _text(header["set_id"])
        _require_set_id(set_id)
        digest = _matching_text(header["manifest_sha256"], _SHA256)
        target = _text(header["target_root"])
        schema = _positive_integer(header["schema_version"], CURRENT_SCHEMA_VERSION)
        if schema < 2:
            raise ValueError
        scope, installer = _scope(header["scope"]), _installer(header["installer"])
        packs, roots = _packs(header["packs"]), _decode_pack_roots(header["pack_roots"])
        envelopes = {}
        for pack in packs:
            data = _read_exact(source, pack.byte_count)
            if sha256(data).hexdigest() != pack.sha256:
                raise ValueError
            envelopes[pack.role] = data
        if source.read(1) != b"":
            raise ValueError
        result = None if cdhash else b"OK\n"

        def capture_completion(completed: PairedRecoveryTarget, target_lease: BinaryIO) -> None:
            nonlocal result
            result = frame_activation_ticket(
                completed, target_lease, key=key, installer=installer, schema=schema, cdhash=cdhash,
            )

        with paths.acquire_writer() as lease:
            _replay_published_rollback_set(
                paths, bytes(key), source_writer_lease=lease, set_id=set_id,
                approved_manifest_sha256=digest, approved_target_root=target, expected_scope=scope,
                verified_installer=installer, verified_workspace_schema=schema, verified_packs=packs,
                trusted_pack_keys=roots, retained_pack_envelopes=envelopes,
                on_complete=capture_completion if cdhash else None,
            )
        if result is None:
            raise ValueError
        _send(output, result)
        return 0
    except (BackupCryptoError, PrincipalError, RecoveryOpenError, WorkspacePathError, OSError, ValueError, RecursionError):
        try:
            _send(output, b"ERROR\n")
        except (BackupCryptoError, OSError, ValueError):
            pass
        return 1
    finally:
        key[:] = bytes(len(key))


def _run_rollback_set(paths: WorkspacePaths, source: BinaryIO, output: BinaryIO, *, verify: bool) -> int:
    key = bytearray()
    try:
        key.extend(_read_exact(source, 32))
        metadata = _read_metadata(source)
        version = metadata.get("version")
        pack_roots = None
        if not verify and type(version) is int and version in (2, 3):
            header = _fields(metadata, *_HEADER_FIELDS, "pack_roots")
            pack_roots = _decode_pack_roots(header["pack_roots"])
        else:
            header = _fields(metadata, *_HEADER_FIELDS)
            _version(header["version"])
        set_id = _text(header["set_id"])
        _require_set_id(set_id)
        schema = _positive_integer(header["schema_version"], CURRENT_SCHEMA_VERSION)
        if schema < 2:
            raise ValueError
        scope = _scope(header["scope"])
        installer = _installer(header["installer"])
        packs = _packs(header["packs"])
        if verify:
            if sys.platform != "darwin" or source.read(1) != b"":
                raise ValueError
            with paths.acquire_writer() as writer_lease:
                verify_published_rollback_set(
                    paths, bytes(key), writer_lease=writer_lease, set_id=set_id, expected_scope=scope,
                    verified_installer=installer, verified_workspace_schema=schema, verified_packs=packs,
                )
        else:
            _capture_workspace_rollback_set(
                paths, bytes(key), set_id=set_id, expected_scope=scope,
                verified_installer=installer, verified_workspace_schema=schema, verified_packs=packs,
                capture_stopped_spool=lambda: _stopped_spool(source, output),
                pack_roots=pack_roots,
                manifest_version=2 if version == 3 else 1,
            )
        _send(output, b"OK\n")
        return 0
    except (
        BackupCryptoError, PairedRollbackError, PrincipalError, WorkspacePathError, OSError, ValueError, RecursionError,
    ):
        try:
            _send(output, b"ERROR\n")
        except (BackupCryptoError, OSError, ValueError):
            pass
        return 1
    finally:
        key[:] = bytes(len(key))
