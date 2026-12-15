"""
[INPUT]: Drives three capture protocol versions and V1 reverification with disposable workspaces and private pipes.
[OUTPUT]: Exercises the leased handshake, exact publication, strict pack root framing, and lost-result reverification.
[POS]: Tests the private helper protocol against the macOS publication and verification APIs.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
import io
import json
import sys
import tempfile
import unittest
from dataclasses import asdict
from pathlib import Path
from uuid import uuid4

from app.local_runtime.paired_rollback.command import run_capture, run_verify
from app.local_runtime.paired_rollback.manifest import MAX_PAIRED_MANIFEST_BYTES, PairedInstaller
from app.local_runtime.paired_rollback.manifest_crypto import open_paired_manifest
from app.local_runtime.paired_rollback.publication import verify_published_rollback_set
from app.local_runtime.paths import WorkspacePathError, WorkspacePaths
from app.local_runtime.workspace import open_workspace
from intel_pack_fixtures import SYNTHETIC_KEY_ID, SYNTHETIC_PUBLIC_KEY

_KEY = bytes(range(32))
_INSTALLER = PairedInstaller("fixture-release", 512, "a" * 64)
_EMPTY = b"\x01\x00\x00DONE"


def _header(raw):
    return _KEY + len(raw).to_bytes(4, "big") + raw


def _entry(session, sequence, payload):
    return session.encode("ascii") + sequence.to_bytes(8, "big") + len(payload).to_bytes(4, "big") + payload


@unittest.skipUnless(sys.platform == "darwin", "requires macOS exclusive rename")
class PairedRollbackCommandTest(unittest.TestCase):
    def setUp(self):
        temporary = self.enterContext(tempfile.TemporaryDirectory(prefix="paired-command-"))
        self.paths = WorkspacePaths.from_root(Path(temporary).resolve() / "primary")
        with open_workspace(self.paths.root) as workspace:
            self.scope = workspace.principal
            self.schema = workspace.schema_version
        self.set_id = str(uuid4())
        self.metadata = dict(
            version=1, set_id=self.set_id, scope=asdict(self.scope), schema_version=self.schema,
            installer=asdict(_INSTALLER), packs=[],
        )
        self.header = _header(json.dumps(self.metadata).encode())
        self.original = self.paths.database.read_bytes()
        self.destination = self.paths.root / "rollback-sets" / self.set_id

    def exchange(self, data, *, success=False, ready=True):
        output = io.BytesIO()
        source = io.BytesIO(data)
        self.assertEqual(run_capture(self.paths, source, output), 0 if success else 1)
        self.assertEqual(output.getvalue(), (b"READY\n" if ready else b"") + (b"OK\n" if success else b"ERROR\n"))
        self.assertEqual(self.paths.database.read_bytes(), self.original)
        self.assertEqual(self.destination.exists(), success)
        return source.tell()

    def verify(self, data, *, success=False):
        output = io.BytesIO()
        self.assertEqual(run_verify(self.paths, io.BytesIO(data), output), 0 if success else 1)
        self.assertEqual(output.getvalue(), b"OK\n" if success else b"ERROR\n")
        self.assertEqual(self.paths.database.read_bytes(), self.original)

    def test_contention_does_not_request_or_consume_spool(self):
        with self.paths.acquire_writer():
            consumed = self.exchange(self.header + _EMPTY, ready=False)
        self.assertEqual(consumed, len(self.header))

    def test_only_present_empty_spool_can_publish(self):
        self.exchange(self.header + b"\x00DONE")
        self.exchange(self.header + _EMPTY, success=True)
        self.assertEqual(list((self.destination / "spool").iterdir()), [])

    def test_ordered_pending_bytes_preserved(self):
        session = str(uuid4())
        spool = self.paths.root / f"telemetry-spool-{self.scope.installation_id}"
        spool.mkdir(mode=0o700)
        name = f"{session.encode().hex()}.1.json"
        payload = json.dumps(dict(version=1, session_id=session, records=[
            dict(seq=1, kind="start", observed_at_ms=501),
        ]), indent=2).encode() + b"\n"
        (spool / name).write_bytes(payload)
        frame = b"\x01\x00\x01" + _entry(session, 1, (spool / name).read_bytes()) + b"DONE"
        self.exchange(self.header + frame, success=True)
        self.verify(self.header, success=True)
        self.assertEqual((self.destination / "spool" / name).read_bytes(), payload)
        self.assertEqual((spool / name).read_bytes(), payload)

    def test_invalid_header_fails_before_ready(self):
        raw = json.dumps(self.metadata).encode()
        for header in (
            _KEY[:-1], _KEY + (MAX_PAIRED_MANIFEST_BYTES + 1).to_bytes(4, "big"),
            _header(raw)[:-1], _header(raw[:-1] + b', "version":1}'),
            _header(json.dumps(self.metadata | dict(packs=[{}])).encode()),
            _header(json.dumps(self.metadata | dict(set_id="invalid")).encode()),
        ):
            with self.subTest(length=len(header)):
                self.exchange(header, ready=False)

    def test_v2_captures_absent_packs_and_reverifies_with_v1(self):
        metadata = self.metadata | dict(version=2, pack_roots={SYNTHETIC_KEY_ID: SYNTHETIC_PUBLIC_KEY.hex()})
        header = _header(json.dumps(metadata).encode())
        with self.paths.acquire_writer():
            self.assertEqual(self.exchange(header + _EMPTY, ready=False), len(header))
        self.exchange(header + _EMPTY, success=True)
        self.verify(self.header, success=True)
        self.verify(header)
        raw = open_paired_manifest((self.destination / "manifest.sealed").read_bytes(), _KEY)
        self.assertEqual(json.loads(raw)["version"], 1)

    def test_v3_authenticates_absent_pack_history_and_reverifies_with_original_uuid(self):
        metadata = self.metadata | dict(version=3, pack_roots={})
        header = _header(json.dumps(metadata).encode())
        self.exchange(header + _EMPTY, success=True)
        raw = open_paired_manifest((self.destination / "manifest.sealed").read_bytes(), _KEY)
        manifest = json.loads(raw)
        self.assertEqual(manifest["version"], 2)
        self.assertIsNone(manifest["pack_highest_revision"])
        self.verify(self.header, success=True)
        self.verify(header)

    def test_v2_requires_exact_fields_and_bounded_pack_roots(self):
        metadata = self.metadata | dict(version=2)
        raw = json.dumps(metadata).encode()
        for fields in (
            {},
            dict(pack_roots={}, unknown=True),
            dict(pack_roots=None),
            dict(pack_roots=[]),
            dict(pack_roots={f"key-{index}": "a" * 64 for index in range(17)}),
            dict(pack_roots={"-invalid": "a" * 64}),
            dict(pack_roots={"x" * 129: "a" * 64}),
            dict(pack_roots={"key": "a" * 63}),
            dict(pack_roots={"key": "A" * 64}),
            dict(pack_roots={"key": 32}),
            dict(version=2.0, pack_roots={}),
            dict(version=3.0, pack_roots={}),
            dict(version=4, pack_roots={}),
            dict(version=1, pack_roots={}),
        ):
            with self.subTest(fields=fields.keys()):
                header = _header(json.dumps(metadata | fields).encode())
                self.assertEqual(self.exchange(header + _EMPTY, ready=False), len(header))
        root = json.dumps("a" * 64).encode()
        header = _header(raw[:-1] + b', "pack_roots":{"key":' + root + b',"key":' + root + b"}}")
        self.assertEqual(self.exchange(header + _EMPTY, ready=False), len(header))

    def test_rejects_interruption_duplicates_out_of_order_and_oversize(self):
        session = str(uuid4())
        first = _entry(session, 1, b"{}")
        second = _entry(session, 2, b"{}")
        for frame in (
            b"", b"\x02", b"\x01\x01\x01", _EMPTY[:-1], _EMPTY + b"x",
            b"\x01\x00\x01" + first[:-1], b"\x01\x00\x01" + first + b"DONE",
            b"\x01\x00\x01" + first[:-6] + (8193).to_bytes(4, "big"),
            b"\x01\x00\x02" + first + first + b"DONE",
            b"\x01\x00\x02" + second + first + b"DONE",
        ):
            with self.subTest(length=len(frame)):
                self.exchange(self.header + frame)

    def test_ready_under_lease_and_lost_result_reverified_by_original_id(self):
        case = self

        class LostResult(io.BytesIO):
            def write(self, frame):
                if bytes(frame) == b"READY\n":
                    with case.assertRaises(WorkspacePathError) as error, case.paths.acquire_writer():
                        case.fail("ready without writer exclusion")
                    case.assertEqual(error.exception.code, "workspace_in_use")
                    return super().write(frame)
                raise BrokenPipeError

        output = LostResult()
        self.assertEqual(run_capture(self.paths, io.BytesIO(self.header + _EMPTY), output), 1)
        self.assertEqual(output.getvalue(), b"READY\n")
        manifest = self.destination / "manifest.sealed"
        original_manifest = manifest.read_bytes()
        self.verify(self.header, success=True)
        self.assertEqual(manifest.read_bytes(), original_manifest)
        with self.paths.acquire_writer() as lease:
            verified = verify_published_rollback_set(
                self.paths, _KEY, writer_lease=lease, set_id=self.set_id, expected_scope=self.scope,
                verified_installer=_INSTALLER, verified_workspace_schema=self.schema, verified_packs=(),
            )
        self.assertEqual(verified.set_id, self.set_id)
        self.assertEqual(self.paths.database.read_bytes(), self.original)

    def test_verify_rejects_different_set_id_without_publishing(self):
        self.exchange(self.header + _EMPTY, success=True)
        different_id = str(uuid4())
        self.verify(_header(json.dumps(self.metadata | dict(set_id=different_id)).encode()))
        self.assertEqual(list(self.destination.parent.iterdir()), [self.destination])

    def test_verify_rejects_writer_contention(self):
        self.exchange(self.header + _EMPTY, success=True)
        with self.paths.acquire_writer():
            self.verify(self.header)
        self.verify(self.header, success=True)

    def test_verify_rejects_tampered_archive_without_replacing_it(self):
        self.exchange(self.header + _EMPTY, success=True)
        archive = self.destination / "archive.dnbackup"
        data = archive.read_bytes()
        tampered = data[:-1] + bytes([data[-1] ^ 1])
        archive.write_bytes(tampered)
        self.verify(self.header)
        self.assertEqual(archive.read_bytes(), tampered)

    def test_verify_rejects_mismatched_identity(self):
        self.exchange(self.header + _EMPTY, success=True)
        for fields in (
            dict(scope=asdict(self.scope) | dict(installation_id=str(uuid4()))),
            dict(installer=asdict(_INSTALLER) | dict(sha256="b" * 64)),
            dict(schema_version=2 if self.schema != 2 else 3),
        ):
            with self.subTest(fields=fields.keys()):
                self.verify(_header(json.dumps(self.metadata | fields).encode()))
        self.verify(self.header, success=True)

    def test_verify_requires_eof_after_header(self):
        self.exchange(self.header + _EMPTY, success=True)
        self.verify(self.header + _EMPTY)
        self.verify(self.header, success=True)
