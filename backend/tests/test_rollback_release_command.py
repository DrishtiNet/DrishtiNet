"""
[INPUT]: Supplies disposable signed release files, an independent Ed25519 root, and V1 frames through the sidecar's inherited streams.
[OUTPUT]: Exercises the bounded installer receipt, trust failures, and strict framing.
[POS]: Covers the private installer verification boundary with synthetic Apple Silicon platform values.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
import hashlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from app.local_runtime import sidecar

_MODE = "--verify-rollback-installer"
_INSTALLER = b"fixture rollback installer"
_APPROVAL = {
    "release_id": "fixture-prior-release",
    "version": "1.2.3",
    "workspace_schema": 3,
    "bundle_identifier": "com.example.drishtinet",
    "team_id": "ABCDEFGHIJ",
}


def _frame(payload: bytes) -> bytes:
    return len(payload).to_bytes(4, "big") + payload


@unittest.skipUnless(os.name == "posix", "L20 reads through POSIX directory descriptors")
class RollbackReleaseCommandTest(unittest.TestCase):
    def setUp(self):
        repo_root = Path(__file__).resolve().parents[2]
        self.enterContext(patch.object(sys, "path", [str(repo_root), *sys.path]))
        from scripts.release import release_artifacts
        from scripts.release.manifest_signature import sign_manifest
        from scripts.release.release_manifest import generate_manifest

        temporary = self.enterContext(tempfile.TemporaryDirectory(prefix="rollback-release-command-"))
        root = Path(temporary).resolve()
        self.release = root / "release"
        self.release.mkdir()
        self.trusted_root = root / "release-root.pub"
        files = {"installer": "prior.dmg", "sbom": "sbom.json", "release_notes": "notes.md"}
        (self.release / files["installer"]).write_bytes(_INSTALLER)
        (self.release / files["sbom"]).write_bytes(b"{}")
        (self.release / files["release_notes"]).write_bytes(b"fixture release notes")
        manifest = generate_manifest(
            self.release, files, **_APPROVAL, min_macos="14.2", source_revision="fixture-revision",
        )
        key = Ed25519PrivateKey.generate()
        (self.release / "release-manifest.json").write_bytes(manifest)
        (self.release / "release-manifest.sig").write_bytes(sign_manifest(manifest, key))
        self.trusted_root.write_bytes(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
        self.request = dict(
            version=1, release_directory=str(self.release), trusted_root=str(self.trusted_root), approval=_APPROVAL,
        )
        self.enterContext(patch.object(release_artifacts.platform, "system", return_value="Darwin"))
        self.enterContext(patch.object(release_artifacts.platform, "machine", return_value="arm64"))
        self.enterContext(patch.object(release_artifacts.platform, "mac_ver", return_value=("14.2", (), "arm64")))
        self.enterContext(patch.dict(os.environ, APP_ENV="desktop-release", DRISHTI_SUPERVISOR_PID=str(os.getppid())))
        os.environ.pop("DRISHTI_DESKTOP_DATA_ROOT", None)

    def exchange(self, data: bytes, *, status: int = 1) -> bytes:
        output = io.BytesIO()
        errors = io.StringIO()
        with patch.multiple(
            sys, platform="darwin", argv=["drishtinet-engine", _MODE], stdin=SimpleNamespace(buffer=io.BytesIO(data)),
            stdout=SimpleNamespace(buffer=output), stderr=errors,
        ):
            self.assertEqual(sidecar.main(), status)
        self.assertEqual(errors.getvalue(), "")
        return output.getvalue()

    def test_returns_only_the_verified_installer_receipt(self):
        reply = self.exchange(_frame(json.dumps(self.request).encode()), status=0)
        length = int.from_bytes(reply[:4], "big")
        self.assertEqual(length, len(reply[4:]))
        self.assertTrue(1 <= length <= 16_384)
        self.assertEqual(json.loads(reply[4:]), {
            "release_id": _APPROVAL["release_id"],
            "byte_count": len(_INSTALLER),
            "sha256": hashlib.sha256(_INSTALLER).hexdigest(),
            "workspace_schema": _APPROVAL["workspace_schema"],
        })

    def test_v2_frames_code_identity_from_the_selected_media(self):
        from scripts.release.rollback_bundle_identity import RollbackBundleIdentity
        from app.local_runtime.paired_rollback import release_command

        identity = RollbackBundleIdentity(_APPROVAL["release_id"], len(_INSTALLER),
                                          hashlib.sha256(_INSTALLER).hexdigest(), "arm64", "b" * 40, "sha256")
        request = self.request | {"version": 2, "installer": "prior.dmg"}
        with patch.object(release_command, "verify_rollback_bundle_identity", return_value=identity) as verifier:
            reply = self.exchange(_frame(json.dumps(request).encode()), status=0)
        self.assertEqual(verifier.call_args.kwargs["installer"], "prior.dmg")
        self.assertEqual(int.from_bytes(reply[:4], "big"), len(reply) - 4)
        self.assertEqual(json.loads(reply[4:])["cdhash"], identity.cdhash)
        self.assertEqual(self.exchange(_frame(json.dumps(self.request | {"version": 2}).encode())), b"ERROR\n")

    def test_rejects_matching_root_inside_release_directory(self):
        bundled = self.release / "bundled.pub"
        bundled.write_bytes(self.trusted_root.read_bytes())
        payload = json.dumps(self.request | {"trusted_root": str(bundled)}).encode()
        self.assertEqual(self.exchange(_frame(payload)), b"ERROR\n")

    def test_rejects_untrusted_root(self):
        wrong_key = Ed25519PrivateKey.generate()
        self.trusted_root.write_bytes(wrong_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
        self.assertEqual(self.exchange(_frame(json.dumps(self.request).encode())), b"ERROR\n")

    def test_requires_eof_after_the_request(self):
        self.assertEqual(self.exchange(_frame(json.dumps(self.request).encode()) + b"\n"), b"ERROR\n")

    def test_rejects_malformed_requests(self):
        raw = json.dumps(self.request).encode()
        malformed = {
            "truncated length": b"\x00\x01",
            "too large": (16_385).to_bytes(4, "big"),
            "truncated payload": _frame(raw)[:-1],
            "malformed UTF-8": _frame(b"\xff"),
            "malformed JSON": _frame(b"{"),
            "duplicate key": _frame(b'{"version":1,' + raw[1:]),
            "extra field": _frame(json.dumps(self.request | {"manifest": "other.json"}).encode()),
            "unknown approval field": _frame(json.dumps(self.request | {"approval": _APPROVAL | {"other": 1}}).encode()),
            "missing approval field": _frame(json.dumps(self.request | {"approval": {}}).encode()),
            "unsupported version": _frame(json.dumps(self.request | {"version": 2}).encode()),
            "boolean schema": _frame(json.dumps(
                self.request | {"approval": _APPROVAL | {"workspace_schema": True}},
            ).encode()),
            "relative path": _frame(json.dumps(self.request | {"trusted_root": "release-root.pub"}).encode()),
        }
        for case, data in malformed.items():
            with self.subTest(case=case):
                self.assertEqual(self.exchange(data), b"ERROR\n")

    def test_requires_the_expected_parent(self):
        with patch.dict(os.environ, DRISHTI_SUPERVISOR_PID="0"):
            self.assertEqual(self.exchange(_frame(json.dumps(self.request).encode())), b"ERROR\n")
