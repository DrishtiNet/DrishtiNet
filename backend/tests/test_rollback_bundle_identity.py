"""
[INPUT]: Uses disposable release media, Apple tool transcripts, and two native ad-hoc signed fixtures.
[OUTPUT]: Exercises exact DMG binding, arm64 signature selection, rejection and detach paths.
[POS]: Separates local code identity fixtures from release qualification with a real Developer ID.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

import hashlib
import platform
import plistlib
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

with patch.object(sys, "path", [str(Path(__file__).resolve().parents[2]), *sys.path]):
    from scripts.release import rollback_bundle_identity as binding
    from scripts.release.manifest_signature import sign_manifest
    from scripts.release.release_manifest import ManifestError, generate_manifest

APPROVAL = binding.ReleaseApproval("prior", "1.2.3", 3, "com.example.drishtinet", "ABCDEFGHIJ")
FORMAT = b"Format=app bundle with Mach-O thin (arm64)\n"
HASH = b"Hash type=sha256 size=32\nCDHash=" + b"a" * 40 + b"\n"


class RollbackBundleIdentityTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.media = self.root / "release"
        self.media.mkdir()
        self.image = self.media / "prior.dmg"
        self.key = Ed25519PrivateKey.generate()
        self.trust = self.root / "root.pub"
        self.trust.write_bytes(self.key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
        (self.media / "notes").write_bytes(b"notes")
        (self.media / "sbom").write_bytes(b"{}")

    def sign_release(self):
        raw = generate_manifest(
            self.media, dict(installer=self.image.name, release_notes="notes", sbom="sbom"),
            release_id=APPROVAL.release_id, version=APPROVAL.version, workspace_schema=3,
            team_id=APPROVAL.team_id, bundle_identifier=APPROVAL.bundle_identifier,
            source_revision="fixture", min_macos="11",
        )
        (self.media / "release-manifest.json").write_bytes(raw)
        (self.media / "release-manifest.sig").write_bytes(sign_manifest(raw, self.key))

    def bind(self):
        return binding.verify_rollback_bundle_identity(
            self.media, installer=self.image.name, trusted_root=self.trust, approval=APPROVAL,
        )

    def test_substitution_after_authentication_fails_before_attach(self):
        self.image.write_bytes(b"original")
        self.sign_release()
        verify = binding.verify_rollback_installer

        def substitute(*args, **kwargs):
            receipt = verify(*args, **kwargs)
            self.image.write_bytes(b"replaced")
            return receipt

        with patch.object(platform, "system", return_value="Darwin"), patch.object(
            platform, "machine", return_value="arm64"
        ), patch.object(platform, "mac_ver", return_value=("14", (), "")), patch.object(
            binding, "verify_rollback_installer", side_effect=substitute
        ), patch.object(binding, "_mounted") as attach:
            with self.assertRaisesRegex(ManifestError, "fingerprint mismatch"):
                self.bind()
            attach.assert_not_called()

    def test_rejects_missing_ambiguous_and_unsupported_display(self):
        for display in (HASH, FORMAT * 2 + HASH, FORMAT.replace(b"arm64", b"x86_64") + HASH,
                        FORMAT + HASH * 2, FORMAT + HASH.replace(b"sha256", b"sha1"),
                        FORMAT + HASH.replace(b"a" * 40, b"a" * 39)):
            with self.subTest(display=display), patch.object(binding, "_run", return_value=display):
                with self.assertRaises(ManifestError):
                    binding._arm64_cdhash(self.root / "DrishtiNet.app")

    def test_rejects_ambiguous_app_and_escaping_symlink(self):
        app = self.root / "DrishtiNet.app"
        app.mkdir()
        extra = self.root / "Copy.app"
        extra.mkdir()
        with self.assertRaises(ManifestError):
            binding._app(self.root)
        extra.rmdir()
        (app / "Contents").symlink_to(self.root)
        with self.assertRaises(ManifestError):
            binding._app(self.root)

    def test_volume_rejection_detaches_and_removes_private_image(self):
        self.image.write_bytes(b"original")
        evidence = binding.RollbackInstallerEvidence("prior", 8, hashlib.sha256(b"original").hexdigest(), 3)
        attached = []

        def run(tool, action, *args):
            if action == "attach":
                private = args[-1]
                attached.append(private)
                self.assertNotEqual(private, self.image)
                self.assertEqual(private.read_bytes(), b"original")
                for option in ("-readonly", "-noautoopen", "-nobrowse"):
                    self.assertIn(option, args)
                return plistlib.dumps({"system-entities": [{"dev-entry": "/dev/disk123"}]})
            self.assertEqual((action, args), ("detach", ("/dev/disk123",)))
            return b""

        with patch.object(binding, "verify_rollback_installer", return_value=evidence), patch.object(
            binding, "_run", side_effect=run
        ) as calls, self.assertRaisesRegex(ManifestError, "owned mountpoint"):
            self.bind()
        self.assertEqual(calls.call_count, 2)
        self.assertFalse(attached[0].parent.exists())

    @unittest.skipUnless(platform.system() == "Darwin" and platform.machine() == "arm64", "native arm64 fixture")
    def test_distinct_signed_builds_with_one_approval(self):
        stage = self.root / "stage"
        app = stage / "DrishtiNet.app"
        macos = app / "Contents" / "MacOS"
        macos.mkdir(parents=True)
        (app / "Contents" / "Info.plist").write_bytes(plistlib.dumps({
            "CFBundleIdentifier": APPROVAL.bundle_identifier, "CFBundleShortVersionString": APPROVAL.version,
            "CFBundlePackageType": "APPL", "CFBundleExecutable": "fixture", "CFBundleVersion": "1",
        }))
        native_run = binding._run

        def fixture_requirement(*args, **kwargs):
            if "-R" in args:
                self.assertIn(APPROVAL.team_id, args[args.index("-R") + 1])
                return native_run(*args[:args.index("-R")], args[-1])
            return native_run(*args, **kwargs)

        results = []
        for exit_status in (0, 1):
            subprocess.run(
                ["/usr/bin/xcrun", "clang", "-arch", "arm64", "-x", "c", "-", "-o", macos / "fixture"],
                input=f"int main(void) {{ return {exit_status}; }}".encode(), check=True,
            )
            subprocess.run(["/usr/bin/codesign", "--force", "--sign", "-", app], check=True)
            subprocess.run(["/usr/bin/hdiutil", "create", "-ov", "-fs", "HFS+", "-srcfolder",
                            stage, "-format", "UDZO", self.image], check=True)
            self.sign_release()
            with self.assertRaises(ManifestError):
                self.bind()  # Ad-hoc code cannot satisfy the production Developer ID requirement.
            with patch.object(binding, "_run", side_effect=fixture_requirement):
                result = self.bind()
            self.assertEqual(result.sha256, hashlib.sha256(self.image.read_bytes()).hexdigest())
            self.assertEqual((result.architecture, result.hash_algorithm), ("arm64", "sha256"))
            def compare_live_app(cdhash):
                return subprocess.run(
                    ["/usr/bin/codesign", "--verify", "--strict", "--architecture", "arm64", "-R",
                     f'=cdhash H"{cdhash}"', app], capture_output=True,
                ).returncode
            self.assertEqual(compare_live_app(result.cdhash), 0)
            if results:
                self.assertNotEqual(compare_live_app(results[0].cdhash), 0)
            results.append(result)
        self.assertNotEqual(results[0].cdhash, results[1].cdhash)
