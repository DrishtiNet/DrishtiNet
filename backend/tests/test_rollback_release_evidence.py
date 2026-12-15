"""
[INPUT]: Uses disposable L20 release files, candidate-bound SBOMs, independently staged public roots and synthetic approval values.
[OUTPUT]: Checks SBOM binding during manifest authoring and exact installer selection from signed historical releases.
[POS]: Covers release authoring and the evidence reader used by native rollback.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from io import BytesIO, StringIO, TextIOWrapper
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

_REPO_ROOT = Path(__file__).resolve().parents[2]
with patch.object(sys, "path", [str(_REPO_ROOT), *sys.path]):
    from scripts.release import release_artifacts
    from scripts.release.manifest_signature import ManifestSignatureError, sign_manifest
    from scripts.release.release_manifest import ManifestError, generate_manifest


_INSTALLER_BYTES = b"fixture prior installer"
_APPROVAL = release_artifacts.ReleaseApproval(
    release_id="fixture-prior-release",
    version="1.2.3",
    workspace_schema=3,
    bundle_identifier="com.example.drishtinet",
    team_id="ABCDEFGHIJ",
)


class ReleaseManifestAuthoringTest(unittest.TestCase):
    def setUp(self):
        temporary = self.enterContext(tempfile.TemporaryDirectory(prefix="release-authoring-test-"))
        self.directory = Path(temporary).resolve()
        self.installer = self.directory / "prior.dmg"
        self.installer.write_bytes(_INSTALLER_BYTES)
        self.sbom = self.directory / "sbom.json"
        (self.directory / "notes.md").write_bytes(b"fixture release notes")
        self.arguments = [
            "generate", str(self.directory), "--release-id", _APPROVAL.release_id, "--version", _APPROVAL.version,
            "--workspace-schema", str(_APPROVAL.workspace_schema), "--team-id", _APPROVAL.team_id,
            "--bundle-id", _APPROVAL.bundle_identifier, "--min-macos", "14.2", "--source-revision", "fixture-revision",
            "--installer", self.installer.name, "--sbom", self.sbom.name, "--release-notes", "notes.md",
        ]

    def _cyclonedx(self, installer_bytes=_INSTALLER_BYTES):
        digest = hashlib.sha256(installer_bytes).hexdigest()
        return {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "version": 1,
            "metadata": {"component": {
                "type": "file", "name": "fixture installer", "bom-ref": f"urn:sha256:{digest}",
                "hashes": [{"alg": "SHA-256", "content": digest}],
            }},
            "components": [{"type": "file", "name": "fixture resource"}],
            "compositions": [{"aggregate": "incomplete"}],
        }

    def _generate(self):
        return subprocess.run(
            [sys.executable, "-B", str(_REPO_ROOT / "scripts/release/release_artifacts.py"), *self.arguments],
            capture_output=True, timeout=15, check=False,
        )

    def test_authors_manifest_from_exact_candidate_bound_sbom(self):
        self.sbom.write_text(json.dumps(self._cyclonedx()), encoding="utf-8")
        result = self._generate()
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        artifacts = {entry["role"]: entry for entry in json.loads(result.stdout)["artifacts"]}
        self.assertEqual(artifacts["installer"]["sha256"], hashlib.sha256(_INSTALLER_BYTES).hexdigest())
        self.assertEqual(artifacts["sbom"]["sha256"], hashlib.sha256(self.sbom.read_bytes()).hexdigest())

    def test_rejects_a_valid_sbom_for_another_installer(self):
        self.sbom.write_text(json.dumps(self._cyclonedx(b"a different fixture installer")), encoding="utf-8")
        result = self._generate()
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, b"")
        self.assertIn(b"exact installer SHA-256", result.stderr)

    def test_rejects_malformed_or_ambiguous_cyclonedx_records(self):
        missing_components = self._cyclonedx()
        del missing_components["components"]
        duplicate_hash = self._cyclonedx()
        hashes = duplicate_hash["metadata"]["component"]["hashes"]
        hashes.append(hashes[0].copy())
        invalid_bom_ref = self._cyclonedx()
        invalid_bom_ref["metadata"]["component"]["bom-ref"] = "another-artifact"
        valid = json.dumps(self._cyclonedx())
        for raw in (
            "{}", "invalid JSON", '{"bomFormat":"CycloneDX",' + valid[1:],
            json.dumps(missing_components), json.dumps(duplicate_hash), json.dumps(invalid_bom_ref),
        ):
            with self.subTest(raw=raw):
                self.sbom.write_text(raw, encoding="utf-8")
                result = self._generate()
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, b"")

    def test_rejects_a_same_size_sbom_replacement_after_hashing(self):
        raw = json.dumps(self._cyclonedx()).encode()
        self.sbom.write_bytes(raw)
        changed = raw.replace(b"fixture resource", b"changed resource")
        self.assertEqual(len(changed), len(raw))
        generate_manifest_bytes = release_artifacts.generate_manifest

        def generate_and_replace(*args, **kwargs):
            manifest = generate_manifest_bytes(*args, **kwargs)
            self.sbom.write_bytes(changed)
            return manifest

        stdout = BytesIO()
        stderr = StringIO()
        with (
            patch.object(sys, "argv", ["release_artifacts.py", *self.arguments]),
            patch.object(release_artifacts, "generate_manifest", side_effect=generate_and_replace),
            TextIOWrapper(stdout) as output,
            redirect_stdout(output),
            redirect_stderr(stderr),
        ):
            self.assertEqual(release_artifacts.main(), 1)
            output.flush()
            self.assertEqual(stdout.getvalue(), b"")
        self.assertIn("SBOM changed after hashing", stderr.getvalue())


class RollbackReleaseEvidenceTest(unittest.TestCase):
    def setUp(self):
        temporary = self.enterContext(tempfile.TemporaryDirectory(prefix="rollback-release-test-"))
        root = Path(temporary).resolve()
        self.directory = root / "release"
        self.directory.mkdir()
        self.trusted_root = root / "release-root.pub"
        self.installer = self.directory / "prior.dmg"
        self.installer.write_bytes(_INSTALLER_BYTES)
        (self.directory / "sbom.json").write_bytes(b"{}")
        (self.directory / "notes.md").write_bytes(b"fixture release notes")
        manifest_bytes = generate_manifest(
            self.directory,
            {"installer": self.installer.name, "sbom": "sbom.json", "release_notes": "notes.md"},
            release_id=_APPROVAL.release_id,
            version=_APPROVAL.version,
            workspace_schema=_APPROVAL.workspace_schema,
            bundle_identifier=_APPROVAL.bundle_identifier,
            team_id=_APPROVAL.team_id,
            min_macos="14.2",
            source_revision="fixture-revision",
        )
        manifest = json.loads(manifest_bytes)
        manifest["artifacts"].reverse()
        manifest_bytes = json.dumps(manifest).encode("utf-8")
        key = Ed25519PrivateKey.generate()
        (self.directory / "release-manifest.json").write_bytes(manifest_bytes)
        (self.directory / "release-manifest.sig").write_bytes(sign_manifest(manifest_bytes, key))
        self.trusted_root.write_bytes(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
        self.enterContext(patch.object(release_artifacts.platform, "system", return_value="Darwin"))
        self.enterContext(patch.object(release_artifacts.platform, "machine", return_value="arm64"))
        self.enterContext(patch.object(release_artifacts.platform, "mac_ver", return_value=("14.2", (), "arm64")))

    def test_returns_evidence_for_the_authenticated_installer_role(self):
        evidence = release_artifacts.verify_rollback_installer(
            self.directory, trusted_root=self.trusted_root, approval=_APPROVAL,
        )
        self.assertEqual(evidence, release_artifacts.RollbackInstallerEvidence(
            release_id=_APPROVAL.release_id,
            byte_count=len(_INSTALLER_BYTES),
            sha256=hashlib.sha256(_INSTALLER_BYTES).hexdigest(),
            workspace_schema=_APPROVAL.workspace_schema,
        ))

    def test_rejects_wrong_root(self):
        wrong_key = Ed25519PrivateKey.generate()
        self.trusted_root.write_bytes(wrong_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
        with self.assertRaises(ManifestSignatureError):
            release_artifacts.verify_rollback_installer(
                self.directory, trusted_root=self.trusted_root, approval=_APPROVAL,
            )

    def test_rejects_matching_root_inside_release_directory(self):
        bundled_root = self.directory / self.trusted_root.name
        bundled_root.write_bytes(self.trusted_root.read_bytes())
        with self.assertRaisesRegex(ManifestError, "provision the verification root separately"):
            release_artifacts.verify_rollback_installer(
                self.directory, trusted_root=bundled_root, approval=_APPROVAL,
            )

    def test_rejects_each_mismatched_approval_value(self):
        for approval in (
            replace(_APPROVAL, release_id="different-release"),
            replace(_APPROVAL, version="1.2.4"),
            replace(_APPROVAL, workspace_schema=4),
            replace(_APPROVAL, bundle_identifier="com.example.other"),
            replace(_APPROVAL, team_id="1234567890"),
        ):
            with self.subTest(approval=approval):
                with self.assertRaisesRegex(ManifestError, "does not match the approved values"):
                    release_artifacts.verify_rollback_installer(
                        self.directory, trusted_root=self.trusted_root, approval=approval,
                    )

    def test_rejects_same_size_installer_tampering(self):
        self.installer.write_bytes(b"x" * len(_INSTALLER_BYTES))
        with self.assertRaisesRegex(ManifestError, "SHA-256 does not match"):
            release_artifacts.verify_rollback_installer(
                self.directory, trusted_root=self.trusted_root, approval=_APPROVAL,
            )

    def test_rejects_authenticated_installer_role_with_a_non_disk_image_filename(self):
        manifest_path = self.directory / "release-manifest.json"
        manifest = json.loads(manifest_path.read_bytes())
        installer = next(entry for entry in manifest["artifacts"] if entry["role"] == "installer")
        installer["filename"] = "prior.zip"
        self.installer.rename(self.directory / installer["filename"])
        raw = json.dumps(manifest).encode("utf-8")
        key = Ed25519PrivateKey.generate()
        manifest_path.write_bytes(raw)
        (self.directory / "release-manifest.sig").write_bytes(sign_manifest(raw, key))
        self.trusted_root.write_bytes(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
        with self.assertRaisesRegex(ManifestError, "rollback installer must be a macOS disk image"):
            release_artifacts.verify_rollback_installer(
                self.directory, trusted_root=self.trusted_root, approval=_APPROVAL,
            )
