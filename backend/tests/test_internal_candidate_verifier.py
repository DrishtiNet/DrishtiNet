"""Check the internal macOS candidate verifier with disposable local files.

[INPUT]: Synthetic app and installer bytes with exact builder checksums and redacted observation records.
[OUTPUT]: Checks historical smoke and explicit installed lifecycle evidence, blocked states and mismatched artifacts.
[POS]: Exercises operator-side evidence binding before a separate installed-app qualification.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

_ROOT = Path(__file__).resolve().parents[2]
_VERIFY = _ROOT / "scripts/qualification/verify-v10-candidate.py"
_INVENTORY = _ROOT / "scripts/release/inventory_macos_bundle.py"


class InternalCandidateVerifierTests(unittest.TestCase):
    def setUp(self):
        directory = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.app = directory / "DrishtiNet.app"
        contents = self.app / "Contents"
        contents.mkdir(parents=True)
        (contents / "Info.plist").write_bytes(b"disposable app metadata")
        self.dmg = directory / "DrishtiNet_0.1.0_aarch64.internal-ad-hoc.dmg"
        self.dmg.write_bytes(b"disposable installer bytes")
        self.digest = sha256(self.dmg.read_bytes()).hexdigest()
        tar_bytes = subprocess.check_output(
            ["/usr/bin/tar", "-cf", "-", self.app.name], cwd=directory, env={**os.environ, "COPYFILE_DISABLE": "1"},
        )
        self.tar_digest = sha256(tar_bytes).hexdigest()
        (directory / "SHA256.txt").write_text(
            f"{self.tar_digest}  {self.app.name} (tar stream)\n{self.digest}  {self.dmg.name}\n", encoding="ascii",
        )
        inventory = subprocess.check_output(
            [sys.executable, "-B", str(_INVENTORY), str(self.app), "--artifact-sha256", self.digest],
        )
        (directory / "BUNDLE-INVENTORY.json").write_bytes(inventory)

    def record(self, schema):
        readiness = "schema_v10_readiness" if schema == 10 else "schema_readiness"
        return {
            "schema_version": 1, "candidate_sha256": self.digest, "target_os": "macos-27.2.1-26C00",
            "checks": {
                readiness: {"outcome": "pass", "evidence_ids": ["ReadyCase01"],
                            "observations": {"authenticated_ready": True, "workspace_schema": schema}},
                "installed_launch": {"outcome": "pass", "evidence_ids": ["LaunchCase01"],
                                     "observations": {"installed_app_matches_inventory": True, "workspace_ready": True}},
                "reopen": {"outcome": "pass", "evidence_ids": ["ReopenCase01"],
                           "observations": {"replacement_processes": True, "same_workspace": True,
                                            "workspace_ready": True, "workspace_schema": schema}},
            },
        }

    def verify(self, record, *options):
        result = subprocess.run(
            [sys.executable, "-B", str(_VERIFY), "--app", str(self.app), "--dmg", str(self.dmg), *options],
            input=json.dumps(record).encode(), capture_output=True, timeout=12, check=False,
        )
        self.assertTrue(result.stdout, result.stderr.decode())
        return result.returncode, json.loads(result.stdout)

    def test_accepts_current_and_historical_schema_with_distinct_output(self):
        status, modern = self.verify(self.record(22), "--workspace-schema", "22")
        self.assertEqual(status, 0)
        self.assertEqual(modern["scope"], "internal_macos")
        self.assertEqual(modern["workspace_schema"], 22)
        self.assertEqual(modern["decision"], "eligible_for_maintainer_review")
        self.assertEqual(modern["candidate_sha256"], self.digest)
        self.assertEqual(modern["app_tar_sha256"], self.tar_digest)

        status, historical = self.verify(self.record(10))
        self.assertEqual(status, 0)
        self.assertEqual(historical["scope"], "internal_macos_v10")
        self.assertNotIn("workspace_schema", historical)
        self.assertEqual(historical["outcomes"]["schema_v10_readiness"], "pass")

    def test_rejects_wrong_schema_and_preserves_missing_installed_evidence(self):
        record = self.record(22)
        status, mismatch = self.verify(record, "--workspace-schema", "23")
        self.assertEqual(status, 2)
        self.assertIn("schema_readiness pass requires every documented observation", mismatch["error"])

        record["checks"]["installed_launch"] = {"outcome": "not_run", "observations": {}, "evidence_ids": []}
        status, blocked = self.verify(record, "--workspace-schema", "22")
        self.assertEqual(status, 1)
        self.assertEqual(blocked["outcomes"]["installed_launch"], "not_run")
        self.assertEqual(blocked["decision"], "blocked")

        self.dmg.write_bytes(b"changed installer bytes")
        status, changed = self.verify(self.record(22), "--workspace-schema", "22")
        self.assertEqual(status, 2)
        self.assertIn("DMG SHA-256 does not match", changed["error"])

    def lifecycle_record(self):
        record = self.record(22)
        checks = record["checks"]
        checks["installed_launch"]["observations"].update(
            isolated_workspace=True, account_free=True, off_host_network_denied=True,
        )
        checks["reopen"]["observations"]["saved_forecast_retained"] = True
        for name, observations in {
            "csv_import": ("cancel_left_state_unchanged", "fixture_forecast_saved"),
            "report_export": ("cancel_wrote_nothing", "offline_report_matches_forecast", "raw_inputs_omitted"),
            "recovery": ("separate_copy_matches_backup", "live_workspace_retained", "denial_published_nothing"),
            "shutdown": ("owned_processes_exited", "engine_listener_closed", "activation_socket_closed"),
        }.items():
            checks[name] = {"outcome": "pass", "observations": dict.fromkeys(observations, True), "evidence_ids": [name]}
        return record

    def test_installed_lifecycle_cannot_be_confused_with_three_check_smoke(self):
        options = ("--installed-lifecycle", "--workspace-schema", "22")
        record = self.lifecycle_record()
        status, result = self.verify(record, *options)
        self.assertEqual(status, 0)
        self.assertEqual(result["scope"], "internal_macos_installed_lifecycle")
        self.assertEqual(result["workspace_schema"], 22)
        self.assertEqual(result["candidate_sha256"], self.digest)
        self.assertEqual(result["outcomes"], dict.fromkeys(record["checks"], "pass"))
        self.assertEqual(self.verify(record, "--workspace-schema", "22")[0], 2)
        self.assertEqual(self.verify(record, "--installed-lifecycle")[0], 2)
        self.assertEqual(self.verify(self.record(22), *options)[0], 2)

    def test_installed_lifecycle_needs_observations_and_specific_evidence(self):
        options = ("--installed-lifecycle", "--workspace-schema", "22")
        for name in ("csv_import", "report_export", "recovery", "shutdown"):
            with self.subTest(name=name):
                record = self.lifecycle_record()
                check = record["checks"][name]
                check["outcome"] = "not_run"
                check["observations"] = {}
                check["evidence_ids"] = []
                status, blocked = self.verify(record, *options)
                self.assertEqual(status, 1)
                self.assertEqual(blocked["decision"], "blocked")
                check["outcome"] = "pass"
                check["evidence_ids"] = [name]
                self.assertEqual(self.verify(record, *options)[0], 2)

        record = self.lifecycle_record()
        record["checks"]["recovery"]["evidence_ids"] = ["shutdown"]
        self.assertEqual(self.verify(record, *options)[0], 2)
        record = self.lifecycle_record()
        record["checks"]["installed_launch"]["observations"]["isolated_workspace"] = False
        self.assertEqual(self.verify(record, *options)[0], 2)
