"""
[INPUT]: Uses the L21 pilot gate, scope, and feedback validators with synthetic records.
[OUTPUT]: Verifies digest-bound approvals, scope restrictions, and redacted feedback validation, including direct CLI invocation.
[POS]: Exercises the offline L21 record contracts in the backend unittest suite.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

_REPO_ROOT = Path(__file__).resolve().parents[2]
with patch.object(sys, "path", [str(_REPO_ROOT), *sys.path]):
    from scripts.pilot import feedback_record, pilot_feedback_scope, pilot_gate, pilot_scope


_CANDIDATE_SHA256 = "ab" * 32


class PilotGateTest(unittest.TestCase):
    def setUp(self):
        self.record = {"schema_version": 1, "candidate_sha256": _CANDIDATE_SHA256}
        for gate in (
            "l20_release",
            "authorized_devices",
            "capacity_and_limitations",
            "support_ready",
            "manual_feedback_ready",
        ):
            self.record[gate] = {
                "candidate_sha256": _CANDIDATE_SHA256,
                "status": "approved",
                "evidence_ref": f"fixture-{gate}",
            }

    def test_all_gates_approved_for_exact_candidate_digest(self):
        self.record["l20_release"]["candidate_sha256"] = _CANDIDATE_SHA256.upper()
        self.assertEqual(
            pilot_gate.evaluate_pilot_gate(self.record),
            {"decision": "eligible_for_private_beta_review", "reason_codes": []},
        )

    def test_pending_gate_blocks_review(self):
        self.record["support_ready"]["status"] = "pending"
        self.assertEqual(
            pilot_gate.evaluate_pilot_gate(self.record),
            {"decision": "blocked", "reason_codes": ["support_ready.pending"]},
        )

    def test_approval_for_different_candidate_blocks_review(self):
        self.record["manual_feedback_ready"]["candidate_sha256"] = _CANDIDATE_SHA256[:-1] + "c"
        self.assertEqual(
            pilot_gate.evaluate_pilot_gate(self.record),
            {"decision": "blocked", "reason_codes": ["manual_feedback_ready.candidate_mismatch"]},
        )


class PilotScopeTest(unittest.TestCase):
    def test_rejects_duplicate_or_unauthorized_scope_entries(self):
        authorized_device = {
            "device_ref": "fixture-device-1",
            "authorization_ref": "fixture-authorization-1",
            "allowed_workflows": ["fixture_import"],
        }
        cases = (
            ("duplicate device_ref", [authorized_device, authorized_device]),
            (
                "duplicate allowed_workflows entry",
                [{**authorized_device, "allowed_workflows": ["fixture_import", "fixture_import"]}],
            ),
            (
                "unknown allowed_workflows entry",
                [{**authorized_device, "allowed_workflows": ["automatic_upload"]}],
            ),
            (
                "each device requires device_ref, authorization_ref, and allowed_workflows",
                [{"device_ref": "fixture-device-1", "allowed_workflows": ["fixture_import"]}],
            ),
        )
        for message, devices in cases:
            with self.subTest(message=message):
                record = {
                    "schema_version": 1,
                    "pilot_id": "fixture-pilot",
                    "candidate_sha256": _CANDIDATE_SHA256,
                    "devices": devices,
                }
                with self.assertRaises(pilot_scope.ScopeError) as error:
                    pilot_scope.validate_scope(json.dumps(record).encode("utf-8"))
                self.assertEqual(str(error.exception), message)


class PilotFeedbackTest(unittest.TestCase):
    def setUp(self):
        self.record = {
            "schema_version": 1,
            "pilot_ref": "00000000-0000-4000-8000-000000000001",
            "candidate_sha256": _CANDIDATE_SHA256,
            "device_ref": "00000000-0000-4000-8000-000000000002",
            "case_ref": "00000000-0000-4000-8000-000000000003",
            "affected_workflow": "report_export",
            "outcome": "fail",
            "evidence_refs": ["00000000-0000-4000-8000-000000000004"],
        }
        self.scope = {
            "schema_version": 1,
            "pilot_id": self.record["pilot_ref"],
            "candidate_sha256": _CANDIDATE_SHA256.upper(),
            "devices": [{
                "device_ref": self.record["device_ref"],
                "authorization_ref": "fixture-authorization",
                "allowed_workflows": ["report_export"],
            }],
        }

    def validate_scoped_feedback(self):
        return pilot_feedback_scope.validate_scoped_feedback(
            json.dumps(self.scope).encode("utf-8"),
            json.dumps(self.record).encode("utf-8"),
        )

    def test_feedback_scope_cli_runs_directly(self):
        script = _REPO_ROOT / "scripts" / "pilot" / "pilot_feedback_scope.py"
        with tempfile.TemporaryDirectory() as directory:
            scope_file = Path(directory) / "scope.json"
            scope_file.write_text(json.dumps(self.scope), encoding="utf-8")
            result = subprocess.run(
                [sys.executable, "-B", str(script), str(scope_file)],
                cwd=directory,
                input=json.dumps(self.record),
                text=True,
                capture_output=True,
                timeout=5,
                check=False,
            )

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), self.record)

    def test_rejects_extra_feedback_field(self):
        self.record["notes"] = "Fictional feedback notes"
        with self.assertRaises(feedback_record.RecordError) as error:
            feedback_record.validate_record(json.dumps(self.record).encode("utf-8"))
        self.assertEqual(str(error.exception), "record must be an object with exactly the schema fields")

    def test_rejects_non_opaque_evidence(self):
        self.record["evidence_refs"].append("https://evidence.example.invalid/fixture")
        with self.assertRaises(feedback_record.RecordError) as error:
            feedback_record.validate_record(json.dumps(self.record).encode("utf-8"))
        self.assertEqual(str(error.exception), "each evidence_refs entry must be a hyphenated UUIDv4 alias")

    def test_all_scope_workflows_have_a_feedback_value(self):
        for workflow, permission in (
            ("fixture_import", "fixture_import"),
            ("monitoring", "local_capture"),
            ("evidence_graph", "graph_review"),
            ("report_export", "report_export"),
            ("backup_restore", "backup_restore"),
        ):
            with self.subTest(workflow=workflow):
                self.record["affected_workflow"] = workflow
                self.scope["devices"][0]["allowed_workflows"] = [permission]
                self.assertEqual(self.validate_scoped_feedback(), self.record)

    def test_feedback_scope_rejects_mismatches_and_unauthorized_workflows(self):
        original = self.record.copy()
        for field, value, code in (
            ("pilot_ref", "00000000-0000-4000-8000-000000000005", "pilot_mismatch"),
            ("candidate_sha256", "cd" * 32, "candidate_mismatch"),
            ("device_ref", "00000000-0000-4000-8000-000000000006", "device_not_in_scope"),
            ("affected_workflow", "monitoring", "workflow_not_authorized"),
        ):
            with self.subTest(field=field, code=code):
                self.record = {**original, field: value}
                with self.assertRaisesRegex(pilot_feedback_scope.FeedbackScopeError, f"^{code}$"):
                    self.validate_scoped_feedback()

    def test_generic_import_is_outside_fixture_import_scope(self):
        self.scope["devices"][0]["allowed_workflows"] = ["fixture_import"]
        self.record["affected_workflow"] = "import"
        with self.assertRaisesRegex(pilot_feedback_scope.FeedbackScopeError, "^workflow_scope_unmapped$"):
            self.validate_scoped_feedback()
