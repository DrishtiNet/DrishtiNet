"""
[INPUT]: Uses synthetic UTF-8 JSON configuration snapshots and malformed bytes.
[OUTPUT]: Verifies declared findings, unknown coverage, and fail-closed redaction.
[POS]: Exercises the offline configuration analyzer without runtime dependencies.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

import json
import unittest

from app.local_runtime.offline_configuration_analysis import (
    MAX_CONFIGURATION_SNAPSHOT_BYTES,
    InvalidConfigurationSnapshot,
    analyze_configuration_snapshot,
)


class OfflineConfigurationAnalysisTests(unittest.TestCase):
    def test_declared_known_settings_produce_stable_findings(self):
        analysis = analyze_configuration_snapshot(
            b'{"firewall_enabled":true,"disk_encryption_enabled":false,'
            b'"update_policy":"manual","version":1}'
        )
        self.assertEqual(analysis["version"], 1)
        self.assertEqual(analysis["source"], "declared_snapshot")
        self.assertEqual(
            [(item["code"], item["status"]) for item in analysis["findings"]],
            [
                ("host_update_policy", "finding"),
                ("host_disk_encryption", "finding"),
                ("host_firewall", "passed"),
            ],
        )
        updates, encryption, firewall = analysis["findings"]
        self.assertIn("manual update policy", updates["evidence"])
        self.assertIn("disk encryption is disabled", encryption["evidence"])
        self.assertIn("host firewall is enabled", firewall["evidence"])
        self.assertTrue(updates["remediation_hint"])
        self.assertTrue(encryption["remediation_hint"])
        self.assertIsNone(firewall["remediation_hint"])

    def test_each_update_policy_and_protection_state_is_evaluated(self):
        protected = analyze_configuration_snapshot(
            b'{"version":1,"update_policy":"automatic",'
            b'"disk_encryption_enabled":true,"firewall_enabled":true}'
        )
        self.assertEqual([item["status"] for item in protected["findings"]], ["passed"] * 3)
        disabled = analyze_configuration_snapshot(
            b'{"version":1,"update_policy":"disabled","firewall_enabled":false}'
        )
        self.assertEqual(
            [item["status"] for item in disabled["findings"]], ["finding", "unknown", "finding"]
        )
        self.assertIn("updates are disabled", disabled["findings"][0]["evidence"])

    def test_omitted_and_explicit_unknown_settings_have_no_pass_or_remediation(self):
        omitted = analyze_configuration_snapshot(b'{"version":1}')
        declared = analyze_configuration_snapshot(
            b'{"version":1,"update_policy":"unknown",'
            b'"disk_encryption_enabled":"unknown","firewall_enabled":"unknown"}'
        )
        self.assertEqual(declared, omitted)
        self.assertEqual(len(declared["findings"]), 3)
        for item in declared["findings"]:
            self.assertEqual(item["status"], "unknown")
            self.assertIn("unknown", item["evidence"])
            self.assertIsNone(item["remediation_hint"])

    def test_duplicate_keys_reject_conflicts_and_identical_values(self):
        for raw in (
            b'{"version":1,"version":1}',
            b'{"version":1,"update_policy":"manual","update_policy":"automatic"}',
            b'{"version":1,"disk_encryption_enabled":true,"disk_encryption_enabled":false}',
            rb'{"version":1,"firewall_enabled":true,"firewall_\u0065nabled":false}',
        ):
            with self.subTest(raw=raw), self.assertRaises(InvalidConfigurationSnapshot) as caught:
                analyze_configuration_snapshot(raw)
            self.assertEqual(caught.exception.code, "duplicate_key")

    def test_rejects_unrecognized_fields_values_and_types(self):
        for raw in (
            b'{}',
            b'[]',
            b'null',
            b'{"version":true}',
            b'{"version":1.0}',
            b'{"version":1,"update_policy":"Automatic"}',
            b'{"version":1,"update_policy":true}',
            b'{"version":1,"disk_encryption_enabled":1}',
            b'{"version":1,"firewall_enabled":"true"}',
            b'{"version":1,"firewall_enabled":null}',
            b'{"version":1,"firewall_enabled":{"enabled":true}}',
            b'{"version":1,"settings":{}}',
        ):
            with self.subTest(raw=raw), self.assertRaises(InvalidConfigurationSnapshot) as caught:
                analyze_configuration_snapshot(raw)
            self.assertEqual(caught.exception.code, "invalid_schema")
        with self.assertRaises(InvalidConfigurationSnapshot) as caught:
            analyze_configuration_snapshot(b'{"version":2}')
        self.assertEqual(caught.exception.code, "unsupported_version")

    def test_size_limit_and_malformed_json(self):
        valid = b'{"version":1}'.ljust(MAX_CONFIGURATION_SNAPSHOT_BYTES, b" ")
        self.assertEqual(analyze_configuration_snapshot(valid)["version"], 1)
        with self.assertRaises(InvalidConfigurationSnapshot) as caught:
            analyze_configuration_snapshot(valid + b" ")
        self.assertEqual(caught.exception.code, "snapshot_too_large")
        for raw in (
            b"",
            b"\xff",
            b'{"version":1,}',
            b'{"version":1}{}',
            b'{"version":1,"firewall_enabled":NaN}',
        ):
            with self.subTest(length=len(raw)), self.assertRaises(InvalidConfigurationSnapshot) as caught:
                analyze_configuration_snapshot(raw)
            self.assertEqual(caught.exception.code, "invalid_json")

    def test_rejects_deeply_nested_input(self):
        with self.assertRaises(InvalidConfigurationSnapshot):
            analyze_configuration_snapshot(b"[" * 1500 + b"]" * 1500)

    def test_errors_do_not_expose_submitted_text_or_decoder_context(self):
        secret = "synthetic-secret-never-in-output"
        for raw, code in (
            (json.dumps({"version": 1, secret: secret}).encode(), "invalid_schema"),
            (json.dumps({"version": 1, "update_policy": secret}).encode(), "invalid_schema"),
            (json.dumps({"version": 1, "firewall_enabled": secret}).encode(), "invalid_schema"),
            (f'{{"version":1,"{secret}":'.encode(), "invalid_json"),
        ):
            with self.subTest(code=code), self.assertRaises(InvalidConfigurationSnapshot) as caught:
                analyze_configuration_snapshot(raw)
            error = caught.exception
            self.assertEqual(str(error), code)
            self.assertNotIn(secret, repr(error))
            self.assertIsNone(error.__context__)


if __name__ == "__main__":
    unittest.main()
