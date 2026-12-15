"""
[INPUT]: Uses a verified-set fixture, private disposable targets, and their writer leases.
[OUTPUT]: Verifies paired recovery binding ownership, retry behavior, and completion proof.
[POS]: Exercises durable binding transitions without launching an engine or replaying telemetry.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
import tempfile
import unittest
from pathlib import Path

from app.local_runtime.paired_rollback.recovery_binding import (
    PairedRecoveryBindingError,
    PairedRecoveryIdentity,
    check_paired_recovery_binding,
    complete_paired_recovery_binding,
    initialize_paired_recovery_binding,
)
from app.local_runtime.paths import WorkspacePaths
from app.local_runtime.workspace import open_workspace


class PairedRecoveryBindingTest(unittest.TestCase):
    def setUp(self):
        outer = self.enterContext(tempfile.TemporaryDirectory(prefix="paired-binding-test-"))
        self.root = Path(outer).resolve()
        self.target = WorkspacePaths.from_root(self.root / "target")
        with open_workspace(self.target.root) as opened:
            self.identity = PairedRecoveryIdentity(
                "00000000-0000-4000-8000-000000000901", "a" * 64, opened.principal,
            )

    def test_pending_binding_only_completes_after_proof(self):
        with self.target.acquire_writer() as lease:
            with self.assertRaises(PairedRecoveryBindingError) as missing:
                check_paired_recovery_binding(self.target, self.identity, writer_lease=lease)
            self.assertEqual(missing.exception.code, "paired_recovery_binding_missing")
            self.assertEqual(initialize_paired_recovery_binding(self.target, self.identity, writer_lease=lease), "pending")
        with self.target.acquire_writer() as lease:
            with self.assertRaises(PairedRecoveryBindingError) as unproven:
                complete_paired_recovery_binding(
                    self.target, self.identity, writer_lease=lease, verify_replay_complete=lambda _: False,
                )
            self.assertEqual(unproven.exception.code, "paired_recovery_completion_unproven")
            self.assertEqual(check_paired_recovery_binding(self.target, self.identity, writer_lease=lease), "pending")
            self.assertEqual(complete_paired_recovery_binding(
                self.target, self.identity, writer_lease=lease, verify_replay_complete=lambda value: value == self.identity,
            ), "complete")
            self.assertEqual(initialize_paired_recovery_binding(self.target, self.identity, writer_lease=lease), "complete")

    def test_wrong_lease_and_copied_binding_cannot_admit_target(self):
        other = WorkspacePaths.from_root(self.root / "other")
        other.prepare()
        with self.target.acquire_writer() as lease, other.acquire_writer() as other_lease:
            with self.assertRaises(PairedRecoveryBindingError) as wrong_lease:
                initialize_paired_recovery_binding(self.target, self.identity, writer_lease=other_lease)
            self.assertEqual(wrong_lease.exception.code, "paired_recovery_binding_lease_required")
            initialize_paired_recovery_binding(self.target, self.identity, writer_lease=lease)
            name = "paired-recovery-binding.json"
            copied = other.workspace_dir / name
            copied.write_bytes((self.target.workspace_dir / name).read_bytes())
            copied.chmod(0o600)
            with self.assertRaises(PairedRecoveryBindingError) as wrong_target:
                check_paired_recovery_binding(other, self.identity, writer_lease=other_lease)
            self.assertEqual(wrong_target.exception.code, "paired_recovery_binding_mismatch")
