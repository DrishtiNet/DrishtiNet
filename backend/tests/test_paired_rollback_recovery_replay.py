"""
[INPUT]: Uses disposable macOS paired sets and staged targets with signed pack and telemetry fixtures.
[OUTPUT]: Verifies approval binding before target creation, ordered replay, durable completion, and idempotent retry.
[POS]: Exercises the private worker with production capture, staging, binding, and ingestion interfaces.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
import json
import os
import sys
import tempfile
import unittest
from contextlib import contextmanager
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from unittest.mock import patch

from app.local_runtime.backup_crypto import encrypt_backup
from app.local_runtime.intel_pack_contract import decode_intel_pack
from app.local_runtime.intel_pack_signature import verify_intel_pack_envelope
from app.local_runtime.intel_pack_store import IntelPackIdentity, IntelPackStore
from app.local_runtime.paired_rollback import PairedRollbackError, StoredSpoolRecord, open_verified_rollback_snapshot
from app.local_runtime.paired_rollback import recovery_replay
from app.local_runtime.paired_rollback.manifest import PairedInstaller
from app.local_runtime.paired_rollback.pack_evidence import capture_pack_snapshot
from app.local_runtime.paired_rollback.publication import publish_captured_rollback_set
from app.local_runtime.paired_rollback.recovery_binding import _BINDING, check_paired_recovery_binding
from app.local_runtime.paired_rollback.recovery_target import stage_paired_recovery_target
from app.local_runtime.paths import WorkspacePaths
from app.local_runtime.telemetry_contract import TelemetryAck, TelemetryBatch
from app.local_runtime.telemetry_ingest import ingest_batch, telemetry_record_digest
from app.local_runtime.workspace import open_workspace, read_workspace, write_workspace
from intel_pack_fixtures import SYNTHETIC_KEY_ID, SYNTHETIC_PUBLIC_KEY, rollback_packs

_KEY = bytes(range(32))
_SET_ID = "00000000-0000-4000-8000-000000000561"
_SESSION = "00000000-0000-4000-8000-000000000562"
_OTHER_SESSION = "00000000-0000-4000-8000-000000000563"
_INSTALLER = PairedInstaller("fixture-release", 1024, "1" * 64)
_PACK_KEYS = {SYNTHETIC_KEY_ID: SYNTHETIC_PUBLIC_KEY}


def _record(session, seq, kind, **counters):
    payload = json.dumps({
        "version": 1,
        "session_id": session,
        "records": [{"seq": seq, "kind": kind, "observed_at_ms": 500 * seq, **counters}],
    }).encode()
    return StoredSpoolRecord(session, seq, payload)


_START = _record(_SESSION, 1, "start")
_SAMPLE = _record(_SESSION, 2, "sample", rx_bytes=12, tx_bytes=34, rx_packets=1, tx_packets=2)
_PAUSE = _record(_SESSION, 3, "pause")
_OTHER_START = _record(_OTHER_SESSION, 1, "start")


def _install_packs(paths, envelopes):
    def identity(envelope):
        verified = verify_intel_pack_envelope(envelope, _PACK_KEYS)
        pack = decode_intel_pack(verified.payload)
        return IntelPackIdentity(pack.pack_id, pack.revision, sha256(envelope).hexdigest())

    store = IntelPackStore(paths, identity)
    for envelope in envelopes:
        store.activate(envelope)
    return store


@unittest.skipUnless(sys.platform == "darwin", "requires macOS exclusive rename")
class PairedRecoveryReplayTest(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="paired-replay-test-"))).resolve()
        self.source = WorkspacePaths.from_root(root / "source")
        with open_workspace(self.source.root) as workspace:
            self.principal = workspace.principal
            self.schema = workspace.schema_version
        self.source_lease = self.enterContext(self.source.acquire_writer())
        self.staging = root / "staging"
        self.staging.mkdir(mode=0o700)

    def _commit(self, paths, *records):
        with write_workspace(paths.database) as connection:
            for record in records:
                ingest_batch(
                    connection, self.principal.organization_id, self.principal.installation_id,
                    TelemetryBatch.model_validate_json(record.payload),
                )

    def _capture(self, records, *, packs=(), manifest_version=1):
        _install_packs(self.source, packs)
        snapshot = self.source.database.read_bytes()
        archive = BytesIO()
        encrypt_backup(BytesIO(snapshot), archive, _KEY, len(snapshot))
        archive.seek(0)
        pack_snapshot = capture_pack_snapshot(self.source, writer_lease=self.source_lease, trusted_keys=_PACK_KEYS)
        self.evidence = {
            "expected_scope": self.principal,
            "verified_installer": _INSTALLER,
            "verified_workspace_schema": self.schema,
            "spool_records": records,
            "verified_packs": pack_snapshot.packs,
        }
        publish_captured_rollback_set(
            self.source, archive, _KEY, writer_lease=self.source_lease, set_id=_SET_ID, **self.evidence,
            pack_snapshot=pack_snapshot if manifest_version == 2 else None,
        )
        self.set_root = self.source.root / "rollback-sets" / _SET_ID

    @contextmanager
    def _stage(self):
        envelope = (self.set_root / "manifest.sealed").read_bytes()
        with (self.set_root / "archive.dnbackup").open("rb") as archive:
            with open_verified_rollback_snapshot(
                envelope, archive, self.staging, _KEY, expected_set_id=_SET_ID, **self.evidence,
            ) as verified:
                with stage_paired_recovery_target(
                    self.source, verified, source_writer_lease=self.source_lease,
                ) as (target, lease):
                    yield verified, target, lease

    def _replay(self, verified, target, lease, *, keys=_PACK_KEYS):
        return recovery_replay._replay_paired_recovery(verified, target, writer_lease=lease, trusted_pack_keys=keys)

    def _binding_state(self, target, lease):
        return check_paired_recovery_binding(target.paths, target.identity, writer_lease=lease)

    def _set_bytes(self):
        return {path.relative_to(self.set_root): path.read_bytes() for path in self.set_root.rglob("*") if path.is_file()}

    def _replay_published(self, **overrides):
        approval = {
            "approved_manifest_sha256": sha256((self.set_root / "manifest.sealed").read_bytes()).hexdigest(),
            "approved_target_root": str(self.source.root / "paired-recoveries" / _SET_ID),
            "expected_scope": self.principal,
            "verified_installer": _INSTALLER,
            "verified_workspace_schema": self.schema,
            "verified_packs": self.evidence["verified_packs"],
            "trusted_pack_keys": _PACK_KEYS,
        }
        return recovery_replay._replay_published_rollback_set(
            self.source, _KEY, source_writer_lease=self.source_lease, set_id=_SET_ID, **(approval | overrides),
        )

    def test_rejects_substituted_digest_or_target_before_staging(self):
        self._capture((_START,))
        database = self.source.database.read_bytes()
        published = self._set_bytes()
        other = self.source.root / "other-target"
        for approval, code in (
            ({"approved_manifest_sha256": "0" * 64}, "paired_recovery_binding_mismatch"),
            ({"approved_target_root": str(other)}, "paired_recovery_target_mismatch"),
        ):
            with self.subTest(code=code):
                with self.assertRaisesRegex(PairedRollbackError, f"^{code}$"):
                    self._replay_published(**approval)
                self.assertFalse((self.source.root / "paired-recoveries").exists())
                self.assertFalse(other.exists())
                self.assertEqual(self.source.database.read_bytes(), database)
                self.assertEqual(self._set_bytes(), published)

    def test_published_set_replays_pending_record_once_on_same_target(self):
        prior, active = rollback_packs()
        self._capture((_START,), packs=(prior, active), manifest_version=2)
        envelopes = {"prior": prior, "active": active}
        published = self._set_bytes()
        database = self.source.database.read_bytes()
        target = self._replay_published(retained_pack_envelopes=envelopes)
        self.assertEqual(target.state, "complete")
        self.assertEqual(target.paths.root, self.source.root / "paired-recoveries" / _SET_ID)
        inode = target.paths.root.stat().st_ino
        with patch.object(recovery_replay, "ingest_batch") as ingest:
            retry = self._replay_published(retained_pack_envelopes=envelopes)
            ingest.assert_not_called()
        self.assertEqual(retry, target)
        self.assertEqual(retry.paths.root.stat().st_ino, inode)
        with read_workspace(target.paths.database) as connection:
            receipts = connection.execute("SELECT session_id, seq FROM telemetry_receipts")
            self.assertEqual([tuple(row) for row in receipts], [(_SESSION, 1)])
        self.assertEqual(self.source.database.read_bytes(), database)
        self.assertEqual(self._set_bytes(), published)

    def test_replays_authenticated_order_and_preserves_source(self):
        packs = rollback_packs()
        records = (_START, _SAMPLE, _PAUSE)
        self._commit(self.source, _START)
        self._capture(records, packs=packs)
        self._commit(self.source, _OTHER_START)
        source_bytes = self.source.database.read_bytes()
        set_bytes = self._set_bytes()

        with self._stage() as (verified, target, lease):
            _install_packs(target.paths, packs)
            with patch.object(recovery_replay, "ingest_batch", wraps=ingest_batch) as ingest:
                self.assertEqual(self._replay(verified, target, lease), "complete")
            batches = [call.args[3] for call in ingest.call_args_list]
            self.assertEqual(batches, [TelemetryBatch.model_validate_json(record.payload) for record in records])
            self.assertEqual(self._binding_state(target, lease), "complete")
            with read_workspace(target.paths.database) as connection:
                session = connection.execute(
                    "SELECT organization_id, sensor_id, session_id, status, started_at_ms, ended_at_ms, "
                    "committed_through_seq FROM telemetry_sessions",
                ).fetchall()
                self.assertEqual([tuple(row) for row in session], [(
                    self.principal.organization_id, self.principal.installation_id, _SESSION, "paused", 500, 1500, 3,
                )])
                window = connection.execute(
                    "SELECT seq, observed_at_ms, rx_bytes, tx_bytes, rx_packets, tx_packets FROM telemetry_windows",
                ).fetchone()
                self.assertEqual(tuple(window), (2, 1000, 12, 34, 1, 2))
        self.assertEqual(self.source.database.read_bytes(), source_bytes)
        self.assertEqual(self._set_bytes(), set_bytes)

    def test_empty_spool_verifies_absence_and_completes_without_submissions(self):
        self._capture(())
        with self._stage() as (verified, target, lease):
            original = target.paths.database.read_bytes()
            with patch.object(recovery_replay, "ingest_batch") as ingest:
                self.assertEqual(self._replay(verified, target, lease, keys={}), "complete")
                ingest.assert_not_called()
            self.assertEqual(self._binding_state(target, lease), "complete")
            self.assertEqual(target.paths.database.read_bytes(), original)

    def test_conflicting_persisted_binding_blocks_replay(self):
        self._capture((_START,))
        with self._stage() as (verified, target, lease):
            binding = target.paths.workspace_dir / _BINDING
            fields = json.loads(binding.read_bytes())
            fields["manifest_sha256"] = "2" * 64
            binding.write_text(json.dumps(fields), encoding="utf-8")
            with patch.object(recovery_replay, "ingest_batch") as ingest:
                with self.assertRaisesRegex(PairedRollbackError, "^paired_recovery_binding_mismatch$"):
                    self._replay(verified, target, lease)
                ingest.assert_not_called()

    def test_missing_changed_and_untrusted_pack_evidence_blocks_replay(self):
        prior, active = rollback_packs()
        self._capture((_START,), packs=(prior, active))
        with self._stage() as (verified, target, lease):
            with patch.object(recovery_replay, "ingest_batch") as ingest:
                with self.assertRaisesRegex(PairedRollbackError, "^paired_rollback_pack_mismatch$"):
                    self._replay(verified, target, lease)
                _install_packs(target.paths, (prior, active + b"\n"))
                with self.assertRaisesRegex(PairedRollbackError, "^paired_rollback_pack_mismatch$"):
                    self._replay(verified, target, lease)
                with self.assertRaisesRegex(PairedRollbackError, "^intel_pack_verification_failed$"):
                    self._replay(verified, target, lease, keys={SYNTHETIC_KEY_ID: bytes(32)})
                ingest.assert_not_called()
            self.assertEqual(self._binding_state(target, lease), "pending")

    def test_v2_requires_matching_rollback_history_before_ingestion(self):
        prior, active = rollback_packs()
        _install_packs(self.source, (prior, active)).rollback()
        self._capture((_START,), manifest_version=2)
        with self._stage() as (verified, target, lease):
            target_store = _install_packs(target.paths, (prior,))
            with patch.object(recovery_replay, "ingest_batch") as ingest:
                with self.assertRaisesRegex(PairedRollbackError, "^paired_rollback_pack_mismatch$"):
                    self._replay(verified, target, lease)
                ingest.assert_not_called()
            self.assertEqual(self._binding_state(target, lease), "pending")
            target_store.activate(active)
            target_store.rollback()
            self.assertEqual(self._replay(verified, target, lease), "complete")

    def test_unexpected_pack_blocks_an_authenticated_empty_inventory(self):
        self._capture(())
        with self._stage() as (verified, target, lease):
            prior, _ = rollback_packs()
            _install_packs(target.paths, (prior,))
            with self.assertRaisesRegex(PairedRollbackError, "^paired_rollback_pack_mismatch$"):
                self._replay(verified, target, lease)
            self.assertEqual(self._binding_state(target, lease), "pending")

    def test_conflicting_receipt_or_committed_data_blocks_all_submissions(self):
        self._commit(self.source, _START, _SAMPLE)
        self._capture((_SAMPLE, _OTHER_START))
        with self._stage() as (verified, target, lease):
            with write_workspace(target.paths.database) as connection:
                connection.execute("UPDATE telemetry_receipts SET record_digest = 'wrong' WHERE seq = 2")
            with patch.object(recovery_replay, "ingest_batch") as ingest:
                with self.assertRaisesRegex(PairedRollbackError, "^paired_rollback_receipt_conflict$"):
                    self._replay(verified, target, lease)
                record = TelemetryBatch.model_validate_json(_SAMPLE.payload).records[0]
                with write_workspace(target.paths.database) as connection:
                    connection.execute(
                        "UPDATE telemetry_receipts SET record_digest = ? WHERE seq = 2",
                        (telemetry_record_digest(record),),
                    )
                    connection.execute("UPDATE telemetry_windows SET rx_bytes = 99 WHERE seq = 2")
                with self.assertRaisesRegex(PairedRollbackError, "^paired_rollback_receipt_conflict$"):
                    self._replay(verified, target, lease)
                ingest.assert_not_called()
            self.assertEqual(self._binding_state(target, lease), "pending")

    def test_ack_without_a_durable_receipt_leaves_completion_pending(self):
        self._capture((_START,))
        with self._stage() as (verified, target, lease):
            ack = TelemetryAck(session_id=_SESSION, committed_through_seq=1)
            with patch.object(recovery_replay, "ingest_batch", return_value=ack):
                with self.assertRaisesRegex(PairedRollbackError, "^paired_recovery_completion_unproven$"):
                    self._replay(verified, target, lease)
            self.assertEqual(self._binding_state(target, lease), "pending")
            self.assertEqual(self._replay(verified, target, lease), "complete")

    def test_retry_after_publication_without_completion_and_after_completion(self):
        self._capture((_START, _SAMPLE, _OTHER_START))

        publish = recovery_replay._publish_replayed_database

        def lose_result(target, batches, lease):
            publish(target, batches, lease)
            raise InterruptedError

        with self._stage() as (verified, target, lease):
            inode = target.paths.root.stat().st_ino
            with patch.object(recovery_replay, "_publish_replayed_database", side_effect=lose_result):
                with self.assertRaisesRegex(PairedRollbackError, "^paired_rollback_replay_unavailable$"):
                    self._replay(verified, target, lease)
            self.assertEqual(self._binding_state(target, lease), "pending")
            with read_workspace(target.paths.database) as connection:
                self.assertEqual(connection.execute("SELECT COUNT(*) FROM telemetry_receipts").fetchone()[0], 3)

        with self._stage() as (verified, target, lease):
            self.assertEqual(target.paths.root.stat().st_ino, inode)
            with patch.object(recovery_replay, "ingest_batch") as ingest:
                self.assertEqual(self._replay(verified, target, lease), "complete")
                ingest.assert_not_called()
            with read_workspace(target.paths.database) as connection:
                self.assertEqual(connection.execute("SELECT COUNT(*) FROM telemetry_sessions").fetchone()[0], 2)
                self.assertEqual(connection.execute("SELECT COUNT(*) FROM telemetry_receipts").fetchone()[0], 3)
                totals = connection.execute("SELECT COUNT(*), SUM(rx_bytes), SUM(tx_bytes) FROM telemetry_windows")
                self.assertEqual(tuple(totals.fetchone()), (1, 12, 34))
            completed = target.paths.database.read_bytes()

        with self._stage() as (verified, target, lease):
            self.assertEqual(target.paths.root.stat().st_ino, inode)
            self.assertEqual(target.state, "complete")
            with patch.object(recovery_replay, "ingest_batch") as ingest:
                self.assertEqual(self._replay(verified, target, lease), "complete")
                ingest.assert_not_called()
            self.assertEqual(target.paths.database.read_bytes(), completed)

    def test_process_exit_during_write_leaves_only_a_private_stage_journal(self):
        self._capture((_START, _SAMPLE, _PAUSE))

        def exit_during_sample(connection, organization, sensor, batch):
            if batch.records[0].kind == "sample":
                connection.execute("PRAGMA cache_size = 4")
                connection.execute("PRAGMA cache_spill = ON")
                connection.execute("BEGIN IMMEDIATE")
                connection.execute("UPDATE organizations SET name = ?", ("U" * 131072,))
                os._exit(42)
            return ingest_batch(connection, organization, sensor, batch)

        with self._stage() as (verified, target, lease):
            original = target.paths.database.read_bytes()
            inode = target.paths.root.stat().st_ino
            pid = os.fork()
            if pid == 0:
                try:
                    with patch.object(recovery_replay, "ingest_batch", side_effect=exit_during_sample):
                        self._replay(verified, target, lease)
                finally:
                    os._exit(1)
            _, status = os.waitpid(pid, 0)
            self.assertEqual(os.waitstatus_to_exitcode(status), 42)
            self.assertEqual(target.paths.database.read_bytes(), original)
            self.assertEqual(self._binding_state(target, lease), "pending")
            journals = list(target.paths.workspace_dir.glob(".workspace-*/state.sqlite3-journal"))
            self.assertEqual(len(journals), 1)
            self.assertEqual(journals[0].read_bytes()[:8], bytes.fromhex("d9d505f920a163d7"))

        with self._stage() as (verified, target, lease):
            self.assertEqual(target.paths.root.stat().st_ino, inode)
            self.assertEqual(self._replay(verified, target, lease), "complete")
            self.assertFalse(list(target.paths.workspace_dir.glob(".workspace-*")))
            with read_workspace(target.paths.database) as connection:
                session = connection.execute("SELECT status, committed_through_seq FROM telemetry_sessions")
                self.assertEqual(tuple(session.fetchone()), ("paused", 3))
                counts = connection.execute("SELECT COUNT(*), SUM(rx_bytes), SUM(tx_bytes) FROM telemetry_windows")
                self.assertEqual(tuple(counts.fetchone()), (1, 12, 34))
