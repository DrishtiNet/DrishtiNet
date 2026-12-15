"""
[INPUT]: Uses a disposable leased workspace and test-only L16 signed pack fixtures.
[OUTPUT]: Exercises exact capture identities, pointer history after rollback, absent roles, fail-closed reads, and preservation of pack storage.
[POS]: Covers the private producer for the pack entries in a paired rollback manifest.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
import json
import tempfile
import unittest
from hashlib import sha256
from pathlib import Path

from app.local_runtime.intel_pack_contract import decode_intel_pack
from app.local_runtime.intel_pack_signature import verify_intel_pack_envelope
from app.local_runtime.intel_pack_store import IntelPackIdentity, IntelPackStore, IntelPackStoreError
from app.local_runtime.paired_rollback.manifest import PairedPack
from app.local_runtime.paired_rollback.pack_evidence import capture_pack_evidence, capture_pack_snapshot
from app.local_runtime.paths import WorkspacePaths
from intel_pack_fixtures import (
    PACK_ID,
    SYNTHETIC_KEY_ID,
    SYNTHETIC_PUBLIC_KEY,
    rollback_packs,
    unknown_schema_pack,
)

_ROOTS = {SYNTHETIC_KEY_ID: SYNTHETIC_PUBLIC_KEY}


def _identity(envelope: bytes) -> IntelPackIdentity:
    verified = verify_intel_pack_envelope(envelope, _ROOTS)
    pack = decode_intel_pack(verified.payload)
    return IntelPackIdentity(pack.pack_id, pack.revision, sha256(envelope).hexdigest())


class PairedRollbackPackEvidenceTest(unittest.TestCase):
    def setUp(self):
        temporary = self.enterContext(tempfile.TemporaryDirectory(prefix="paired-pack-evidence-"))
        self.paths = WorkspacePaths.from_root(Path(temporary).resolve() / "primary")
        self.paths.prepare()
        self.lease = self.enterContext(self.paths.acquire_writer())
        self.directory = self.paths.workspace_dir / "intel-packs"
        self.pointer = self.directory / "active.json"
        self.store = IntelPackStore(self.paths, _identity)

    def activate_pair(self):
        prior, active = rollback_packs()
        # A valid alternate serialization has a distinct complete-envelope digest.
        active += b"\n"
        self.store.activate(prior)
        self.store.activate(active)
        return prior, active

    def contents(self):
        return {path.name: path.read_bytes() for path in self.directory.iterdir()}

    def assert_rejected(self, code, *, trusted_keys=_ROOTS):
        before = self.contents()
        with self.assertRaises(IntelPackStoreError) as error:
            capture_pack_evidence(self.paths, writer_lease=self.lease, trusted_keys=trusted_keys)
        self.assertEqual(error.exception.code, code)
        self.assertEqual(self.contents(), before)

    def test_uninitialized_store_stays_absent(self):
        self.assertEqual(capture_pack_evidence(self.paths, writer_lease=self.lease, trusted_keys={}), ())
        snapshot = capture_pack_snapshot(self.paths, writer_lease=self.lease, trusted_keys={})
        self.assertEqual(snapshot.packs, ())
        self.assertIsNone(snapshot.highest_revision)
        self.assertFalse(self.directory.exists())

    def test_requires_the_live_lease_for_this_workspace(self):
        other = WorkspacePaths.from_root(self.paths.root.with_name("other"))
        other.prepare()
        with other.acquire_writer() as foreign:
            with self.assertRaisesRegex(IntelPackStoreError, "intel_pack_capture_lease_required"):
                capture_pack_evidence(self.paths, writer_lease=foreign, trusted_keys={})
        self.lease.close()
        with self.assertRaisesRegex(IntelPackStoreError, "intel_pack_capture_lease_required"):
            capture_pack_evidence(self.paths, writer_lease=self.lease, trusted_keys={})

    def test_missing_pointer_with_published_envelopes_fails(self):
        self.activate_pair()
        self.pointer.unlink()
        self.assert_rejected("intel_pack_pointer_invalid")

    def test_capture_both_roles_and_preserve_storage(self):
        prior, active = self.activate_pair()
        abandoned = self.directory / (".pending-" + "0" * 32)
        abandoned.write_bytes(b"interrupted stage")
        abandoned.chmod(0o600)
        before = self.contents()
        self.assertEqual(capture_pack_evidence(self.paths, writer_lease=self.lease, trusted_keys=_ROOTS), (
            PairedPack("active", PACK_ID, 2, SYNTHETIC_KEY_ID, len(active), sha256(active).hexdigest()),
            PairedPack("prior", PACK_ID, 1, SYNTHETIC_KEY_ID, len(prior), sha256(prior).hexdigest()),
        ))
        self.assertEqual(self.contents(), before)

    def test_capture_after_rollback_preserves_the_high_water_mark(self):
        prior, _ = self.activate_pair()
        self.store.rollback()
        before = self.contents()
        self.assertEqual(json.loads(before[self.pointer.name])["highest_revision"], 2)
        snapshot = capture_pack_snapshot(self.paths, writer_lease=self.lease, trusted_keys=_ROOTS)
        self.assertEqual(snapshot.highest_revision, 2)
        self.assertEqual([(pack.role, pack.revision) for pack in snapshot.packs], [("active", 1)])
        self.assertEqual(capture_pack_evidence(self.paths, writer_lease=self.lease, trusted_keys=_ROOTS), (
            PairedPack("active", PACK_ID, 1, SYNTHETIC_KEY_ID, len(prior), sha256(prior).hexdigest()),
        ))
        self.assertEqual(self.contents(), before)

    def test_missing_active_fails_even_with_a_verified_prior(self):
        _, active = self.activate_pair()
        (self.directory / f"{sha256(active).hexdigest()}.pack").unlink()
        self.assertTrue(self.store.has_verified_prior())
        self.assert_rejected("intel_pack_envelope_missing")

    def test_changed_or_missing_prior_fails_even_with_a_verified_active(self):
        prior, _ = self.activate_pair()
        path = self.directory / f"{sha256(prior).hexdigest()}.pack"
        for replacement in (prior + b"\n", b"{"):
            path.write_bytes(replacement)
            active = self.store.read_active()
            assert active is not None
            self.assertFalse(active.rollback_available)
            self.assert_rejected("intel_pack_verification_failed")
        path.unlink()
        self.assert_rejected("intel_pack_envelope_missing")

    def test_signed_prior_with_an_unsupported_payload_fails(self):
        self.activate_pair()
        malformed = unknown_schema_pack()
        digest = sha256(malformed).hexdigest()
        path = self.directory / f"{digest}.pack"
        path.write_bytes(malformed)
        path.chmod(0o600)
        pointer = json.loads(self.pointer.read_bytes())
        pointer["prior"]["sha256"] = digest
        self.pointer.write_text(json.dumps(pointer), encoding="utf-8")
        self.assert_rejected("intel_pack_verification_failed")

    def test_wrong_prior_bundle_root_fails(self):
        self.activate_pair()
        self.assert_rejected("intel_pack_verification_failed", trusted_keys={SYNTHETIC_KEY_ID: bytes(32)})
