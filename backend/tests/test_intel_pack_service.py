"""
[INPUT]: Uses the L16 synthetic publisher, a UTC test clock, and disposable leased workspaces.
[OUTPUT]: Verifies active pack provenance, expiry, scoped package evidence, interrupted publication, and rollback.
[POS]: Exercises the offline service with real file storage and a fixture-only trust file.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

import errno
import json
import unittest
from datetime import timedelta
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from app.local_runtime import intel_pack_service as service
from app.local_runtime import intel_pack_store as store
from app.local_runtime.intel_pack_store import IntelPackStoreError
from app.local_runtime.paths import WorkspacePaths
from app.local_runtime.software_advisory_projection import (
    SOFTWARE_PACKAGE_RANGES_SOURCE_ID,
    SoftwareObservation,
    project_software_advisories,
)
from intel_pack_fixtures import (
    CVE_ID, FIXED_NOW, PACK_ID, PRODUCT_ID, SYNTHETIC_KEY_ID, SYNTHETIC_PUBLIC_KEY,
    fresh_pack, make_payload, rollback_packs, sign_pack, source_records, tampered_pack, unknown_schema_pack,
)


class IntelPackServiceTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.roots = self.root / "intel_trust_roots.json"
        self.roots.write_text(json.dumps({SYNTHETIC_KEY_ID: SYNTHETIC_PUBLIC_KEY.hex()}))
        self.enterContext(patch.object(service, "_TRUST_FILE", self.roots))
        self.addCleanup(service._trusted_keys.cache_clear)
        self.clock = self.enterContext(patch.object(service, "datetime"))
        self.clock.now.return_value = FIXED_NOW
        self.open_workspace()

    def open_workspace(self):
        service._trusted_keys.cache_clear()
        self.paths = WorkspacePaths.from_root(self.root)
        self.paths.prepare()
        self.writer = self.enterContext(self.paths.acquire_writer())

    def test_unkeyed_and_removed_publisher_do_not_supply_evidence(self):
        self.assertEqual(service.read_intel_status(self.paths)["status"], "missing")
        service.import_intel_pack(self.paths, fresh_pack())
        self.writer.close()
        self.roots.write_text(json.dumps({"other-publisher": SYNTHETIC_PUBLIC_KEY.hex()}))
        self.open_workspace()
        self.assertEqual(service.read_intel_status(self.paths)["status"], "unavailable")
        with self.assertRaisesRegex(IntelPackStoreError, "^intel_pack_verification_failed$"):
            service.read_verified_intel_pack(self.paths)
        self.writer.close()
        self.roots.unlink()
        self.open_workspace()
        self.assertFalse(service.read_intel_status(self.paths)["trust_configured"])
        with self.assertRaisesRegex(IntelPackStoreError, "^intel_pack_trust_unconfigured$"):
            service.import_intel_pack(self.paths, fresh_pack())

    def test_rejected_updates_preserve_both_revisions_and_rollback_history(self):
        first, second = rollback_packs()
        service.import_intel_pack(self.paths, first)
        service.import_intel_pack(self.paths, second)
        before = service.read_verified_intel_pack(self.paths)
        for candidate in (tampered_pack, unknown_schema_pack):
            with self.subTest(candidate=candidate.__name__), self.assertRaisesRegex(
                IntelPackStoreError, "^intel_pack_verification_failed$",
            ):
                service.import_intel_pack(self.paths, candidate())
        self.writer.close()
        self.open_workspace()
        self.assertEqual(service.read_verified_intel_pack(self.paths), before)
        self.assertTrue(service.read_intel_status(self.paths)["rollback_available"])
        service.rollback_intel_pack(self.paths)
        self.assertEqual(service.read_intel_status(self.paths)["revision"], "1")
        self.assertFalse(service.read_intel_status(self.paths)["rollback_available"])
        with self.assertRaisesRegex(IntelPackStoreError, "^intel_pack_revision_not_increasing$"):
            service.import_intel_pack(self.paths, second)

    def test_interrupted_publication_retains_active_and_prior_packs_after_reopen(self):
        first, second = rollback_packs()
        third = sign_pack(make_payload(revision=3))
        service.import_intel_pack(self.paths, first)
        service.import_intel_pack(self.paths, second)
        before = service.read_verified_intel_pack(self.paths)
        directory = self.paths.workspace_dir / "intel-packs"
        pointer = directory / "active.json"
        before_pointer = pointer.read_bytes()
        third_path = directory / f"{sha256(third).hexdigest()}.pack"
        replace = store._replace

        def interrupt_pointer_switch(directory_fd, source, target):
            if target == pointer.name:
                self.assertEqual(third_path.read_bytes(), third)
                raise OSError(errno.EIO, "synthetic pointer rename failure")
            replace(directory_fd, source, target)

        with patch.object(store, "_replace", side_effect=interrupt_pointer_switch):
            with self.assertRaisesRegex(IntelPackStoreError, "^workspace_storage_unavailable$"):
                service.import_intel_pack(self.paths, third)
        self.writer.close()

        self.open_workspace()
        self.assertEqual(pointer.read_bytes(), before_pointer)
        self.assertEqual(service.read_verified_intel_pack(self.paths), before)
        status = service.read_intel_status(self.paths)
        self.assertEqual(status["revision"], "2")
        self.assertTrue(status["rollback_available"])
        service.rollback_intel_pack(self.paths)
        self.assertEqual(service.read_intel_status(self.paths)["revision"], "1")
        self.assertEqual(
            (directory / f"{sha256(first).hexdigest()}.pack").read_bytes(), first,
        )
        service.import_intel_pack(self.paths, third)
        self.assertEqual(service.read_intel_status(self.paths)["revision"], "3")

    def test_reopen_rechecks_envelope_digest_even_for_valid_payload(self):
        first, second = rollback_packs()
        service.import_intel_pack(self.paths, first)
        service.import_intel_pack(self.paths, second)
        self.writer.close()
        # Whitespace changes the stored envelope digest without changing the signed payload.
        active = self.paths.workspace_dir / "intel-packs" / f"{sha256(second).hexdigest()}.pack"
        self.assertEqual(active.read_bytes(), second)
        active.write_bytes(second + b"\n")
        self.open_workspace()
        status = service.read_intel_status(self.paths)
        self.assertEqual(status["status"], "unavailable")
        self.assertTrue(status["rollback_available"])
        with self.assertRaisesRegex(IntelPackStoreError, "^intel_pack_unavailable$"):
            service.lookup_intel_product(self.paths, PRODUCT_ID)
        service.rollback_intel_pack(self.paths)
        self.assertEqual(service.read_intel_status(self.paths)["revision"], "1")

    def test_expiry_keeps_package_evidence_historical_and_catalog_unverified(self):
        source = json.dumps([{
            "cve_id": CVE_ID, "ecosystem": "npm", "package_name": "fixture", "lower": "1.0.0",
        }]).encode()
        digest = sha256(source).hexdigest()
        payload = make_payload(expires_at="2099-01-15T00:00:00Z")
        payload["sources"] = [*source_records(), {
            "source_id": SOFTWARE_PACKAGE_RANGES_SOURCE_ID, "sha256": digest,
        }]
        self.clock.now.return_value = FIXED_NOW - timedelta(microseconds=1)
        service.import_intel_pack(self.paths, sign_pack(payload))
        observation = SoftwareObservation("workspace", "asset", "npm", "fixture", "1.0.0", "inventory", 100)
        for delta, expected in ((-1, "fresh"), (0, "stale"), (1, "stale")):
            with self.subTest(microseconds=delta):
                now = FIXED_NOW + timedelta(microseconds=delta)
                self.clock.now.return_value = now
                self.assertEqual(service.read_intel_status(self.paths)["status"], expected)
                self.assertEqual(service.lookup_intel_product(self.paths, PRODUCT_ID)["status"], "version_unknown")
                pack = service.read_verified_intel_pack(self.paths)
                result = project_software_advisories(
                    workspace_id="workspace", asset_ids=("asset",), observations=(observation,),
                    observation_cutoff_ms=100, now=now, verified_pack=pack, package_range_source=source,
                )
                self.assertEqual(result["pack"], {
                    "pack_id": PACK_ID, "revision": 1, "signing_key_id": SYNTHETIC_KEY_ID,
                    "payload_sha256": sha256(pack.payload).hexdigest(), "range_source_sha256": digest,
                    "status": expected,
                })
                self.assertEqual(result["software"][0]["advisories"], [
                    {"cve_id": CVE_ID, "applicability": "range_match"},
                ])
