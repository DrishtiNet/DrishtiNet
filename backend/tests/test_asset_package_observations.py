"""
[INPUT]: A disposable workspace with locally owned assets and a leased SQLite writer.
[OUTPUT]: Checks durable npm attestations, exact retry, history cutoffs, and asset ownership.
[POS]: Verifies the storage contract separately from native confirmation and advisory trust.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
import sqlite3
import unittest
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from uuid import uuid4

from app.local_runtime import asset_package_observations as store
from app.local_runtime import migrations
from app.local_runtime.evidence_graph_contract import build_stored_evidence_graph
from app.local_runtime.evidence_graph_snapshot import project_evidence_graph
from app.local_runtime.identity import initialize_principal
from app.local_runtime.topology_checkpoint import read_topology_checkpoint, save_topology_checkpoint
from app.local_runtime.workspace import read_workspace, write_workspace

_ASSET = "fixture-asset"
_OTHER = "another-asset"
_GENERATION = 3
_PACKAGE = "@fixture/widget"


def _insert_asset(connection, asset_id, organization_id):
    connection.execute(
        """INSERT INTO assets (
               id, org_id, kind, cvss, criticality, dollar_value, business_value,
               status, is_crown_jewel, is_internet_exposed, internet_facing,
               asset_type, risk_score, blast_radius_count, created_at, updated_at
           ) VALUES (?, ?, 'server', 0, 2, 0, 0, 'online', 0, 0, 0, 'server', 0, 0, '2026-01-01', '2026-01-01')""",
        (asset_id, organization_id),
    )


class AssetPackageObservationTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(TemporaryDirectory(prefix="drishtinet-package-history-"))
        self.database = Path(directory).resolve() / "workspace.sqlite3"
        with closing(sqlite3.connect(self.database, isolation_level=None)) as connection:
            connection.execute("PRAGMA foreign_keys = ON")
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(migrations._HISTORY_DDL)
            for version, statements in enumerate(migrations._REVISIONS[:20], start=1):
                for statement in statements:
                    connection.execute(statement)
                connection.execute("INSERT INTO schema_migrations VALUES (?, ?)",
                                   (version, migrations._CHECKSUMS[version - 1]))
            connection.execute("PRAGMA user_version = 20")
            self.principal = initialize_principal(connection)
            connection.commit()
            org = self.principal.organization_id
            _insert_asset(connection, _ASSET, org)
            _insert_asset(connection, _OTHER, org)
            connection.execute(
                "INSERT INTO services (id, org_id, asset_id, name, protocol, version) VALUES (?, ?, ?, ?, ?, ?)",
                ("legacy-service", org, _ASSET, "unverified-banner", "tcp", "3.4.5"),
            )
            self.snapshot = build_stored_evidence_graph(**project_evidence_graph(connection, org)).snapshot_id
            self.old_checkpoint = save_topology_checkpoint(
                connection, org, expected_snapshot_id=self.snapshot, saved_at_ms=1,
            )

    def add_observations_schema(self):
        with write_workspace(self.database) as connection:
            if migrations.CURRENT_SCHEMA_VERSION >= 21:
                self.assertGreaterEqual(migrations.migrate(connection), 21)
            else:
                connection.execute("BEGIN IMMEDIATE")
                for statement in store.ASSET_PACKAGE_OBSERVATIONS_SCHEMA:
                    connection.execute(statement)
                connection.commit()

    def prepare(self, **overrides):
        args = {"generation": _GENERATION, "asset_id": _ASSET, "snapshot_id": self.snapshot,
                "package_name": _PACKAGE, "version": "1.2.3", "observed_at_ms": 10, "reviewed_at_ms": 20}
        with read_workspace(self.database) as connection:
            return store.prepare_asset_package_observation(connection, self.principal, **(args | overrides))

    def commit(self, offer, **overrides):
        args = {"generation": _GENERATION, "proposal_digest": offer.proposal_digest,
                "saved_at_ms": 30, "is_current": lambda: True}
        with write_workspace(self.database) as connection:
            return store.commit_asset_package_observation(connection, self.principal, offer, **(args | overrides))

    def receipt(self, offer, **overrides):
        args = {"approval_id": offer.approval_id, "proposal_digest": offer.proposal_digest}
        with read_workspace(self.database) as connection:
            return store.read_asset_package_observation_receipt(connection, self.principal, **(args | overrides))

    def history(self, **overrides):
        with read_workspace(self.database) as connection:
            return store.list_asset_package_observations(connection, self.principal, **({"asset_id": _ASSET} | overrides))

    def test_additive_schema_preserves_legacy_service_and_saved_checkpoint(self):
        with self.assertRaisesRegex(store.AssetPackageObservationError, "^package_observation_unavailable$"):
            self.history()
        self.add_observations_schema()
        self.assertEqual(self.history()["items"], [])
        self.commit(self.prepare())
        with read_workspace(self.database) as connection:
            self.assertEqual([tuple(row) for row in connection.execute("SELECT name, version FROM services")],
                             [("unverified-banner", "3.4.5")])
            checkpoint = read_topology_checkpoint(connection, self.principal.organization_id, self.snapshot)
            self.assertEqual(checkpoint["metadata"], self.old_checkpoint)
            self.assertEqual(checkpoint["graph"]["snapshot_id"], self.snapshot)
            self.assertEqual([tuple(row) for row in connection.execute("PRAGMA foreign_key_check")], [])

    def test_receipt_survives_restart_exact_repeat_and_later_graph_change(self):
        self.add_observations_schema()
        offer = self.prepare()
        self.assertEqual(offer.public(), {
            "approval_id": offer.approval_id, "proposal_digest": offer.proposal_digest, "runtime_generation": 3,
            "asset_id": _ASSET, "snapshot_id": self.snapshot, "source": "operator_attested", "ecosystem": "npm",
            "package_name": _PACKAGE, "version": "1.2.3", "reviewed_at_ms": 20, "observed_at_ms": 10,
            "expires_at_ms": 120_020,
        })
        self.assertRegex(offer.approval_id, r"^[0-9a-f]{32}$")
        self.assertIsNone(self.receipt(offer))
        committed = self.commit(offer)
        self.assertEqual(self.receipt(offer), committed)
        self.assertEqual(committed["saved_at_ms"], 30)
        self.assertEqual(committed["committed_runtime_generation"], 3)
        self.assertNotIn("expires_at_ms", committed)
        with write_workspace(self.database) as connection:
            connection.execute("UPDATE assets SET hostname = ? WHERE id = ?", ("relabelled", _ASSET))
        self.assertEqual(self.commit(offer, saved_at_ms=200_000), committed)
        with self.assertRaisesRegex(store.AssetPackageObservationError, "^conflicting_package_observation_approval$"):
            self.receipt(offer, proposal_digest="0" * 64)
        conflicting = replace(offer, version="1.2.4")
        with self.assertRaisesRegex(store.AssetPackageObservationError, "^conflicting_package_observation_approval$"):
            self.commit(conflicting)
        self.assertEqual(self.history()["items"], [committed])

    def test_history_cutoff_excludes_undated_and_late_saves_and_pages_stably(self):
        self.add_observations_schema()
        first = self.commit(self.prepare(), saved_at_ms=30)
        undated = self.commit(self.prepare(version=None, observed_at_ms=None), saved_at_ms=31)
        late = self.commit(self.prepare(observed_at_ms=5), saved_at_ms=lambda: 60)
        second_asset = self.commit(self.prepare(asset_id=_OTHER))
        page = self.history(limit=1)
        self.assertEqual(page["items"], [late])
        paged = self.history(before=page["next"], limit=2)
        self.assertEqual(paged["items"], [undated, first])
        self.assertIsNone(paged["next"])
        self.assertEqual(self.history(asset_id=_OTHER)["items"], [second_asset])
        self.assertEqual(self.history(cutoff_ms=29)["items"], [])
        self.assertEqual(self.history(cutoff_ms=30)["items"], [first])
        self.assertEqual(self.history(cutoff_ms=59)["items"], [first])
        self.assertEqual(self.history(cutoff_ms=60)["items"], [late, first])
        self.assertEqual(self.history(before=(1 << 63) - 1)["items"], [late, undated, first])
        for invalid in ({"before": True}, {"before": 1 << 63}, {"limit": 51}, {"cutoff_ms": -1}):
            with self.subTest(invalid=invalid), self.assertRaisesRegex(
                store.AssetPackageObservationError, "^invalid_package_observation$",
            ):
                self.history(**invalid)

    def test_expiry_stale_snapshot_and_lease_change_fail_with_no_receipt(self):
        self.add_observations_schema()
        offer = self.prepare()
        for invalid in ({"generation": 4}, {"saved_at_ms": 19}, {"saved_at_ms": offer.expires_at_ms}):
            with self.subTest(invalid=invalid), self.assertRaisesRegex(
                store.AssetPackageObservationError, "^stale_package_observation_approval$",
            ):
                self.commit(offer, **invalid)
        with patch.object(store, "monotonic_ns", return_value=offer.monotonic_deadline_ns):
            with self.assertRaisesRegex(store.AssetPackageObservationError, "^stale_package_observation_approval$"):
                self.commit(offer)
        guards = iter((True, True, False))
        with self.assertRaisesRegex(store.AssetPackageObservationError, "^package_observation_scope_changed$"):
            self.commit(offer, is_current=lambda: next(guards))
        self.assertIsNone(self.receipt(offer))
        self.assertEqual(self.history()["items"], [])
        with write_workspace(self.database) as connection:
            connection.execute("UPDATE assets SET hostname = 'changed' WHERE id = ?", (_OTHER,))
        with self.assertRaisesRegex(store.AssetPackageObservationError, "^stale_snapshot$"):
            self.commit(offer)
        self.assertIsNone(self.receipt(offer))

    def test_invalid_keys_times_and_foreign_scope_cannot_create_observations(self):
        self.add_observations_schema()
        for bad in ({"package_name": "@Wrong/Widget"}, {"version": "^1.2.3"},
                    {"version": "1.2.3-rc.1"}, {"observed_at_ms": True}, {"observed_at_ms": 21}):
            with self.subTest(invalid=bad), self.assertRaisesRegex(
                store.AssetPackageObservationError, "^invalid_package_observation$",
            ):
                self.prepare(**bad)
        offer = self.prepare()
        with self.assertRaisesRegex(store.AssetPackageObservationError, "^invalid_package_observation$"):
            self.receipt(offer, approval_id=str(uuid4()))
        foreign = str(uuid4())
        with write_workspace(self.database) as connection:
            connection.execute("INSERT INTO organizations (id, name, slug, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
                               (foreign, "Foreign", "foreign", "2026-01-01", "2026-01-01"))
            _insert_asset(connection, "foreign-asset", foreign)
            with self.assertRaisesRegex(store.AssetPackageObservationError, "^package_observation_scope_changed$"):
                store.read_asset_package_observation_receipt(
                    connection, replace(self.principal, installation_id=str(uuid4())), approval_id=offer.approval_id,
                    proposal_digest=offer.proposal_digest,
                )
        with self.assertRaisesRegex(store.AssetPackageObservationError, "^asset_not_in_snapshot$"):
            self.prepare(asset_id="foreign-asset")
        with self.assertRaisesRegex(store.AssetPackageObservationError, "^asset_not_in_snapshot$"):
            self.history(asset_id="foreign-asset")

    def test_old_cursor_excludes_rows_inserted_after_asset_deletion(self):
        self.add_observations_schema()
        older = self.commit(self.prepare(asset_id=_OTHER))
        newer = self.commit(self.prepare(asset_id=_OTHER))
        first_page = self.history(asset_id=_OTHER, limit=1)
        self.assertEqual(first_page["items"], [newer])
        cursor = first_page["next"]
        self.assertEqual(self.history(asset_id=_OTHER, before=cursor)["items"], [older])

        with write_workspace(self.database) as connection:
            org = self.principal.organization_id
            connection.execute("DELETE FROM assets WHERE id = ?", (_OTHER,))
            _insert_asset(connection, _OTHER, org)
            current_snapshot = build_stored_evidence_graph(**project_evidence_graph(connection, org)).snapshot_id
        replacement = self.commit(self.prepare(asset_id=_OTHER, snapshot_id=current_snapshot))
        self.assertEqual(self.history(asset_id=_OTHER)["items"], [replacement])
        self.assertEqual(self.history(asset_id=_OTHER, before=cursor)["items"], [])

    def test_capacity_refuses_new_attestation_and_owned_asset_deletion_cascades(self):
        self.add_observations_schema()
        first, second = self.prepare(asset_id=_OTHER), self.prepare()
        with patch.object(store, "_HISTORY_LIMIT", 1):
            committed = self.commit(first)
            with self.assertRaisesRegex(store.AssetPackageObservationError, "^package_observation_limit$"):
                self.commit(second)
            self.assertEqual(self.commit(first), committed)
            self.assertIsNone(self.receipt(second))
            with write_workspace(self.database) as connection:
                connection.execute("DELETE FROM assets WHERE id = ?", (_OTHER,))
            self.assertIsNone(self.receipt(first))
            with self.assertRaisesRegex(store.AssetPackageObservationError, "^asset_not_in_snapshot$"):
                self.history(asset_id=_OTHER)
            self.assertEqual(self.history()["items"], [])
