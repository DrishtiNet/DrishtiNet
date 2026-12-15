"""
[INPUT]: Uses the broker-authenticated desktop app, a disposable workspace, and scoped stored graph fixtures.
[OUTPUT]: Verifies exact asset details, scoped reachability, and ephemeral version review against an active signed pack.
[POS]: Exercises the asset detail route through the desktop ASGI entry point.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

import json
import sys
import unittest
from base64 import b64encode
from dataclasses import replace
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

from app.local_runtime import desktop_intelligence_routes
from app.local_runtime.broker_session import BrokerSession
from app.local_runtime.paths import fcntl
from app.local_runtime.software_advisory_projection import SOFTWARE_PACKAGE_RANGES_SOURCE_ID
from app.local_runtime.workspace import write_workspace
from evidence_graph_fixtures import (
    CHAIN, ENTRY_A, EXPECTED_PATHS, FOREIGN_ENTRY, UNVALUED_TARGET, VALUED_TARGET, VIA_A, VIA_B,
    expected_snapshot, seed_evidence_graph,
)
from intel_pack_fixtures import CVE_ID, PACK_ID, SYNTHETIC_KEY_ID, SYNTHETIC_PUBLIC_KEY, make_payload, sign_pack
from test_l05_desktop import _desktop_client

_GRAPH = "/desktop/v1/evidence-graph"
_ASSET_DETAIL = f"{_GRAPH}/asset-detail"
_PACKAGE_REVIEW = f"{_GRAPH}/asset-package-review"
_JSON = {"Content-Type": "application/json"}


def _range_source(**overrides):
    return json.dumps([{"cve_id": CVE_ID, "ecosystem": "npm", "package_name": "@fixture/widget",
                        "lower": "1.2.0", "upper": "2.0.0", **overrides}]).encode("utf-8")


@unittest.skipIf(fcntl is None, "Requires POSIX workspace leases")
class AssetDetailRouteTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(TemporaryDirectory(prefix="drishtinet-asset-detail-"))
        root = Path(directory).resolve() / "primary"
        session = BrokerSession(generation=3, token="a" * 64)
        with patch.dict("os.environ", {"APP_ENV": "desktop-release"}):
            from app.main import _create_desktop_app

        self.app = _create_desktop_app(session)
        self.enterContext(patch("app.main.get_settings", return_value=SimpleNamespace(desktop_data_root=root)))
        self.client = self.enterContext(_desktop_client(self.app, session))
        self.assertTrue(self.client.get("/health").json()["ready"])
        self.principal = self.app.state.workspace.principal
        seed_evidence_graph(self.app.state.workspace_database, self.principal.organization_id)
        self.frame = {"asset_id": VIA_A, "snapshot_id": expected_snapshot()["snapshot_id"]}

    def assert_error(self, response, status, code, message="Local intelligence operation failed"):
        self.assertEqual(response.status_code, status, response.text)
        self.assertEqual(response.headers["cache-control"], "no-store")
        self.assertEqual(response.json(), {"error": {"code": code, "message": message}})

    def expected_evidence(self):
        return {
            "provenance": {
                "source": "stored_evidence_graph",
                "workspace_id": self.principal.workspace_id,
                "schema_version": 1,
                "snapshot_id": self.frame["snapshot_id"],
                "observed_at_ms": None,
            },
            "coverage": None,
            "nodes_truncated": False,
            "edges_truncated": False,
        }

    def test_selected_asset_uses_current_graph_and_preserves_unknowns(self):
        graph_response = self.client.get(_GRAPH)
        self.assertEqual(graph_response.status_code, 200, graph_response.text)
        graph = graph_response.json()
        self.assertEqual(graph["graph"], expected_snapshot())
        self.assertEqual(graph["reachability"], {
            "paths": [{"source_id": path[0], "target_id": path[-1], "asset_ids": list(path)} for path in EXPECTED_PATHS],
            "truncated": True,
        })
        self.assertEqual(graph["financial"], {
            "currency": "USD", "loss_fraction_bps": 10000, "quantified_targets": 1,
            "unvalued_targets": 9, "exposure_cents": "125050",
        })

        response = self.client.post(_ASSET_DETAIL, json=self.frame)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.headers["cache-control"], "no-store")
        self.assertEqual(response.json(), {
            **self.expected_evidence(),
            "status": "found",
            "asset_id": VIA_A,
            "asset": {
                "asset_id": VIA_A, "label": VIA_A, "kind": "server",
                "recorded_exposed": False, "asset_value_cents": None,
            },
            "connections": [edge for edge in expected_snapshot()["edges"] if VIA_A in (
                edge["source_id"], edge["target_id"],
            )],
            "connections_truncated": False,
            "advisories": {"items": [], "truncated": False},
            "reachability": {
                "targets": [
                    {"asset_id": ENTRY_A, "hops": 1}, {"asset_id": VIA_B, "hops": 2},
                    {"asset_id": VALUED_TARGET, "hops": 1}, {"asset_id": UNVALUED_TARGET, "hops": 2},
                    *({"asset_id": target, "hops": index} for index, target in enumerate(CHAIN[:5], 2)),
                ],
                "truncated": True,
            },
        })

    def test_asset_outside_workspace_returns_typed_missing_result(self):
        response = self.client.post(_ASSET_DETAIL, json={**self.frame, "asset_id": FOREIGN_ENTRY})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.headers["cache-control"], "no-store")
        self.assertEqual(response.json(), {
            **self.expected_evidence(),
            "status": "missing",
            "asset_id": FOREIGN_ENTRY,
            "reason": "asset_not_in_snapshot",
        })

    def test_changed_topology_rejects_previous_snapshot(self):
        with write_workspace(self.app.state.workspace_database) as connection:
            connection.execute("DELETE FROM connections WHERE from_asset_id = ?", (VIA_A,))

        response = self.client.post(_ASSET_DETAIL, json=self.frame)
        self.assert_error(response, 412, "stale_snapshot")

    def test_workspace_or_lease_replaced_during_graph_read_rejects_publication(self):
        read_graph = desktop_intelligence_routes._read_graph
        with BytesIO() as replacement_lease:
            for attribute, replacement in (
                ("workspace", replace(self.app.state.workspace)),
                ("workspace_writer_lease", replacement_lease),
            ):
                def retire_during_read(*args):
                    graph = read_graph(*args)
                    setattr(self.app.state, attribute, replacement)
                    return graph

                with (
                    self.subTest(attribute=attribute),
                    patch.object(self.app.state, attribute, getattr(self.app.state, attribute)),
                    patch.object(desktop_intelligence_routes, "_read_graph", side_effect=retire_during_read),
                ):
                    response = self.client.post(_ASSET_DETAIL, json=self.frame)
                    self.assert_error(response, 503, "workspace_unavailable", "Local workspace is unavailable")

    def test_invalid_framing_is_rejected_before_a_graph_read(self):
        raw = json.dumps(self.frame).encode("utf-8")
        limit = desktop_intelligence_routes._MAX_ASSET_DETAIL_REQUEST_BYTES
        cases = (
            (raw, {}, 415, "invalid_content_type"),
            (raw, {**_JSON, "Content-Length": "1"}, 400, "invalid_frame"),
            (raw, {**_JSON, "Transfer-Encoding": "chunked"}, 400, "invalid_frame"),
            (b"", {**_JSON, "Content-Length": "0"}, 400, "invalid_frame_size"),
            (raw.ljust(limit + 1), _JSON, 413, "invalid_frame_size"),
        )
        invalid_objects = (
            b"[", b"[]", b'{"asset_id":"\xff"}',
            raw[:-1] + rb',"\u0061sset_id":"duplicate"}',
            *(json.dumps(payload).encode("utf-8") for payload in (
                {"asset_id": VIA_A},
                {**self.frame, "workspace_id": "supplied-scope"},
                {**self.frame, "asset_id": True},
                {**self.frame, "asset_id": ""},
                {**self.frame, "asset_id": "a" * 129},
                {**self.frame, "asset_id": "\ud800"},
                {**self.frame, "snapshot_id": "A" * 64},
                {**self.frame, "snapshot_id": "a" * 63},
            )),
        )
        with patch.object(desktop_intelligence_routes, "_read_graph") as read_graph:
            for body, headers, status, code in (
                *cases, *((body, _JSON, 400, "invalid_asset_detail_request") for body in invalid_objects),
            ):
                with self.subTest(body=body[:100], headers=headers):
                    response = self.client.post(_ASSET_DETAIL, content=body, headers=headers)
                    self.assert_error(response, status, code)
            read_graph.assert_not_called()

    def package_request(self, source=None, **overrides):
        if source is None:
            source = _range_source()
        return {**self.frame, "package_name": "@fixture/widget", "version": "1.2.0",
                "range_source_b64": b64encode(source).decode("ascii"), **overrides}

    def activate_package(self, source=None, *, revision=1, expires_at="2099-02-01T00:00:00Z"):
        payload = make_payload(revision=revision, created_at="2020-01-01T00:00:00Z", expires_at=expires_at)
        if source is not None:
            payload["sources"].append({"source_id": SOFTWARE_PACKAGE_RANGES_SOURCE_ID,
                                       "sha256": sha256(source).hexdigest()})
        response = self.client.post("/desktop/v1/intel/import", content=sign_pack(payload),
                                    headers={"Content-Type": "application/octet-stream"})
        self.assertEqual(response.status_code, 200, response.text)

    @unittest.skipUnless(sys.platform == "darwin", "macOS broker operation")
    @patch("app.local_runtime.intel_pack_service._trusted_keys", return_value={SYNTHETIC_KEY_ID: SYNTHETIC_PUBLIC_KEY})
    def test_review_reports_signed_range_and_transient_supplied_version_without_writes(self, _keys):
        ranges = _range_source()
        self.activate_package(ranges)
        paths = self.app.state.workspace_paths
        before = (paths.database.read_bytes(), (paths.workspace_dir / "intel-packs" / "active.json").read_bytes())
        for version, applicability in (("1.2.0", "range_match"), ("2.0.0", None), (None, "version_unknown")):
            with self.subTest(version=version):
                response = self.client.post(_PACKAGE_REVIEW, json=self.package_request(ranges, version=version))
                self.assertEqual(response.status_code, 200, response.text)
                self.assertEqual(response.headers["cache-control"], "no-store")
                review = response.json()
                self.assertEqual(set(review), {"status", "runtime_generation", "asset_id", "snapshot_id",
                                              "observation", "pack", "advisories", "truncated"})
                self.assertEqual({key: review[key] for key in self.frame}, self.frame)
                self.assertEqual(review["status"], "reviewed")
                self.assertEqual(review["runtime_generation"], 3)
                observed_at = review["observation"].pop("reviewed_at_ms")
                self.assertGreater(observed_at, 0)
                self.assertEqual(review["observation"], {"source": "operator_supplied", "ecosystem": "npm",
                                                        "package_name": "@fixture/widget", "version": version})
                self.assertRegex(review["pack"].pop("payload_sha256"), r"^[0-9a-f]{64}$")
                self.assertEqual(review["pack"], {"pack_id": PACK_ID, "revision": "1", "status": "fresh",
                                                 "signing_key_id": SYNTHETIC_KEY_ID,
                                                 "range_source_sha256": sha256(ranges).hexdigest()})
                self.assertEqual(review["advisories"], [{"cve_id": CVE_ID, "applicability": applicability}] if applicability else [])
                self.assertNotIn(self.principal.workspace_id, response.text)
                self.assertNotIn(self.package_request()["range_source_b64"], response.text)
        self.assertEqual(before, (paths.database.read_bytes(), (paths.workspace_dir / "intel-packs" / "active.json").read_bytes()))

    @unittest.skipUnless(sys.platform == "darwin", "macOS broker operation")
    @patch("app.local_runtime.intel_pack_service._trusted_keys", return_value={SYNTHETIC_KEY_ID: SYNTHETIC_PUBLIC_KEY})
    def test_only_the_active_pack_digest_authorizes_range_parsing(self, _keys):
        ranges = _range_source()
        self.assert_error(self.client.post(_PACKAGE_REVIEW, json=self.package_request()), 503, "intel_pack_missing")
        self.activate_package(ranges, expires_at="2021-01-08T00:00:00Z")
        result = self.client.post(_PACKAGE_REVIEW, json=self.package_request()).json()
        self.assertEqual(result["pack"]["status"], "stale")
        self.assertEqual(result["advisories"], [{"cve_id": CVE_ID, "applicability": "range_match"}])
        invalid = b"not-json-secret-sentinel"
        with patch("app.local_runtime.software_advisory_projection._RANGE_SOURCE") as parser:
            response = self.client.post(_PACKAGE_REVIEW, json=self.package_request(invalid))
            self.assert_error(response, 422, "unbound_package_ranges")
            parser.validate_python.assert_not_called()
        response = self.client.post(_PACKAGE_REVIEW, json=self.package_request(ranges, version="latest"))
        self.assert_error(response, 400, "invalid_asset_package_review_request")
        foreign_advisory = _range_source(cve_id="CVE-2099-900099")
        self.activate_package(foreign_advisory, revision=2)
        self.assert_error(self.client.post(_PACKAGE_REVIEW, json=self.package_request(foreign_advisory)), 422, "invalid_package_ranges")
        self.assert_error(self.client.post(_PACKAGE_REVIEW, json=self.package_request()), 422, "unbound_package_ranges")
        self.assertEqual(self.client.post("/desktop/v1/intel/rollback").status_code, 200)
        self.assert_error(self.client.post(_PACKAGE_REVIEW, json=self.package_request(foreign_advisory)), 422, "unbound_package_ranges")
        with patch("app.local_runtime.intel_pack_service._trusted_keys", return_value={}):
            self.assert_error(self.client.post(_PACKAGE_REVIEW, json=self.package_request()), 503, "intel_pack_trust_unconfigured")
        pack_directory = self.app.state.workspace_paths.workspace_dir / "intel-packs"
        pointer = json.loads((pack_directory / "active.json").read_bytes())
        (pack_directory / f"{pointer['active']['sha256']}.pack").write_bytes(invalid)
        self.assert_error(self.client.post(_PACKAGE_REVIEW, json=self.package_request()), 503, "intel_pack_unavailable")

    @unittest.skipUnless(sys.platform == "darwin", "macOS broker operation")
    def test_package_review_rejects_broker_scope_and_request_errors_before_pack_access(self):
        frame = self.package_request()
        with patch.object(desktop_intelligence_routes, "read_verified_intel_pack") as load_pack:
            for fields, status, error in (
                ({"asset_id": FOREIGN_ENTRY}, 404, "asset_not_in_snapshot"),
                ({"snapshot_id": "a" * 64}, 412, "stale_snapshot"),
                ({"workspace_id": "foreign"}, 400, "invalid_asset_package_review_request"),
                ({"package_name": "@fixture/Widget"}, 400, "invalid_asset_package_review_request"),
                ({"version": True}, 400, "invalid_asset_package_review_request"),
                ({"version": "1.2.0-rc.1"}, 400, "invalid_asset_package_review_request"),
                ({"range_source_b64": "YR=="}, 400, "invalid_asset_package_review_request"),
                ({"range_source_b64": "A" * (desktop_intelligence_routes._MAX_PACKAGE_REVIEW_REQUEST_BYTES + 1)}, 413, "invalid_frame_size"),
            ):
                with self.subTest(fields=tuple(fields)):
                    self.assert_error(self.client.post(_PACKAGE_REVIEW, json={**frame, **fields}), status, error)
            self.assert_error(self.client.post(_PACKAGE_REVIEW, json=frame, headers={"Authorization": ""}),
                              401, "unauthorized", "Broker authentication required")
            self.assert_error(self.client.post(_PACKAGE_REVIEW, json=frame, headers={"X-Drishti-Generation": "2"}),
                              409, "stale_generation", "Engine generation has changed")
            with patch.object(self.app.state, "recovered_workspace", True):
                self.assert_error(self.client.post(_PACKAGE_REVIEW, json=frame), 403, "asset_package_primary_workspace_required")
            with desktop_intelligence_routes._pack_write:
                self.assert_error(self.client.post(_PACKAGE_REVIEW, json=frame), 429, "intel_pack_busy")
            load_pack.assert_not_called()

    @unittest.skipUnless(sys.platform == "darwin", "macOS broker operation")
    @patch("app.local_runtime.intel_pack_service._trusted_keys", return_value={SYNTHETIC_KEY_ID: SYNTHETIC_PUBLIC_KEY})
    def test_package_review_discards_a_reply_after_workspace_or_topology_changes(self, _keys):
        self.activate_package(_range_source())
        check = desktop_intelligence_routes.project_software_advisories

        def retire_workspace(**arguments):
            self.app.state.workspace_reader = None
            return check(**arguments)

        with (patch.object(self.app.state, "workspace_reader", self.app.state.workspace_reader),
              patch.object(desktop_intelligence_routes, "project_software_advisories", side_effect=retire_workspace)):
            self.assert_error(self.client.post(_PACKAGE_REVIEW, json=self.package_request()),
                              503, "workspace_unavailable", "Local workspace is unavailable")

        def change_topology(**arguments):
            with write_workspace(self.app.state.workspace_database) as connection:
                connection.execute("DELETE FROM connections WHERE from_asset_id = ?", (VIA_A,))
            return check(**arguments)

        with patch.object(desktop_intelligence_routes, "project_software_advisories", side_effect=change_topology):
            self.assert_error(self.client.post(_PACKAGE_REVIEW, json=self.package_request()), 412, "stale_snapshot")
