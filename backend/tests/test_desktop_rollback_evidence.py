"""
[INPUT]: Uses disposable primary and recovery databases, a synthetic broker session, and signed L16 fixtures.
[OUTPUT]: Exercises live lease scope, broker admission, strict framing, capture pack receipts and independent replay principal reads.
[POS]: Covers the private ASGI route without starting the native broker or capture helper.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
import json
import tempfile
import unittest
from contextlib import contextmanager
from dataclasses import asdict
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from uuid import uuid4

from app.local_runtime.broker_session import BrokerSession
from app.local_runtime.intel_pack_contract import decode_intel_pack
from app.local_runtime.intel_pack_signature import verify_intel_pack_envelope
from app.local_runtime.intel_pack_store import IntelPackIdentity, IntelPackStore
from app.local_runtime.paths import WorkspacePathError, WorkspacePaths, fcntl
from app.local_runtime.workspace import open_workspace, restore_backup
from intel_pack_fixtures import PACK_ID, SYNTHETIC_KEY_ID, SYNTHETIC_PUBLIC_KEY, rollback_packs
from test_l05_desktop import _desktop_client

_ROUTE = "/desktop/v1/rollback/evidence"
_ROOTS = {SYNTHETIC_KEY_ID: SYNTHETIC_PUBLIC_KEY}
_REQUEST = {"version": 1, "pack_roots": {SYNTHETIC_KEY_ID: SYNTHETIC_PUBLIC_KEY.hex()}}


def _pack_identity(envelope: bytes) -> IntelPackIdentity:
    verified = verify_intel_pack_envelope(envelope, _ROOTS)
    pack = decode_intel_pack(verified.payload)
    return IntelPackIdentity(pack.pack_id, pack.revision, sha256(envelope).hexdigest())


def _pack_receipt(role: str, revision: int, envelope: bytes) -> dict:
    return {
        "role": role,
        "pack_id": PACK_ID,
        "revision": revision,
        "signing_key_id": SYNTHETIC_KEY_ID,
        "byte_count": len(envelope),
        "sha256": sha256(envelope).hexdigest(),
    }


@unittest.skipIf(fcntl is None, "Requires POSIX workspace leases")
class DesktopRollbackEvidenceTest(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(tempfile.TemporaryDirectory(prefix="desktop-rollback-evidence-"))
        self.primary = WorkspacePaths.from_root(Path(directory).resolve() / "primary")
        self.session = BrokerSession(generation=3, token="a" * 64)
        with open_workspace(self.primary.root) as workspace:
            self.primary_workspace = workspace

    @contextmanager
    def client(self, paths=None, *, recovered=False, platform="darwin"):
        with patch.dict("os.environ", {"APP_ENV": "desktop-release"}):
            from app.main import _create_desktop_app

        with patch("app.main.sys", SimpleNamespace(platform=platform)):
            app = _create_desktop_app(self.session, recovered_workspace=recovered)
        root = (paths or self.primary).root
        with (
            patch("app.main.get_settings", return_value=SimpleNamespace(desktop_data_root=root)),
            _desktop_client(app, self.session) as client,
        ):
            yield client, app

    def assert_receipt(self, response, workspace, packs):
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.headers["cache-control"], "no-store")
        self.assertEqual(response.json(), {
            "version": 1,
            "scope": asdict(workspace.principal),
            "schema_version": workspace.schema_version,
            "packs": packs,
        })

    def assert_rejected(self, response, status, code):
        self.assertEqual(response.status_code, status, response.text)
        self.assertEqual(response.headers["cache-control"], "no-store")
        self.assertEqual(set(response.json()), {"error"})
        self.assertEqual(response.json()["error"]["code"], code)

    def test_primary_returns_exact_roles_under_its_live_lease(self):
        prior, active = rollback_packs()
        active += b"\n"
        store = IntelPackStore(self.primary, _pack_identity)
        with self.primary.acquire_writer():
            store.activate(prior)
            store.activate(active)
        with self.client() as (client, app):
            lease = app.state.workspace_writer_lease
            self.assert_receipt(client.post(_ROUTE, json=_REQUEST), self.primary_workspace, [
                _pack_receipt("active", 2, active),
                _pack_receipt("prior", 1, prior),
            ])
            with self.assertRaisesRegex(WorkspacePathError, "already has a writer"):
                self.primary.acquire_writer()
            foreign = WorkspacePaths.from_root(self.primary.root.with_name("foreign"))
            foreign.prepare()
            with foreign.acquire_writer() as other_lease, patch.object(app.state, "workspace_writer_lease", other_lease):
                self.assert_rejected(client.post(_ROUTE, json=_REQUEST), 503, "rollback_evidence_unavailable")
        self.assertIsNone(app.state.workspace_writer_lease)
        self.assertTrue(lease.closed)
        with self.primary.acquire_writer():
            pass

    def test_recovered_receipt_uses_the_selected_backup_point(self):
        source = WorkspacePaths.from_root(self.primary.root.with_name("backup-source"))
        with open_workspace(source.root) as recovered_workspace:
            pass
        self.assertNotEqual(recovered_workspace.principal, self.primary_workspace.principal)
        recoveries = self.primary.root / "recoveries"
        recoveries.mkdir(mode=0o700)
        recovered = WorkspacePaths.from_root(recoveries / str(uuid4()))
        restore_backup(source.database, recovered.root)
        prior, _ = rollback_packs()
        with recovered.acquire_writer():
            IntelPackStore(recovered, _pack_identity).activate(prior)
        original = recovered.database.read_bytes()
        with self.client(recovered, recovered=True) as (client, _):
            replay_source = client.post(_ROUTE, json={"version": 2})
            self.assertEqual(replay_source.status_code, 200, replay_source.text)
            self.assertEqual(replay_source.json(), {"version": 2, "scope": asdict(recovered_workspace.principal)})
            self.assert_receipt(client.post(_ROUTE, json=_REQUEST), recovered_workspace, [
                _pack_receipt("active", 1, prior),
            ])
        self.assertEqual(recovered.database.read_bytes(), original)
        self.assertFalse((self.primary.workspace_dir / "intel-packs").exists())

    def test_broker_guard_rejects_authentication_and_generation_before_body(self):
        with self.client() as (client, _):
            for headers, status, code in (
                ({"Authorization": ""}, 401, "unauthorized"),
                ({"Authorization": "Bearer " + "b" * 64}, 401, "unauthorized"),
                ({"X-Drishti-Generation": "2"}, 409, "stale_generation"),
                ({"Origin": "https://fixture.invalid"}, 403, "forbidden"),
            ):
                with self.subTest(code=code):
                    self.assert_rejected(client.post(_ROUTE, headers=headers, content=b"{"), status, code)

    def test_verified_absence_keeps_pack_storage_untouched(self):
        with self.client() as (client, _):
            self.assert_receipt(
                client.post(_ROUTE, json={"version": 1, "pack_roots": {}}), self.primary_workspace, [],
            )
        self.assertFalse((self.primary.workspace_dir / "intel-packs").exists())

    def test_replay_principal_is_independent_of_current_pack_signer(self):
        prior, _ = rollback_packs()
        with self.primary.acquire_writer():
            IntelPackStore(self.primary, _pack_identity).activate(prior)
        with self.client() as (client, app):
            self.assert_rejected(client.post(_ROUTE, json={"version": 1, "pack_roots": {}}),
                                 503, "rollback_evidence_unavailable")
            request = {"version": 2}
            receipt = client.post(_ROUTE, json=request)
            self.assertEqual(receipt.status_code, 200, receipt.text)
            self.assertEqual(receipt.headers["cache-control"], "no-store")
            self.assertEqual(receipt.json(), {"version": 2, "scope": asdict(self.primary_workspace.principal)})
            foreign = WorkspacePaths.from_root(self.primary.root.with_name("foreign"))
            foreign.prepare()
            with foreign.acquire_writer() as lease, patch.object(app.state, "workspace_writer_lease", lease):
                self.assert_rejected(client.post(_ROUTE, json=request), 503, "rollback_evidence_unavailable")

    def test_wrong_roots_and_missing_or_changed_envelopes_fail_closed(self):
        prior, active = rollback_packs()
        store = IntelPackStore(self.primary, _pack_identity)
        with self.primary.acquire_writer():
            store.activate(prior)
            store.activate(active)

        directory = self.primary.workspace_dir / "intel-packs"
        prior_file = directory / f"{sha256(prior).hexdigest()}.pack"
        active_file = directory / f"{sha256(active).hexdigest()}.pack"
        with self.client() as (client, _):
            self.assert_rejected(
                client.post(_ROUTE, json={"version": 1, "pack_roots": {SYNTHETIC_KEY_ID: "00" * 32}}),
                503, "rollback_evidence_unavailable",
            )
            prior_file.write_bytes(prior + b"\n")
            self.assert_rejected(client.post(_ROUTE, json=_REQUEST), 503, "rollback_evidence_unavailable")
            prior_file.unlink()
            self.assert_rejected(client.post(_ROUTE, json=_REQUEST), 503, "rollback_evidence_unavailable")
            prior_file.write_bytes(prior)
            prior_file.chmod(0o600)
            active_file.unlink()
            self.assert_rejected(client.post(_ROUTE, json=_REQUEST), 503, "rollback_evidence_unavailable")

    def test_request_rejects_invalid_fields_and_enforces_byte_limit(self):
        duplicated_roots = b'{"version":1,"pack_roots":{"x":"%s","x":"%s"}}' % (b"a" * 64, b"a" * 64)
        malformed = (
            b"", b"{", b"\xff", b"[]", b'{"version":1}', b'{"version":NaN,"pack_roots":{}}',
            b'{"version":1,"version":1,"pack_roots":{}}', duplicated_roots,
            b'{"version":1,"pack_roots":{}} {}',
        )
        for request in (
            {**_REQUEST, "workspace_root": "/private/fixture"},
            {**_REQUEST, "version": True},
            {**_REQUEST, "version": 1.0},
            {**_REQUEST, "version": 2},
            {"version": 2.0},
            {**_REQUEST, "pack_roots": []},
            {**_REQUEST, "pack_roots": {"key": "A" * 64}},
            {**_REQUEST, "pack_roots": {"-key": "a" * 64}},
            {**_REQUEST, "pack_roots": {f"key-{i}": "a" * 64 for i in range(17)}},
        ):
            malformed += (json.dumps(request).encode("utf-8"),)

        with self.client() as (client, _):
            for body in malformed:
                with self.subTest(body=body[:80]):
                    self.assert_rejected(
                        client.post(_ROUTE, content=body), 400, "invalid_rollback_evidence_request",
                    )
            at_limit = b'{"version":1,"pack_roots":{}}'.ljust(4096)
            self.assert_receipt(client.post(_ROUTE, content=at_limit), self.primary_workspace, [])
            self.assert_rejected(
                client.post(_ROUTE, content=iter((at_limit, b" "))), 413, "rollback_evidence_too_large",
            )

    def test_endpoint_is_excluded_from_windows_and_other_desktop_platforms(self):
        with patch.dict("os.environ", {"APP_ENV": "desktop-release"}):
            from app.main import _create_desktop_app

        for platform in ("win32", "linux"):
            with self.subTest(platform=platform):
                with patch("app.main.sys", SimpleNamespace(platform=platform)):
                    app = _create_desktop_app(self.session)
                client = _desktop_client(app, self.session)
                self.addCleanup(client.close)
                self.assertEqual(client.post(_ROUTE, json=_REQUEST).status_code, 404)
