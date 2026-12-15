"""
[INPUT]: Uses the desktop broker app, synthetic credentials, and disposable primary workspaces.
[OUTPUT]: Exercises peer admission, scoped listing, committed rotation, credential-bound revocation, retry and rollback.
[POS]: Tests the private routes through ASGI with the live workspace lease held by the fixture.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

import base64
import hashlib
import unittest
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from time import time_ns

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from types import SimpleNamespace
from unittest.mock import patch, sentinel
from uuid import uuid4

from app.local_runtime.broker_session import BrokerSession
from app.local_runtime.paths import WorkspacePaths, fcntl
from app.local_runtime.recovery_open import _open_recovered_workspace_with_lease
from app.local_runtime.workspace import restore_backup, write_workspace
from test_endpoint_peer_registry import _binding, _deny_commit
from test_l05_desktop import _desktop_client

_ROUTE = "/desktop/v1/endpoint-peers"
_MODULE = "app.local_runtime.endpoint_peer_routes"
_INVALID = "invalid_endpoint_peer_request"
_ROTATION = f"{_ROUTE}/rotation"


def _rotation_binding():
    signer = ec.generate_private_key(ec.SECP256R1())
    der = signer.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    return signer, {"public_key_der": base64.b64encode(der).decode("ascii"), "fingerprint": hashlib.sha256(der).hexdigest()}


def _rotation_commit(endpoint_id, offer, old, new, key):
    transcript = base64.b64decode(offer["transcript"], validate=True)
    algorithm = ec.ECDSA(hashes.SHA256())
    return {
        "operation": "commit", "endpoint_id": endpoint_id, "nonce": offer["nonce"],
        "replacement_key": key["public_key_der"],
        "current_signature": base64.b64encode(old.sign(transcript, algorithm)).decode("ascii"),
        "replacement_signature": base64.b64encode(new.sign(transcript, algorithm)).decode("ascii"),
    }


def _registration(index=0):
    der, fingerprint = _binding(index)
    return {"public_key_der": base64.b64encode(der).decode("ascii"), "fingerprint": fingerprint.hex()}


@unittest.skipIf(fcntl is None, "Requires POSIX workspace leases")
class EndpointPeerRouteTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(TemporaryDirectory(prefix="drishtinet-endpoint-peer-routes-"))
        self.paths = WorkspacePaths.from_root(Path(directory).resolve() / "primary")
        self.session = BrokerSession(generation=3, token="a" * 64)
        self.registration = _registration()
        self.lookup = {"fingerprint": self.registration["fingerprint"]}

    @contextmanager
    def client(self, *, paths=None, recovered=False, paired=None):
        with patch.dict("os.environ", {"APP_ENV": "desktop-release"}):
            from app.main import _create_desktop_app

        app = _create_desktop_app(self.session, recovered_workspace=recovered, paired_recovery_activation=paired)
        with (
            patch("app.main.get_settings", return_value=SimpleNamespace(desktop_data_root=(paths or self.paths).root)),
            _desktop_client(app, self.session) as client,
        ):
            yield client, app

    def assert_error(self, response, status, code):
        self.assertEqual(response.status_code, status, response.text)
        self.assertEqual(response.headers["cache-control"], "no-store")
        self.assertEqual(set(response.json()), {"error"})
        self.assertEqual(set(response.json()["error"]), {"code", "message"})
        self.assertEqual(response.json()["error"]["code"], code)

    def test_broker_authentication_and_lease_precede_all_operations(self):
        with self.client() as (client, app):
            for operation in ("register", "resolve", "revoke", "list", "rotation"):
                with self.subTest(operation=operation):
                    route = f"{_ROUTE}/{operation}"
                    missing = client.build_request("POST", route, content=b"{")
                    del missing.headers["authorization"]
                    self.assert_error(client.send(missing), 401, "unauthorized")
                    stale = client.post(route, content=b"{", headers={"X-Drishti-Generation": "2"})
                    self.assert_error(stale, 409, "stale_generation")
                    renderer = client.post(route, content=b"{", headers={"Origin": "https://fixture.invalid"})
                    self.assert_error(renderer, 403, "forbidden")
                    with patch.object(app.state, "workspace_writer_lease", None):
                        self.assert_error(client.post(route, content=b"{"), 503, "workspace_unavailable")

    def test_list_returns_empty_then_ordered_active_and_revoked_summaries(self):
        route = f"{_ROUTE}/list"
        other_registration = _registration(1)
        with self.client() as (client, _):
            empty = client.post(route, json={})
            self.assertEqual(empty.status_code, 200, empty.text)
            self.assertEqual(empty.headers["cache-control"], "no-store")
            self.assertEqual(empty.json(), {"peers": []})

            with patch(f"{_MODULE}.time_ns", return_value=100_000_000):
                active = client.post(f"{_ROUTE}/register", json=self.registration)
            with patch(f"{_MODULE}.time_ns", return_value=200_000_000):
                revoked = client.post(f"{_ROUTE}/register", json=other_registration)
            self.assertEqual(active.status_code, 200, active.text)
            self.assertEqual(revoked.status_code, 200, revoked.text)
            active_peer = active.json()
            revoked_peer = revoked.json()
            with patch(f"{_MODULE}.time_ns", return_value=300_000_000):
                response = client.post(f"{_ROUTE}/revoke", json={
                    "endpoint_id": revoked_peer["endpoint_id"], "fingerprint": revoked_peer["fingerprint"],
                })
                self.assertEqual(response.status_code, 200, response.text)

            listed = client.post(route, json={})
            self.assertEqual(listed.status_code, 200, listed.text)
            self.assertEqual(listed.headers["cache-control"], "no-store")
            self.assertEqual(listed.json(), {"peers": [
                {
                    "endpoint_id": revoked_peer["endpoint_id"],
                    "fingerprint": other_registration["fingerprint"],
                    "enrolled_at_ms": 200,
                    "revoked_at_ms": 300,
                },
                {
                    "endpoint_id": active_peer["endpoint_id"],
                    "fingerprint": self.lookup["fingerprint"],
                    "enrolled_at_ms": 100,
                    "revoked_at_ms": None,
                },
            ]})

    def test_list_rejects_workspace_principal_mismatch(self):
        with self.client() as (client, app):
            workspace = app.state.workspace
            foreign = replace(workspace.principal, organization_id=str(uuid4()))
            with patch.object(app.state, "workspace", replace(workspace, principal=foreign)):
                self.assert_error(client.post(f"{_ROUTE}/list", json={}), 503, "workspace_unavailable")

    def test_exact_retry_and_revocation_keep_first_committed_times(self):
        with self.client() as (client, _), patch(f"{_MODULE}.time_ns", return_value=100_000_000):
            saved = client.post(f"{_ROUTE}/register", json=self.registration)
            self.assertEqual(saved.status_code, 200, saved.text)
            self.assertEqual(saved.headers["cache-control"], "no-store")
            binding = saved.json()
            self.assertEqual(set(binding), {"endpoint_id", "fingerprint", "enrolled_at_ms"})
            self.assertEqual(binding["fingerprint"], self.lookup["fingerprint"])
            self.assertEqual(binding["enrolled_at_ms"], 100)
        endpoint = {"endpoint_id": binding["endpoint_id"], "fingerprint": binding["fingerprint"]}

        with self.client() as (client, _), patch(f"{_MODULE}.time_ns", return_value=200_000_000):
            self.assertEqual(client.post(f"{_ROUTE}/register", json=self.registration).json(), binding)
            self.assertEqual(client.post(f"{_ROUTE}/resolve", json=self.lookup).json(), binding)
            self.assert_error(client.post(f"{_ROUTE}/revoke", json={"endpoint_id": binding["endpoint_id"]}),
                              400, "invalid_endpoint_peer_request")
            missing = client.post(f"{_ROUTE}/revoke", json={**endpoint, "endpoint_id": str(uuid4())})
            self.assert_error(missing, 404, "endpoint_peer_not_found")
            revoked = client.post(f"{_ROUTE}/revoke", json=endpoint)
            self.assertEqual(revoked.status_code, 200, revoked.text)
            self.assertEqual(revoked.json(), {**endpoint, "revoked_at_ms": 200})

        with self.client() as (client, _), patch(f"{_MODULE}.time_ns", return_value=300_000_000):
            self.assertEqual(client.post(f"{_ROUTE}/revoke", json=endpoint).json(), revoked.json())
            self.assert_error(client.post(f"{_ROUTE}/resolve", json=self.lookup), 404, "endpoint_peer_not_found")
            self.assert_error(client.post(f"{_ROUTE}/register", json=self.registration), 409, "endpoint_peer_revoked")

    def test_lease_retirement_during_body_admission_blocks_list_and_registration(self):
        from app.local_runtime.endpoint_peer_routes import _read_body

        with self.client() as (client, app):
            lease = app.state.workspace_writer_lease

            async def retire_during_read(*args):
                raw = await _read_body(*args)
                app.state.workspace_writer_lease = None
                return raw

            for operation, payload in (("register", self.registration), ("list", {})):
                with self.subTest(operation=operation):
                    try:
                        with patch(f"{_MODULE}._read_body", retire_during_read):
                            response = client.post(f"{_ROUTE}/{operation}", json=payload)
                            self.assert_error(response, 503, "workspace_unavailable")
                    finally:
                        app.state.workspace_writer_lease = lease
            self.assert_error(client.post(f"{_ROUTE}/resolve", json=self.lookup), 404, "endpoint_peer_not_found")

    def test_list_rejects_workspace_or_lease_replacement_after_read(self):
        with self.client() as (client, app):
            reader = app.state.workspace_reader
            for attribute, replacement in (
                ("workspace", replace(app.state.workspace)),
                ("workspace_writer_lease", SimpleNamespace(closed=False)),
            ):
                @contextmanager
                def replace_after_read(attribute=attribute, replacement=replacement):
                    with reader() as connection:
                        yield connection
                    setattr(app.state, attribute, replacement)

                with self.subTest(attribute=attribute):
                    original = getattr(app.state, attribute)
                    try:
                        with patch.object(app.state, "workspace_reader", replace_after_read):
                            self.assert_error(client.post(f"{_ROUTE}/list", json={}), 503, "workspace_unavailable")
                    finally:
                        setattr(app.state, attribute, original)

    def test_recovered_and_paired_recovery_deny_an_existing_binding(self):
        with self.client() as (client, _):
            saved = client.post(f"{_ROUTE}/register", json=self.registration)
            self.assertEqual(saved.status_code, 200, saved.text)
            endpoint = {"endpoint_id": saved.json()["endpoint_id"], "fingerprint": saved.json()["fingerprint"]}

        recovery_root = self.paths.root / "recoveries"
        recovery_root.mkdir(mode=0o700)
        paths = WorkspacePaths.from_root(recovery_root / str(uuid4()))
        restore_backup(self.paths.database, paths.root)

        @contextmanager
        def open_paired_fixture(root, activation):
            self.assertIs(activation, sentinel.paired_activation)
            with _open_recovered_workspace_with_lease(root) as (workspace, lease):
                yield paths, workspace, lease

        with patch(
            "app.local_runtime.paired_rollback.startup_activation.open_paired_recovery_workspace", open_paired_fixture,
        ):
            for mode in ({"recovered": True}, {"paired": sentinel.paired_activation}):
                with self.subTest(mode=mode), self.client(paths=paths, **mode) as (client, _):
                    self.assertTrue(client.get("/health").json()["ready"])
                    for operation, payload in (
                        ("register", self.registration), ("resolve", self.lookup), ("revoke", endpoint), ("list", {}),
                    ):
                        response = client.post(f"{_ROUTE}/{operation}", json=payload)
                        self.assert_error(response, 403, "endpoint_peer_reauthorization_required")

    def test_malformed_payloads_and_frames_are_rejected(self):
        encoded = self.registration["public_key_der"]
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        noncanonical = encoded[:-2] + alphabet[alphabet.index(encoded[-2]) + 1] + "="
        invalid_der = b"invalid SubjectPublicKeyInfo"
        invalid_uuids = ("AAAAAAAA-AAAA-4AAA-AAAA-AAAAAAAAAAAA", "{aaaaaaaa-aaaa-4aaa-aaaa-aaaaaaaaaaaa}")
        with self.client() as (client, _):
            for operation, payload in (
                ("register", self.lookup),
                ("register", {**self.registration, "enrolled_at_ms": 1}),
                ("register", {**self.registration, "public_key_der": encoded.rstrip("=")}),
                ("register", {**self.registration, "public_key_der": noncanonical}),
                ("register", {**self.registration, "public_key_der": encoded + "\n"}),
                ("register", {**self.registration, "public_key_der": "é"}),
                ("register", {**self.registration, "fingerprint": "0" * 64}),
                ("register", {"public_key_der": base64.b64encode(invalid_der).decode("ascii"),
                              "fingerprint": hashlib.sha256(invalid_der).hexdigest()}),
                ("resolve", {"fingerprint": "A" * 64}),
                ("resolve", {"fingerprint": "a" * 63 + " "}),
                ("resolve", {"fingerprint": 1}),
                ("resolve", {**self.lookup, "workspace_id": str(uuid4())}),
                ("revoke", {"endpoint_id": invalid_uuids[0], **self.lookup}),
                ("revoke", {"endpoint_id": invalid_uuids[1], **self.lookup}),
                ("revoke", {"endpoint_id": str(uuid4()), "fingerprint": "A" * 64}),
                ("revoke", {"endpoint_id": str(uuid4()), "fingerprint": "q" * 64}),
                ("revoke", {"endpoint_id": str(uuid4()), **self.lookup, "revoked_at_ms": 1}),
                ("revoke", []),
                ("list", {"organization_id": str(uuid4())}),
                ("list", []),
            ):
                with self.subTest(operation=operation, payload=payload):
                    self.assert_error(client.post(f"{_ROUTE}/{operation}", json=payload), 400, _INVALID)

            headers = {"Content-Type": "application/json"}
            for operation, duplicate, limit in (
                ("register", b'{"public_key_der":"a","public_key_der":"b"}', 8192),
                ("resolve", rb'{"fingerprint":"a","\u0066ingerprint":"b"}', 256),
                ("revoke", b'{"endpoint_id":"a","endpoint_id":"b"}', 256),
                ("list", b'{"extra":1,"extra":2}', 256),
            ):
                route = f"{_ROUTE}/{operation}"
                with self.subTest(operation=operation):
                    self.assert_error(client.post(route, content=duplicate, headers=headers), 400, _INVALID)
                    oversized = client.post(route, content=b" " * (limit + 1), headers=headers)
                    self.assert_error(oversized, 413, "invalid_frame_size")

            route = f"{_ROUTE}/resolve"
            self.assert_error(client.post(route, content=b"\xff", headers=headers), 400, _INVALID)
            wrong_size = client.post(route, content=b"{}", headers={**headers, "Content-Length": "1"})
            self.assert_error(wrong_size, 400, "invalid_frame")
            self.assert_error(client.post(route, content=b"{}"), 415, "invalid_content_type")
            self.assert_error(client.post(route, json=self.lookup), 404, "endpoint_peer_not_found")

            route = f"{_ROUTE}/list"
            for malformed in (b"{", b"null", b"{}{}", b"\xff"):
                with self.subTest(malformed=malformed):
                    self.assert_error(client.post(route, content=malformed, headers=headers), 400, _INVALID)
            self.assert_error(client.post(route, content=b"{}"), 415, "invalid_content_type")
            maximum = client.post(route, content=b"{}" + b" " * 254, headers=headers)
            self.assertEqual(maximum.status_code, 200, maximum.text)

    def test_failed_commit_returns_no_confirmation_and_rolls_back_both_writes(self):
        @contextmanager
        def failing_writer(database):
            with write_workspace(database) as connection:
                connection.set_authorizer(_deny_commit)
                yield connection

        other = _registration(1)
        with self.client() as (client, _):
            saved = client.post(f"{_ROUTE}/register", json=self.registration)
            self.assertEqual(saved.status_code, 200, saved.text)
            endpoint = {"endpoint_id": saved.json()["endpoint_id"], "fingerprint": saved.json()["fingerprint"]}
            with patch(f"{_MODULE}.write_workspace", failing_writer):
                self.assert_error(client.post(f"{_ROUTE}/register", json=other), 503, "workspace_unavailable")
                self.assert_error(client.post(f"{_ROUTE}/revoke", json=endpoint), 503, "workspace_unavailable")

        with self.client() as (client, _):
            missing = client.post(f"{_ROUTE}/resolve", json={"fingerprint": other["fingerprint"]})
            self.assert_error(missing, 404, "endpoint_peer_not_found")
            self.assertEqual(client.post(f"{_ROUTE}/resolve", json=self.lookup).json(), saved.json())

    def test_rotation_commits_exactly_once_and_reconciles_after_broker_replacement(self):
        old, original = _rotation_binding()
        new, replacement = _rotation_binding()
        with self.client() as (client, app):
            peer = client.post(f"{_ROUTE}/register", json=original)
            self.assertEqual(peer.status_code, 200, peer.text)
            endpoint = {"endpoint_id": peer.json()["endpoint_id"]}
            selection = {
                **endpoint, "current_fingerprint": original["fingerprint"],
                "replacement_fingerprint": replacement["fingerprint"],
            }
            runtime = app.state.danie_runtime
            with write_workspace(app.state.workspace_database) as writer:
                now = time_ns() // 1_000_000
                for action in ("authorize_host", "authorize_endpoint"):
                    runtime.authorize(writer, endpoint["endpoint_id"], action,
                                      os_permission="granted", source_state="counter_only", now_ms=now)
                row = writer.execute(
                    "SELECT fingerprint, retired_at_ms FROM danie_authorization_period WHERE endpoint_id = ?",
                    (endpoint["endpoint_id"],),
                ).fetchone()
                self.assertEqual(tuple(row), (bytes.fromhex(original["fingerprint"]), None))
            request = {"operation": "offer", **selection}
            offered = client.post(_ROTATION, json=request)
            self.assertEqual(offered.status_code, 200, offered.text)
            offer = offered.json()
            self.assertEqual(client.post(_ROTATION, json=request).json(), offer)
            conflicting = {**request, "replacement_fingerprint": "a" * 64}
            self.assert_error(client.post(_ROTATION, json=conflicting), 409, "endpoint_peer_rotation_conflict")
            commit = _rotation_commit(endpoint["endpoint_id"], offer, old, new, replacement)

            @contextmanager
            def failing_writer(database):
                with write_workspace(database) as writer:
                    writer.set_authorizer(_deny_commit)
                    yield writer

            with patch("app.local_runtime.endpoint_rotation_routes.write_workspace", failing_writer):
                self.assert_error(client.post(_ROTATION, json=commit), 503, "workspace_unavailable")
            self.assert_error(client.post(_ROTATION, json={"operation": "receipt", **selection}), 404, "missing_rotation_receipt")
            with write_workspace(app.state.workspace_database) as writer:
                self.assertEqual(writer.execute(
                    "SELECT retired_at_ms FROM danie_authorization_period WHERE endpoint_id = ?",
                    (endpoint["endpoint_id"],),
                ).fetchone()[0], None)
            response = client.post(_ROTATION, json=commit)
            self.assertEqual(response.status_code, 200, response.text)
            receipt = response.json()
            self.assertEqual(client.post(_ROTATION, json=commit).json(), receipt)
            self.assertEqual(client.post(f"{_ROUTE}/resolve", json={"fingerprint": replacement["fingerprint"]}).json()["endpoint_id"], endpoint["endpoint_id"])
            self.assert_error(client.post(f"{_ROUTE}/resolve", json={"fingerprint": original["fingerprint"]}), 404, "endpoint_peer_not_found")
            with write_workspace(app.state.workspace_database) as writer:
                row = writer.execute(
                    "SELECT fingerprint, retired_at_ms FROM danie_authorization_period WHERE endpoint_id = ?",
                    (endpoint["endpoint_id"],),
                ).fetchone()
                self.assertEqual(tuple(row), (bytes.fromhex(original["fingerprint"]), receipt["rotated_at_ms"]))
                self.assertEqual(runtime.status(writer, endpoint["endpoint_id"])["state"], "enrolled_not_authorized")
                self.assertEqual(writer.execute("SELECT count(*) FROM endpoint_peer_retirements").fetchone()[0], 1)
        self.session = replace(self.session, generation=4)
        with self.client() as (client, _):
            self.assert_error(client.post(_ROTATION, json=commit), 409, "endpoint_peer_rotation_conflict")
            self.assertEqual(client.post(_ROTATION, json={"operation": "receipt", **selection}).json(),
                             {**receipt, "runtime_generation": 4})
            stale = client.post(f"{_ROUTE}/revoke", json={**endpoint, "fingerprint": original["fingerprint"]})
            self.assert_error(stale, 412, "endpoint_peer_credential_changed")
            active = client.post(f"{_ROUTE}/list", json={}).json()["peers"]
            self.assertEqual([(row["fingerprint"], row["revoked_at_ms"]) for row in active],
                             [(replacement["fingerprint"], None)])
            current = {**endpoint, "fingerprint": replacement["fingerprint"]}
            revoked_at = receipt["rotated_at_ms"] + 1
            with patch(f"{_MODULE}.time_ns", return_value=revoked_at * 1_000_000):
                revoked = client.post(f"{_ROUTE}/revoke", json=current)
            self.assertEqual(revoked.status_code, 200, revoked.text)
            self.assertEqual(revoked.json(), {**current, "revoked_at_ms": revoked_at})
            self.assertEqual(client.post(f"{_ROUTE}/revoke", json=current).json(), revoked.json())
            self.assert_error(client.post(f"{_ROUTE}/revoke", json={**endpoint, "fingerprint": original["fingerprint"]}),
                              412, "endpoint_peer_credential_changed")
            self.assert_error(client.post(_ROTATION, json={"operation": "receipt", **selection}), 404, "missing_rotation_receipt")

    def test_rotation_rejects_missing_proof_and_expiry_without_replacing_active_key(self):
        old, original = _rotation_binding()
        new, replacement = _rotation_binding()
        with self.client() as (client, _):
            peer = client.post(f"{_ROUTE}/register", json=original).json()
            endpoint = {"endpoint_id": peer["endpoint_id"]}
            request = {"operation": "offer", **endpoint,
                       "current_fingerprint": original["fingerprint"], "replacement_fingerprint": replacement["fingerprint"]}
            self.assert_error(client.post(_ROTATION, json={**request, "confirmed": True}), 400, "invalid_endpoint_peer_rotation")
            stale = client.post(_ROTATION, json=request, headers={"X-Drishti-Generation": "2"})
            self.assert_error(stale, 409, "stale_generation")
            with patch("app.local_runtime.endpoint_rotation_routes.monotonic_ns", return_value=1_000_000):
                offer = client.post(_ROTATION, json=request).json()
                commit = _rotation_commit(endpoint["endpoint_id"], offer, old, new, replacement)
                invalid = {**commit, "replacement_signature": commit["current_signature"]}
                self.assert_error(client.post(_ROTATION, json=invalid), 400, "invalid_endpoint_peer_rotation")
            with patch("app.local_runtime.endpoint_rotation_routes.monotonic_ns", return_value=61_000_000_000):
                self.assert_error(client.post(_ROTATION, json=commit), 409, "endpoint_peer_rotation_conflict")
            self.assertEqual(client.post(_ROTATION, json={"operation": "describe", **endpoint}).json()["fingerprint"], original["fingerprint"])
            self.assert_error(client.post(f"{_ROUTE}/resolve", json={"fingerprint": replacement["fingerprint"]}), 404, "endpoint_peer_not_found")
