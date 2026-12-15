"""
[INPUT]: Uses the desktop authentication middleware, a synthetic session, and a disposable workspace lease.
[OUTPUT]: Exercises fixed analysis frames, scope rechecks, redaction, and absence of writes.
[POS]: Mounts only the offline analysis router for in-process ASGI requests.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

import json
import unittest
from contextlib import ExitStack, contextmanager
from dataclasses import replace
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

from fastapi import FastAPI

from app.local_runtime import offline_analysis_routes
from app.local_runtime.broker_session import BrokerSession
from app.local_runtime.offline_configuration_analysis import MAX_CONFIGURATION_SNAPSHOT_BYTES
from app.local_runtime.offline_url_trust import MAX_URL_LENGTH
from app.local_runtime.paths import fcntl
from app.local_runtime.workspace import _open_workspace_with_lease
from test_l05_desktop import _desktop_client

_URL = "/desktop/v1/analysis/url"
_CONFIGURATION = "/desktop/v1/analysis/configuration"
_REQUESTS = ((_URL, {"url": "https://example.test"}), (_CONFIGURATION, {"version": 1}))
_JSON = {"Content-Type": "application/json"}


@unittest.skipIf(fcntl is None, "Requires POSIX workspace leases")
class OfflineAnalysisRouteTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(TemporaryDirectory(prefix="drishtinet-offline-analysis-"))
        self.root = Path(directory).resolve() / "primary"
        self.session = BrokerSession(generation=3, token="a" * 64)

    @contextmanager
    def client(self, *, ready=True):
        with patch.dict("os.environ", {"APP_ENV": "desktop-release"}):
            from app.main import _guard_desktop_request

        app = FastAPI(openapi_url=None, redirect_slashes=False)
        app.state.broker_session = self.session
        app.middleware("http")(_guard_desktop_request)
        app.include_router(offline_analysis_routes.router)
        with ExitStack() as resources:
            workspace, lease = (
                resources.enter_context(_open_workspace_with_lease(self.root)) if ready else (None, None)
            )
            app.state.workspace = workspace
            app.state.workspace_writer_lease = lease
            client = resources.enter_context(_desktop_client(app, self.session))
            yield client, app

    def assert_error(self, response, status, code, message):
        self.assertEqual(response.status_code, status, response.text)
        self.assertEqual(response.headers["cache-control"], "no-store")
        self.assertEqual(response.json(), {"error": {"code": code, "message": message}})

    def assert_unavailable(self, response):
        self.assert_error(response, 503, "workspace_unavailable", "Local workspace is unavailable")

    def test_desktop_app_uses_both_offline_analysis_routes_from_a_ready_workspace(self):
        with patch.dict("os.environ", {"APP_ENV": "desktop-release"}):
            from app.main import _create_desktop_app

        app = _create_desktop_app(self.session)
        with (
            patch("app.main.get_settings", return_value=SimpleNamespace(desktop_data_root=self.root)),
            _desktop_client(app, self.session) as client,
        ):
            self.assertTrue(client.get("/health").json()["ready"])
            url = client.post(_URL, json={"url": "https://user:secret@example.test/path"})
            self.assertEqual(url.status_code, 200)
            self.assertEqual(url.json()["canonical_host"], "example.test")
            self.assertEqual(url.json()["destination_reachability"], "unavailable")
            self.assertNotIn("secret", url.text)
            configuration = client.post(_CONFIGURATION, json={"version": 1, "firewall_enabled": False})
            self.assertEqual(configuration.status_code, 200)
            self.assertEqual(configuration.json()["findings"][-1]["status"], "finding")

    def test_guard_rejects_missing_authentication_and_wrong_generation_before_body(self):
        with self.client() as (client, _):
            for path, _ in _REQUESTS:
                with self.subTest(path=path):
                    self.assert_error(
                        client.post(path, headers={"Authorization": ""}, content=b"{"),
                        401, "unauthorized", "Broker authentication required",
                    )
                    self.assert_error(
                        client.post(path, headers={"X-Drishti-Generation": "2"}, content=b"{"),
                        409, "stale_generation", "Engine generation has changed",
                    )

    def test_unready_workspace_and_missing_or_closed_lease_are_rejected(self):
        with self.client(ready=False) as (client, _):
            for path, _ in _REQUESTS:
                self.assert_unavailable(client.post(path, content=b"{"))

        closed_lease = BytesIO()
        closed_lease.close()
        with self.client() as (client, app):
            for lease in (None, closed_lease):
                with patch.object(app.state, "workspace_writer_lease", lease):
                    for path, payload in _REQUESTS:
                        self.assert_unavailable(client.post(path, json=payload))

    def test_scope_must_remain_current_across_the_body_read(self):
        read_body = offline_analysis_routes._read_body
        with self.client() as (client, app), BytesIO() as other_lease:
            for attribute, replacement in (
                ("workspace", replace(app.state.workspace)),
                ("workspace_writer_lease", other_lease),
            ):
                async def replace_during_read(*args, attribute=attribute, replacement=replacement):
                    raw = await read_body(*args)
                    setattr(app.state, attribute, replacement)
                    return raw

                for path, payload in _REQUESTS:
                    with (
                        self.subTest(path=path, attribute=attribute),
                        patch.object(app.state, attribute, getattr(app.state, attribute)),
                        patch.object(offline_analysis_routes, "_read_body", replace_during_read),
                    ):
                        self.assert_unavailable(client.post(path, json=payload))

    def test_fixed_frame_errors_and_byte_limits(self):
        with self.client() as (client, _):
            for path, payload, limit in (
                (_URL, _REQUESTS[0][1], offline_analysis_routes.MAX_URL_REQUEST_BYTES),
                (_CONFIGURATION, _REQUESTS[1][1], MAX_CONFIGURATION_SNAPSHOT_BYTES),
            ):
                raw = json.dumps(payload).encode("utf-8")
                with self.subTest(path=path):
                    self.assert_error(
                        client.post(path, content=raw), 415, "invalid_content_type", "Invalid content type",
                    )
                    self.assert_error(
                        client.post(path, content=raw, headers={**_JSON, "Content-Length": "1"}),
                        400, "invalid_frame", "Invalid frame",
                    )
                    self.assert_error(
                        client.post(path, content=b"", headers={**_JSON, "Content-Length": "0"}),
                        400, "invalid_frame_size", "Invalid frame size",
                    )
                    boundary = raw.ljust(limit)
                    self.assertEqual(client.post(path, content=boundary, headers=_JSON).status_code, 200)
                    self.assert_error(
                        client.post(path, content=boundary + b" ", headers=_JSON),
                        413, "invalid_frame_size", "Invalid frame size",
                    )

    def test_invalid_inputs_return_fixed_errors(self):
        with self.client() as (client, _):
            for path, code, message, invalid_frames in (
                (_URL, "invalid_url_analysis_request", "Invalid URL analysis request", (
                    b"[", b'[ ["url", "https://example.test"] ]', b'{"url":true}',
                    b'{"url":"https://example.test","scope":"private-marker"}',
                    rb'{"url":"https://example.test","\u0075rl":"private-marker"}',
                    b'{"url":"ftp://private-marker.example"}', b'{"url":"\xff"}',
                )),
                (_CONFIGURATION, "invalid_configuration_analysis_request", "Invalid configuration analysis request", (
                    b"[", b'{"snapshot":{"version":1}}', b'{"version":2}',
                    b'{"version":1,"host":"private-marker"}', b'{"version":1,"version":1}',
                    b'{"version":1,"update_policy":"\xff"}',
                )),
            ):
                for frame in invalid_frames:
                    with self.subTest(path=path, frame=frame):
                        self.assert_error(client.post(path, content=frame, headers=_JSON), 400, code, message)

    def test_url_frame_accepts_a_max_length_url_with_escaped_unicode(self):
        prefix = "https://example.test/"
        url = prefix + "😀" * (MAX_URL_LENGTH - len(prefix))
        raw = json.dumps({"url": url}, ensure_ascii=True).encode("utf-8")
        with self.client() as (client, _):
            response = client.post(_URL, content=raw, headers=_JSON)
            self.assertEqual(response.status_code, 200, response.text)
            self.assertEqual(response.json()["canonical_host"], "example.test")

    def test_ready_results_are_redacted_and_leave_workspace_files_untouched(self):
        def workspace_files():
            return {
                path.relative_to(self.root): path.read_bytes() if path.is_file() else None
                for path in self.root.rglob("*")
            }

        with self.client() as (client, _):
            before = workspace_files()
            url = "https://user-secret:pass-secret@BÜCHER.example:443/path-secret?q=query-secret#fragment-secret"
            result = client.post(_URL, json={"url": url})
            self.assertEqual(result.status_code, 200, result.text)
            self.assertEqual(result.headers["cache-control"], "no-store")
            self.assertEqual(result.json(), {
                "scheme": "https", "canonical_host": "xn--bcher-kva.example", "port": 443,
                "ip_version": None, "has_unicode_labels": True, "has_punycode_labels": False,
                "has_userinfo": True, "reputation": "unavailable", "destination_reachability": "unavailable",
            })
            configuration = client.post(_CONFIGURATION, json={"version": 1, "firewall_enabled": True})
            self.assertEqual(configuration.status_code, 200, configuration.text)
            self.assertEqual(configuration.headers["cache-control"], "no-store")
            self.assertEqual(configuration.json(), {"version": 1, "source": "declared_snapshot", "findings": [
                {"code": "host_update_policy", "status": "unknown", "remediation_hint": None,
                 "evidence": "The snapshot leaves the update policy unknown."},
                {"code": "host_disk_encryption", "status": "unknown", "remediation_hint": None,
                 "evidence": "The snapshot leaves the disk encryption state unknown."},
                {"code": "host_firewall", "status": "passed", "remediation_hint": None,
                 "evidence": "The snapshot declares that the host firewall is enabled."},
            ]})
            self.assertEqual(workspace_files(), before)
