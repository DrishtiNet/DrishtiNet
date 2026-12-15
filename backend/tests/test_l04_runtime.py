"""
[INPUT]: Uses isolated Python processes, FastAPI TestClient, a synthetic broker session, and mock transports.
[OUTPUT]: Verifies desktop routes, exact model evaluation selectors, broker guards, runtime grants and legacy network denial.
[POS]: Exercises L04 without reading operator settings or contacting the network.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
import secrets
import subprocess
import sys
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

BACKEND = Path(__file__).resolve().parents[1]
PROBE_FILE = Path(__file__).resolve()
LOCAL_URL = "http://127.0.0.1"
FIXTURE_URL = "https://fixture.example.invalid"
FIXTURE_IP = "192.0.2.44"


def _desktop_probe():
    from fastapi.testclient import TestClient

    from app.config import get_settings
    from app.core.egress import EgressCapability, egress_allowed
    from app.local_runtime.broker_session import BrokerSession
    from app.main import _create_desktop_app

    checks = unittest.TestCase()
    settings = get_settings()
    session = BrokerSession(generation=1, token="a5" * 32)
    broker_headers = [
        ("Authorization", f"Bearer {session.token}"),
        ("X-Drishti-Generation", str(session.generation)),
    ]
    app = _create_desktop_app(session)
    checks.assertEqual(settings.app_env, "desktop-release")
    checks.assertEqual(settings.database_url, "sqlite:///:memory:")
    checks.assertFalse(settings.auto_seed or settings.demo_seed or settings.allow_register)
    checks.assertFalse(settings.cors_origin_list)
    checks.assertFalse(settings.nvidia_api_key or settings.telegram_bot_token)
    checks.assertFalse(any(egress_allowed(capability) for capability in EgressCapability))
    flow_path = "/desktop/v1/danie/peer-flow"
    rotation_path = "/desktop/v1/endpoint-peers/rotation"
    macos_private_paths = (
        "/desktop/v1/monitor/pause-audit",
        "/desktop/v1/evidence-graph/asset-package-review",
        "/desktop/v1/advisory/model-proposal",
        "/desktop/v1/asset-package-observations",
        "/desktop/v1/danie/counters-deferred",
    ) if sys.platform == "darwin" else ()
    expected_routes = {
        "/health": {"get"},
        "/desktop/v1/inventory": {"get"},
        "/desktop/v1/graph": {"get"},
        "/desktop/v1/forecast/preview": {"get"},
        "/desktop/v1/forecast/import": {"post"},
        "/desktop/v1/captures/preview-csv": {"post"},
        "/desktop/v1/report": {"get"},
        "/desktop/v1/monitor/identity": {"get"},
        "/desktop/v1/telemetry/batches": {"post"},
        "/desktop/v1/telemetry/recover": {"post"},
        "/desktop/v1/telemetry/coverage": {"get"},
        "/desktop/v1/telemetry/history": {"get"},
        "/desktop/v1/diagnostics": {"get"},
        "/desktop/v1/intel/status": {"get"},
        "/desktop/v1/intel/catalog": {"get"},
        "/desktop/v1/intel/import": {"post"},
        "/desktop/v1/intel/rollback": {"post"},
        "/desktop/v1/evidence-graph": {"get"},
        "/desktop/v1/evidence-graph/asset-detail": {"post"},
        "/desktop/v1/counterfactual/preview": {"post"},
        "/desktop/v1/counterfactual/cancel": {"post"},
        "/desktop/v1/captures/save": {"post"},
        "/desktop/v1/captures/history": {"post"},
        "/desktop/v1/topology-checkpoints/save": {"post"},
        "/desktop/v1/topology-checkpoints/list": {"post"},
        "/desktop/v1/topology-checkpoints/read": {"post"},
        "/desktop/v1/device-observations/save": {"post"},
        "/desktop/v1/device-observations/history": {"post"},
        "/desktop/v1/endpoint-peers/register": {"post"},
        "/desktop/v1/endpoint-peers/resolve": {"post"},
        "/desktop/v1/endpoint-peers/revoke": {"post"},
        "/desktop/v1/endpoint-peers/list": {"post"},
        rotation_path: {"post"},
        "/desktop/v1/analysis/url": {"post"},
        "/desktop/v1/analysis/configuration": {"post"},
        "/desktop/v1/live-flow-history/approve": {"post"},
        "/desktop/v1/live-flow-history/commit": {"post"},
        "/desktop/v1/live-flow-history/retire": {"post"},
        "/desktop/v1/live-flow-history/history": {"post"},
        "/desktop/v1/advisory/review": {"post"},
        "/desktop/v1/advisory/history": {"post"},
        "/desktop/v1/danie/runtime": {"post"},
        "/desktop/v1/danie/pairing": {"post"},
        "/desktop/v1/danie/monitoring": {"post"},
        "/desktop/v1/danie/counters": {"post"},
        "/desktop/v1/danie/reference": {"post"},
        flow_path: {"post"},
        "/desktop/v1/danie/peer-permission": {"post"},
        "/desktop/v1/danie/model": {"post"},
        "/desktop/v1/danie/incidents": {"post"},
        "/desktop/v1/danie/notifications": {"post"},
        "/desktop/v1/danie/flow": {"post"},
        "/desktop/v1/danie/graph": {"post"},
        "/desktop/v1/danie/prediction": {"post"},
        "/desktop/v1/danie/retention": {"post"},
        "/desktop/v1/danie/monitor": {"post"},
        "/desktop/v1/danie/incident": {"post"},
        "/desktop/v1/danie/review": {"post"},
    }
    expected_routes.update((path, {"post"}) for path in macos_private_paths)
    checks.assertEqual({path: set(methods) for path, methods in app.openapi()["paths"].items()}, expected_routes)

    with TestClient(app, base_url=LOCAL_URL, client=("127.0.0.1", 30000)) as client:
        for path, methods in expected_routes.items():
            for method in methods:
                with checks.subTest(path=path, method=method):
                    denied = client.request(method.upper(), path)
                    checks.assertEqual(denied.status_code, 401)
                    checks.assertEqual(denied.headers.get("Cache-Control"), "no-store")
        for path in (flow_path, rotation_path, *macos_private_paths):
            with checks.subTest(path=path, boundary="stale generation"):
                stale = client.post(path, headers=[broker_headers[0], ("X-Drishti-Generation", "2")], json={})
                checks.assertEqual(stale.status_code, 409)
                checks.assertEqual(stale.json()["error"]["code"], "stale_generation")
                checks.assertEqual(stale.headers.get("Cache-Control"), "no-store")
        if sys.platform == "darwin":
            model = "/desktop/v1/danie/model"
            selection = {"operation": "training_evaluate", "endpoint_id": "10000000-0000-4000-a000-000000000001",
                         "consent_id": "20000000-0000-4000-a000-000000000002"}
            old_shape = client.post(model, headers=broker_headers, json=selection)
            checks.assertEqual((old_shape.status_code, old_shape.json()["error"]["code"]),
                               (400, "invalid_danie_request"))
            exact = {**selection, "manifest_id": "a" * 64, "candidate_digest": "b" * 64}
            checks.assertEqual(client.post(model, headers=broker_headers, json=exact).status_code, 503)
        health = client.get("/health", headers=[*broker_headers, ("Host", "127.0.0.1:30000")])
        checks.assertEqual(health.status_code, 200)
        checks.assertEqual(health.headers.get("Cache-Control"), "no-store")
        checks.assertNotIn("access-control-allow-origin", health.headers)
        checks.assertEqual(health.json(), {
            "status": "ok",
            "service": "drishtinet",
            "version": app.version,
            "profile": "desktop-release",
            "ready": False,
            "egress": "offline",
            "generation": session.generation,
            "capabilities": {"workspace": False, "forecast": False, "monitoring": False},
        })
        for headers in (
            [("Host", "localhost")],
            [("Host", "127.0.0.1:65536")],
            [("Host", "127.0.0.1"), ("Host", "127.0.0.1")],
            [("Origin", "http://127.0.0.1")],
            [("Sec-Fetch-Site", "same-origin")],
            [("Forwarded", "for=127.0.0.1")],
            [("X-Forwarded-For", "127.0.0.1")],
        ):
            with checks.subTest(headers=headers):
                blocked = client.get("/health", headers=[*broker_headers, *headers])
                checks.assertEqual(blocked.status_code, 403, blocked.text)
                checks.assertNotIn("access-control-allow-origin", blocked.headers)
        for method, path in (
            ("GET", "/docs"),
            ("GET", "/redoc"),
            ("GET", "/openapi.json"),
            ("GET", "/health/"),
            ("GET", "/api/assets"),
            ("POST", "/api/auth/login"),
            ("POST", "/api/v1/forecast"),
            ("POST", "/api/live/discover"),
            ("POST", "/api/url-analyzer/analyze"),
        ):
            with checks.subTest(path=path):
                checks.assertEqual(client.request(method, path, headers=broker_headers).status_code, 404)
    with TestClient(app, base_url=LOCAL_URL, client=(FIXTURE_IP, 30000)) as remote:
        checks.assertEqual(remote.get("/health", headers=broker_headers).status_code, 403)
        for path in (flow_path, rotation_path, *macos_private_paths):
            with checks.subTest(path=path, boundary="remote client"):
                forbidden = remote.post(path, headers=broker_headers, json={})
                checks.assertEqual(forbidden.status_code, 403)
                checks.assertEqual(forbidden.headers.get("Cache-Control"), "no-store")

    for module in ("app.db", "app.models", "app.api.health", "app.services.telegram_alerts"):
        checks.assertNotIn(module, sys.modules)
    checks.assertEqual({file.name for file in Path.cwd().iterdir()}, {".env"})


def _egress_probe(expected_grants=""):
    from app.core.egress import EgressCapability, egress_allowed, require_egress
    from app.core.errors import ForbiddenError

    checks = unittest.TestCase()
    expected = set(expected_grants.split(",")) if expected_grants else set()
    actual = {capability.value for capability in EgressCapability if egress_allowed(capability)}
    checks.assertEqual(actual, expected)
    for capability in EgressCapability:
        if capability.value in expected:
            require_egress(capability)
        else:
            with checks.assertRaises(ForbiddenError):
                require_egress(capability)
    checks.assertFalse(egress_allowed("external-inference"))


def _provider_probe():
    from app.config import get_settings
    from app.services import telegram_alerts
    from app.services.ai import client as inference
    from app.services.deepscan import cve_lookup
    from app.services.urltrust import network, providers, whois_lookup

    checks = unittest.TestCase()
    settings = get_settings()
    completion = Mock(return_value=SimpleNamespace(choices=[SimpleNamespace(
        finish_reason="stop", message=SimpleNamespace(content='{"state":"mock-provider"}'),
    )]))
    sdk = Mock(return_value=SimpleNamespace(chat=SimpleNamespace(
        completions=SimpleNamespace(create=completion),
    )))
    fallback = {"state": "local"}
    with patch.dict(sys.modules, {"openai": SimpleNamespace(OpenAI=sdk)}):
        checks.assertEqual(inference.generate("Fixture", "{}", fallback=fallback), fallback)
        with patch.object(settings, "legacy_egress", "external-inference"):
            with patch.object(settings, "ai_mock", True):
                checks.assertEqual(inference.generate("Fixture", "{}", fallback=fallback), fallback)
                sdk.assert_not_called()
            actual = inference.generate("Fixture", "{}", fallback=fallback)
            checks.assertEqual(actual, {"state": "mock-provider"})
            sdk.assert_called_once()
            completion.assert_called_once()
        checks.assertIsNone(inference._get_client())
        checks.assertEqual(inference.generate("Fixture", "{}", fallback=fallback), fallback)
        completion.assert_called_once()

    worker = Mock()
    with (
        patch.object(telegram_alerts, "threading", SimpleNamespace(Thread=worker)),
        patch("urllib.request.urlopen") as send,
    ):
        telegram_alerts.start()
        checks.assertFalse(telegram_alerts.is_running())
        checks.assertFalse(telegram_alerts._send_telegram("fixture", "fixture", "fixture"))
        checks.assertFalse(telegram_alerts.notify_paired_device_packet_risk(
            "fixture", FIXTURE_IP, {}, bot_token="fixture", chat_id_conf="fixture",
        ))
        worker.assert_not_called()
        send.assert_not_called()

    whois = Mock()
    with (
        patch.dict(sys.modules, {"whois": SimpleNamespace(whois=whois)}),
        patch("socket.getaddrinfo") as resolve,
        patch("socket.create_connection") as connect,
        patch("httpx.Client") as http,
    ):
        checks.assertIsNone(network.resolve_dns("fixture.example.invalid"))
        checks.assertIsNone(network.inspect_tls("fixture.example.invalid"))
        checks.assertIsNone(network.http_probe(FIXTURE_URL))
        checks.assertIsNone(whois_lookup.domain_facts("fixture.example.invalid"))
        for operation, args in (
            (cve_lookup.fetch_nvd, ("fixture", "1.0")),
            (cve_lookup.fetch_nvd_cpe, ("cpe:2.3:a:fixture:fixture:1.0",)),
            (cve_lookup.fetch_vulners, ("fixture", "1.0")),
        ):
            result, reason = operation(*args, 0.1, "")
            checks.assertIsNone(result)
            checks.assertIn("policy", reason.lower())
        for grant in ("", "url-network", "external-intelligence"):
            with checks.subTest(grant=grant), patch.object(settings, "legacy_egress", grant):
                for provider in (providers.safe_browsing, providers.virustotal):
                    checks.assertFalse(provider(FIXTURE_URL)["configured"])
        whois.assert_not_called()
        resolve.assert_not_called()
        connect.assert_not_called()
        http.assert_not_called()
        http.return_value.__enter__.return_value.post.return_value = SimpleNamespace(
            status_code=200, json=lambda: {},
        )
        with patch.object(settings, "legacy_egress", "url-network,external-intelligence"):
            checks.assertTrue(providers.safe_browsing(FIXTURE_URL)["configured"])
            http.assert_called_once()
            http.return_value.__enter__.return_value.post.assert_called_once()


def _legacy_route_probe():
    from fastapi.testclient import TestClient

    from app.config import get_settings
    from app.core.errors import ForbiddenError
    from app.core.security import make_token
    from app.db import SessionLocal, engine
    from app.main import app
    from app.models import NetworkDevice, Organization, User
    from app.services import autoscan
    from app.services.deepscan import scanner
    from app.services.traffic import capture_adapter

    checks = unittest.TestCase()
    with ExitStack() as stack:
        stack.callback(engine.dispose)
        client = stack.enter_context(TestClient(app))
        with SessionLocal() as db:
            org = Organization(name="Fixture", slug="fixture")
            db.add(org)
            db.flush()
            user = User(org_id=org.id, role="admin", email="operator@example.invalid",
                        password_hash="unused-fixture-hash")
            device = NetworkDevice(org_id=org.id, ip=FIXTURE_IP)
            db.add_all([user, device])
            db.flush()
            headers = {"Authorization": f"Bearer {make_token(user.id, org.id, user.role)}"}
            device_id = device.id
            db.commit()

        sinks = (
            "socket.socket.connect", "socket.socket.connect_ex", "socket.getaddrinfo",
            "subprocess.run", "subprocess.check_output",
        )
        spies = [stack.enter_context(patch(sink)) for sink in sinks]
        capture_thread = Mock()
        stack.enter_context(patch.object(capture_adapter, "threading", SimpleNamespace(Thread=capture_thread)))
        for method, path, body in (
            ("POST", "/api/live/discover", {}),
            ("POST", "/api/live/deep-scan", {"ip": FIXTURE_IP, "consent": True}),
            ("POST", "/api/live/tracking/start", {"device_id": device_id, "ip": FIXTURE_IP}),
            ("POST", "/api/live/fleet/track-all", {}),
            ("POST", "/api/live/devices", {"devices": []}),
            ("PUT", "/api/live/autoscan", {"enabled": True}),
            ("POST", "/api/url-analyzer/analyze", {"url": FIXTURE_URL}),
        ):
            with checks.subTest(path=path):
                denied = client.request(method, path, headers=headers, json=body)
                checks.assertEqual(denied.status_code, 403, denied.text)

        for grant in ("", "legacy-active-scan,legacy-monitoring"):
            with patch.object(get_settings(), "legacy_egress", grant):
                response = client.get("/api/live/devices?refresh=true", headers=headers)
                checks.assertEqual(response.status_code, 200, response.text)
                checks.assertEqual([row["id"] for row in response.json()], [device_id])
        with checks.assertRaises(ForbiddenError):
            scanner.run_nmap(FIXTURE_IP, 0.1)
        checks.assertFalse(capture_adapter.TrafficVisibilityChecker.ping_device(FIXTURE_IP))
        checks.assertEqual(capture_adapter.harvest_unprivileged_live_connections(FIXTURE_IP), [])
        autoscan.start()
        checks.assertFalse(autoscan.is_running())
        for spy in spies:
            spy.assert_not_called()
        capture_thread.assert_not_called()


_PROBES = {
    "desktop": _desktop_probe,
    "grants": _egress_probe,
    "providers": _provider_probe,
    "legacy": _legacy_route_probe,
}


class RuntimePolicyTest(unittest.TestCase):
    def run_probe(self, probe, *arguments, dotenv=None, **overrides):
        with tempfile.TemporaryDirectory(prefix="drishtinet-l04-") as directory:
            workspace = Path(directory)
            if dotenv:
                (workspace / ".env").write_text(dotenv, encoding="utf-8")
            env = {
                "PYTHONPATH": str(BACKEND),
                "TMPDIR": directory,
                "APP_ENV": "development",
                "DATABASE_URL": f"sqlite:///{workspace / 'runtime.sqlite'}",
                "JWT_SECRET": secrets.token_urlsafe(32),
                "AUTO_SEED": "false",
                "DEMO_SEED": "false",
                **overrides,
            }
            return subprocess.run(
                [sys.executable, "-B", str(PROBE_FILE), probe, *arguments],
                cwd=workspace, env=env, capture_output=True, text=True, timeout=90,
            )

    def assert_probe_ok(self, completed):
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)

    def test_desktop_is_isolated_and_loopback_only(self):
        completed = self.run_probe(
            "desktop",
            dotenv="APP_ENV=production\nJWT_ACCESS_MINUTES=invalid\n",
            APP_ENV="desktop-release",
            JWT_ACCESS_MINUTES="invalid",
            AUTO_SEED="true",
            DEMO_SEED="true",
            ALLOW_REGISTER="true",
            CORS_ORIGINS="*",
            NVIDIA_API_KEY="synthetic",
            TELEGRAM_BOT_TOKEN="synthetic",
            LEGACY_EGRESS="external-inference,external-alerts,url-network,external-intelligence,"
                          "legacy-monitoring,legacy-active-scan",
        )
        self.assert_probe_ok(completed)

    def test_default_selective_and_production_grants(self):
        self.assert_probe_ok(self.run_probe("grants"))
        self.assert_probe_ok(self.run_probe(
            "grants", "external-inference,url-network", LEGACY_EGRESS=" external-inference, url-network ",
        ))
        self.assert_probe_ok(self.run_probe(
            "grants", APP_ENV="production", DATABASE_URL="postgresql://fixture.example.invalid/db",
            LEGACY_EGRESS="external-inference,url-network",
        ))
        for overrides, message in (
            ({"APP_ENV": "production"}, "database_url uses sqlite"),
            ({"LEGACY_EGRESS": "unknown-fixture-grant"}, "LEGACY_EGRESS contains an unknown capability"),
        ):
            with self.subTest(overrides=overrides):
                invalid = self.run_probe("grants", **overrides)
                self.assertNotEqual(invalid.returncode, 0)
                self.assertIn(message, invalid.stderr)

    def test_outbound_provider_guards_and_developer_opt_in(self):
        self.assert_probe_ok(self.run_probe(
            "providers", NVIDIA_API_KEY="synthetic", TELEGRAM_BOT_TOKEN="synthetic",
            TELEGRAM_CHAT_ID="synthetic", GOOGLE_SAFE_BROWSING_KEY="synthetic",
            VIRUSTOTAL_KEY="synthetic",
        ))

    def test_developer_inventory_is_read_only_and_active_routes_default_deny(self):
        self.assert_probe_ok(self.run_probe("legacy"))


if __name__ == "__main__":
    _PROBES[sys.argv[1]](*sys.argv[2:])
