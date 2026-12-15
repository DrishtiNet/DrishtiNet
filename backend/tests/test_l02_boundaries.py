"""Defensive L02 and L03 regression checks against local fixtures.

[INPUT]: FastAPI TestClient, a disposable SQLite database, and mocked collector transport.
[OUTPUT]: Checks ingest identity and size, organization and path scope, bounded staging, and forecast isolation.
[POS]: Shares one isolated application across the API boundary and forecast regression checks.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
import asyncio
import importlib.util
import os
import secrets
import sys
import tempfile
import unittest
from contextlib import ExitStack, chdir
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from urllib.error import HTTPError

import httpx
from fastapi.testclient import TestClient

FORECAST_ROUTE = "/api/v1/forecast"
EMPTY_CAPTURE = Path(__file__).resolve().parents[1] / "test_data" / "edge_cases" / "empty.csv"


def fixture_forecast(affected_hosts=()):
    return {
        "risk_score": 0.95,
        "threat_probability": None,
        "prediction_confidence": 0.9,
        "calibration_status": "uncalibrated",
        "graph_coverage": "unavailable",
        "risk_level": "HIGH",
        "predicted_tactic": "TA0002",
        "rollout_steps": [{
            "step": 1,
            "predicted_class": "EXECUTION",
            "probability": 0.9,
            "threat_score": 0.95,
            "prediction_confidence": 0.9,
            "confidence_raw": 0.9,
            "latent_vector": [],
            "mitre": {
                "technique_id": "T1059",
                "technique_name": "Command and Scripting Interpreter",
                "tactic_id": "TA0002",
                "tactic": "TA0002",
                "risk_level": "High",
                "url": "https://attack.mitre.org/techniques/T1059/",
            },
        }],
        "attribution": {"method": "gradient_saliency", "status": "unavailable", "features": [], "step": 1},
        "recommended_action": "NONE",
        "affected_hosts": list(affected_hosts),
        "mitre_techniques": ["T1059"],
    }


def forecast_row_counts():
    from app.db import SessionLocal
    from app.models import ForecastJob, RemediationAction
    from sqlalchemy import func, select

    with SessionLocal() as db:
        return (
            db.scalar(select(func.count()).select_from(ForecastJob)),
            db.scalar(select(func.count()).select_from(RemediationAction)),
        )


class LocalBoundariesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if any(name == "app" or name.startswith("app.") for name in sys.modules):
            raise RuntimeError("L02 checks require a fresh Python process before app import")
        stack = ExitStack()
        cls.addClassCleanup(stack.close)
        cls.workspace = Path(stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        stack.enter_context(chdir(cls.workspace))
        stack.enter_context(patch.dict(os.environ, {
            "APP_ENV": "development",
            "AUTO_SEED": "false",
            "DATABASE_URL": f"sqlite:///{(cls.workspace / 'boundaries.sqlite').as_posix()}",
            "JWT_SECRET": secrets.token_urlsafe(32),
        }, clear=True))
        stack.enter_context(patch.object(tempfile, "tempdir", str(cls.workspace)))

        from app.core.security import make_token
        from app.db import SessionLocal, engine
        from app.main import app
        from app.models import Asset, Organization, User

        stack.callback(engine.dispose)
        cls.app = app
        cls.client = stack.enter_context(TestClient(app, raise_server_exceptions=False))
        with SessionLocal() as db:
            for label in ("first", "second"):
                org = Organization(name=label, slug=label)
                db.add(org)
                db.flush()
                asset = Asset(org_id=org.id, hostname=f"{label}.invalid", ip="203.0.113.70")
                db.add(asset)
                db.flush()
                setattr(cls, f"{label}_asset", asset.id)
                for role in ("admin", "viewer"):
                    user = User(org_id=org.id, role=role, email=f"{label}-{role}@example.invalid",
                                password_hash="unused-fixture-hash")
                    db.add(user)
                    db.flush()
                    setattr(cls, f"{label}_{role}", {"Authorization": f"Bearer {make_token(user.id, org.id, role)}"})
            db.commit()

    def test_ingest_requires_active_machine_and_workspace(self):
        from app.db import SessionLocal
        from app.models import Agent, Asset, Organization, Scan
        from sqlalchemy import select

        first = self.client.post("/api/org/agent-token", headers=self.first_admin)
        second = self.client.post("/api/org/agent-token", headers=self.second_admin)
        self.assertEqual((first.status_code, second.status_code), (200, 200))
        token = first.json()["token"]
        headers = {"Authorization": f"Bearer {token}"}
        data = {
            "agent_id": first.json()["agent_key"], "org_slug": "first",
            "collected_at": "2026-11-28T00:00:00Z",
            "host": {"hostname": "machine.invalid", "ip": "203.0.113.71"},
        }
        for identity in ({}, self.first_admin, {"Authorization": "Bearer invalid-fixture-token"}):
            self.assertEqual(self.client.post("/api/ingest", headers=identity, json=data).status_code, 401)
        self.assertEqual(self.client.post("/api/ingest", headers=headers, json={}).status_code, 422)
        foreign = self.client.post("/api/ingest", headers=headers, json={**data, "org_slug": "second"})
        self.assertEqual(foreign.status_code, 403)
        accepted = self.client.post("/api/ingest", headers=headers, json=data)
        self.assertEqual(accepted.status_code, 202, accepted.text)
        self.assertEqual(accepted.json()["status"], "accepted")
        with SessionLocal() as db:
            asset = db.get(Asset, accepted.json()["asset_id"])
            self.assertEqual(db.get(Organization, asset.org_id).slug, "first")
            scan = db.scalar(select(Scan).where(Scan.org_id == asset.org_id, Scan.target == asset.ip))
            self.assertIsNotNone(scan.completed_at)
            self.assertEqual(scan.result_json, {"asset_count": 1, "vuln_count": 0})
            agent = db.scalar(select(Agent).where(Agent.agent_key == first.json()["agent_key"]))
            agent.status = "disabled"
            db.commit()
        self.assertEqual(self.client.post("/api/ingest", headers=headers, json=data).status_code, 401)

    def test_by_asset_path_read_preserves_ranking_and_scope(self):
        from app.db import SessionLocal
        from app.models import Asset, AttackPath

        with SessionLocal() as db:
            first = db.get(Asset, self.first_asset)
            second = db.get(Asset, self.second_asset)
            empty = Asset(org_id=first.org_id, hostname="empty-paths.invalid", ip="203.0.113.91")
            db.add(empty)
            db.flush()
            empty_id = empty.id
            db.add_all([
                AttackPath(id=f"ranked-fixture-{rank}", org_id=first.org_id,
                           target_asset_id=first.id, path_risk=rank)
                for rank in range(21)
            ])
            db.add(AttackPath(id="other-workspace-path", org_id=second.org_id,
                              target_asset_id=first.id, path_risk=99))
            db.commit()

        def read(asset_id):
            return self.client.get(f"/api/attack-paths/{asset_id}", headers=self.first_viewer)

        owned = read(self.first_asset)
        self.assertEqual(owned.status_code, 200, owned.text)
        self.assertEqual([row["id"] for row in owned.json()], [f"ranked-fixture-{rank}" for rank in range(20, 0, -1)])
        owned_empty = read(empty_id)
        self.assertEqual((owned_empty.status_code, owned_empty.json()), (200, []))
        missing, foreign = read("missing-fixture-asset"), read(self.second_asset)
        self.assertEqual((missing.status_code, foreign.status_code), (404, 404))
        self.assertEqual(missing.json(), foreign.json())

    def test_path_projections_require_owned_targets_and_hide_unavailable_steps(self):
        from app.db import SessionLocal
        from app.models import Asset, AttackPath, AttackPathStep, Organization

        with SessionLocal() as db:
            first = db.get(Asset, self.first_asset)
            other = Organization(name="Path detail other", slug="path-detail-other")
            db.add(other)
            db.flush()
            foreign = Asset(org_id=other.id, hostname="other-detail.invalid", ip="203.0.113.92")
            db.add(foreign)
            db.flush()
            foreign_id = foreign.id
            db.add_all([
                AttackPath(id="owned-target-fixture", org_id=first.org_id, target_asset_id=first.id, path_risk=100),
                AttackPath(id="unavailable-target-fixture", org_id=first.org_id,
                           target_asset_id=foreign_id, path_risk=200),
            ])
            db.flush()
            db.add_all([
                AttackPathStep(path_id="owned-target-fixture", step_index=0, asset_id=first.id, edge_weight=1),
                AttackPathStep(path_id="owned-target-fixture", step_index=1, asset_id=foreign_id, edge_weight=2),
            ])
            db.commit()

        listing = self.client.get("/api/paths", headers=self.first_viewer)
        self.assertEqual(listing.status_code, 200, listing.text)
        ids = [row["id"] for row in listing.json()]
        self.assertIn("owned-target-fixture", ids)
        self.assertNotIn("unavailable-target-fixture", ids)
        unavailable = self.client.get("/api/paths/unavailable-target-fixture", headers=self.first_viewer)
        self.assertEqual(unavailable.status_code, 404)
        detail = self.client.get("/api/paths/owned-target-fixture", headers=self.first_viewer)
        self.assertEqual(detail.status_code, 200, detail.text)
        self.assertNotIn(foreign_id, detail.text)
        owned_step, unavailable_step = detail.json()["steps"]
        self.assertEqual(owned_step["asset_id"], self.first_asset)
        self.assertEqual(unavailable_step["asset_type"], "unknown")
        self.assertIsNone(unavailable_step["edge_weight"])

    def test_request_body_limits(self):
        from app.api import forecast
        from app.core.deps import MAX_BODY_BYTES
        from fastapi import FastAPI

        for path, limit in (("/api/ingest", MAX_BODY_BYTES),
                            ("/api/v1/forecast", forecast.MAX_FORECAST_UPLOAD_BYTES + 1024 * 1024)):
            with self.subTest(path=path):
                rejected = self.client.post(path, headers={"Content-Length": str(limit + 1)})
                self.assertEqual(rejected.status_code, 413)
                malformed = self.client.post(path, headers={"Content-Length": "invalid"})
                self.assertEqual(malformed.status_code, 400)

        async def chunks():
            yield b" " * MAX_BODY_BYTES
            yield b" "

        async def post_chunked(app, path, content, headers=None):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
                return await client.post(path, content=content, headers=headers)

        response = asyncio.run(post_chunked(self.app, "/api/ingest", chunks()))
        self.assertEqual(response.status_code, 413, response.text)

        async def multipart_chunks():
            yield (b'--fixture\r\nContent-Disposition: form-data; name="file"; filename="fixture.csv"\r\n\r\n'
                   + b"x" * 128)
            yield b"x" * 128 + b"\r\n--fixture--\r\n"

        uploads = []

        def track_upload(*args, **kwargs):
            upload = tempfile.SpooledTemporaryFile(*args, **kwargs)
            uploads.append(upload)
            self.addCleanup(upload.close)
            return upload

        with (patch.object(forecast._ForecastBodyRoute, "max_body_bytes", 256),
              patch("starlette.formparsers.SpooledTemporaryFile", side_effect=track_upload)):
            app = FastAPI()
            app.include_router(forecast.router)
            response = asyncio.run(post_chunked(app, "/forecast", multipart_chunks(),
                                                {"Content-Type": "multipart/form-data; boundary=fixture"}))
        self.assertEqual(response.status_code, 413, response.text)
        self.assertEqual(len(uploads), 1)
        self.assertTrue(uploads[0].closed)

    def test_org_writes_require_admin_and_remain_scoped(self):
        from app.db import SessionLocal
        from app.models import Asset

        for route in ("load-sample", "reset", "agent-token"):
            with self.subTest(route=route):
                self.assertEqual(self.client.post(f"/api/org/{route}").status_code, 401)
                self.assertEqual(self.client.post(f"/api/org/{route}", headers=self.first_viewer).status_code, 403)
        self.assertEqual(self.client.post("/api/org/load-sample", headers=self.first_admin).status_code, 403)
        with SessionLocal() as db:
            self.assertIsNotNone(db.get(Asset, self.first_asset))
            self.assertIsNotNone(db.get(Asset, self.second_asset))
        self.assertEqual(self.client.post("/api/org/reset", headers=self.second_admin).status_code, 200)
        with SessionLocal() as db:
            self.assertIsNotNone(db.get(Asset, self.first_asset))
            self.assertIsNone(db.get(Asset, self.second_asset))

    def test_sample_refresh_is_explicit_and_workspace_scoped(self):
        from app.config import get_settings
        from app.core.errors import ConflictError, ForbiddenError
        from app.core.security import make_token
        from app.db import SessionLocal
        from app.models import Asset, Organization, User
        from app.seed.acme import SAMPLE_SANDBOX_ORG_ID, seed_acme
        from app.services.accounts import load_sample_network
        from sqlalchemy import select

        with SessionLocal() as db:
            legacy = Organization(name="Legacy", slug="acme-retail")
            db.add(legacy)
            db.flush()
            with self.assertRaises(ConflictError):
                seed_acme(db)
            db.rollback()
            self.assertIsNone(db.get(Organization, SAMPLE_SANDBOX_ORG_ID))
            sandbox = seed_acme(db)
            admin = db.scalar(select(User).where(User.org_id == sandbox.id).limit(1))
            auth = {"Authorization": f"Bearer {make_token(admin.id, sandbox.id, admin.role)}"}
            original_assets = set(db.scalars(select(Asset.id).where(Asset.org_id == sandbox.id)))
            db.commit()

        route = "/api/org/load-sample"
        self.assertEqual(self.client.post(route, headers=auth).status_code, 403)
        with patch.object(get_settings(), "auto_seed", True):
            with SessionLocal() as db:
                live = db.get(Asset, self.first_asset)
                with self.assertRaises(ForbiddenError):
                    load_sample_network(db, db.get(Organization, live.org_id))
            refreshed = self.client.post(route, headers=auth)
            self.assertEqual(refreshed.status_code, 200, refreshed.text)
            with patch.object(get_settings(), "app_env", "production"):
                self.assertEqual(self.client.post(route, headers=auth).status_code, 403)
        with SessionLocal() as db:
            current_assets = set(db.scalars(select(Asset.id).where(Asset.org_id == SAMPLE_SANDBOX_ORG_ID)))
            self.assertEqual(len(current_assets), len(original_assets))
            self.assertTrue(original_assets.isdisjoint(current_assets))
            self.assertIsNotNone(db.get(Asset, self.first_asset))

    def test_forecast_staging_is_private_and_removed(self):
        from app.api import forecast
        from ml_engine import production_forecast

        staged = []

        def infer(csv_path, pcap_path):
            path = Path(csv_path)
            staged.append(path)
            self.assertEqual(path.parent.parent, self.workspace)
            self.assertEqual(path.read_bytes(), b"fixture")
            return fixture_forecast()

        route = "/api/v1/forecast"
        for broken in (False, True):
            def run_engine(csv_path, pcap_path):
                result = infer(csv_path, pcap_path)
                if broken:
                    raise RuntimeError("Synthetic inference failure")
                return result

            with patch.object(production_forecast, "_get_engine", return_value=SimpleNamespace(forecast=run_engine)):
                result = self.client.post(route, headers=self.first_admin, files={"file": ("fixture.csv", b"fixture")})
            self.assertEqual(result.status_code, 500 if broken else 200)
            if broken:
                self.assertNotIn("Synthetic inference failure", result.text)
            self.assertFalse(staged[-1].parent.exists())

        with patch.object(forecast, "MAX_FORECAST_UPLOAD_BYTES", 6):
            over = self.client.post(route, headers=self.first_admin, files={"file": ("fixture.csv", b"fixture")})
        self.assertEqual(over.status_code, 413)
        for files in ({"file": ("fixture.txt", b"fixture")}, {"other": ("fixture.csv", b"fixture")}):
            self.assertEqual(self.client.post(route, headers=self.first_admin, files=files).status_code, 400)
        self.assertEqual(list(self.workspace.glob("drishtinet-forecast-*")), [])

    def test_forecast_requires_a_capture_with_flow_data(self):
        from ml_engine import production_forecast

        counts = forecast_row_counts()
        with patch.object(production_forecast, "_get_engine") as get_engine:
            no_file = self.client.post(FORECAST_ROUTE, headers=self.first_admin)
        self.assertEqual(no_file.status_code, 400)
        get_engine.assert_not_called()

        with EMPTY_CAPTURE.open("rb") as capture:
            empty = self.client.post(
                FORECAST_ROUTE, headers=self.first_admin, files={"file": (EMPTY_CAPTURE.name, capture)}
            )
        self.assertEqual(empty.status_code, 400, empty.text)
        self.assertNotIn("rollout_steps", empty.json())
        self.assertEqual(forecast_row_counts(), counts)

    def test_forecast_reports_a_missing_checkpoint(self):
        from ml_engine import production_forecast

        counts = forecast_row_counts()
        with (
            patch.object(production_forecast, "_engine", None),
            patch("ml_engine.engine.WorldModelEngine", side_effect=FileNotFoundError("synthetic checkpoint path")),
        ):
            unavailable = self.client.get(f"{FORECAST_ROUTE}/benchmark/normal", headers=self.first_admin)
        self.assertEqual(unavailable.status_code, 503, unavailable.text)
        self.assertNotIn("synthetic checkpoint path", unavailable.text)
        self.assertEqual(forecast_row_counts(), counts)

    def test_forecast_samples_reject_unknown_or_missing_scenarios(self):
        from app.api import forecast
        from ml_engine import production_forecast

        counts = forecast_row_counts()
        with tempfile.TemporaryDirectory(dir=self.workspace) as directory:
            sample_dir = Path(directory)
            (sample_dir / "benign_traffic.csv").touch()
            with (
                patch.object(forecast, "_BENCHMARK_DATA_DIR", sample_dir),
                patch.object(production_forecast, "_get_engine") as get_engine,
            ):
                for endpoint in ("benchmark", "demo"):
                    for scenario in ("unknown-fixture", "ddos"):
                        with self.subTest(endpoint=endpoint, scenario=scenario):
                            sample = self.client.get(f"{FORECAST_ROUTE}/{endpoint}/{scenario}", headers=self.first_admin)
                            self.assertEqual(sample.status_code, 404, sample.text)
            get_engine.assert_not_called()
        self.assertEqual(forecast_row_counts(), counts)

    def test_forecast_previews_avoid_workspace_correlation_and_writes(self):
        from ml_engine import production_forecast

        counts = forecast_row_counts()
        engine = SimpleNamespace(forecast=lambda **_: fixture_forecast(["FIRST.INVALID."]))
        with patch.object(production_forecast, "_get_engine", return_value=engine):
            for endpoint in ("benchmark", "demo"):
                with self.subTest(endpoint=endpoint):
                    preview = self.client.get(f"{FORECAST_ROUTE}/{endpoint}/normal", headers=self.first_admin)
                    self.assertEqual(preview.status_code, 200, preview.text)
                    data = preview.json()
                    self.assertIsNone(data["job_id"])
                    self.assertIsNone(data["graph_exposure_usd"])
                    self.assertEqual(data["matched_assets"], [])
                    self.assertEqual(data["matched_paths"], [])
                    self.assertEqual(data["risk_score"], 0.95)
                    self.assertEqual(data["recommended_action"], "NONE")
                    self.assertIsNone(data["remediation_action_id"])
        self.assertEqual(forecast_row_counts(), counts)

    def test_failed_gradient_does_not_discard_forecast_or_invent_attribution(self):
        counts = forecast_row_counts()
        with patch("torch.autograd.grad", side_effect=RuntimeError("synthetic gradient failure")) as gradient:
            preview = self.client.get(f"{FORECAST_ROUTE}/benchmark/normal", headers=self.first_admin)
        self.assertEqual(preview.status_code, 200, preview.text)
        gradient.assert_called_once()
        data = preview.json()
        self.assertEqual(data["rollout_steps"][0]["predicted_class"], "NORMAL")
        self.assertEqual(data["attribution"], {
            "method": "gradient_saliency", "status": "unavailable", "features": [], "step": 1,
        })
        self.assertEqual(forecast_row_counts(), counts)

    def test_forecast_upload_matches_exact_owned_assets_and_deduplicates_path_impact(self):
        from app.core.security import make_token
        from app.db import SessionLocal
        from app.models import Asset, AttackPath, AttackPathStep, ForecastJob, Organization, User
        from ml_engine import production_forecast

        counts = forecast_row_counts()
        with SessionLocal() as db:
            org = Organization(name="Forecast", slug="forecast-case")
            other_org = Organization(name="Other forecast", slug="forecast-other")
            db.add_all([org, other_org])
            db.flush()
            org_id, other_org_id = org.id, other_org.id
            user = User(org_id=org_id, role="admin", email="forecast-admin@example.invalid",
                        password_hash="unused-fixture-hash")
            db.add(user)
            db.flush()
            headers = {"Authorization": f"Bearer {make_token(user.id, org_id, user.role)}"}

            observed = Asset(org_id=org_id, hostname="observed.invalid", ip="203.0.113.70")
            ipv6 = Asset(org_id=org_id, ip="2001:db8::77")
            hostname_only = Asset(org_id=org_id, hostname="hostonly.invalid")
            shared_name = [
                Asset(org_id=org_id, hostname=name, ip=f"203.0.113.{octet}")
                for name, octet in (("duplicate.invalid", 80), ("DUPLICATE.INVALID.", 81))
            ]
            foreign = Asset(org_id=other_org_id, hostname="foreign-only.invalid")
            foreign_same_name = Asset(org_id=other_org_id, hostname="observed.invalid")
            target = Asset(org_id=org_id, hostname="path-target.invalid")
            unrelated = Asset(org_id=org_id, hostname="unrelated.invalid")
            db.add_all([observed, ipv6, hostname_only, *shared_name, foreign, foreign_same_name, target, unrelated])
            db.flush()
            expected_asset_ids = {observed.id, ipv6.id, hostname_only.id}

            def add_path(path_org_id, target_id, impact, steps):
                path = AttackPath(
                    org_id=path_org_id, target_asset_id=target_id, hop_count=len(steps),
                    path_risk=50, impact_usd=impact,
                )
                db.add(path)
                db.flush()
                db.add_all([
                    AttackPathStep(path_id=path.id, step_index=index, asset_id=asset_id)
                    for index, asset_id in enumerate(steps)
                ])
                return path.id

            expected_path_ids = {
                add_path(org_id, target.id, 150, [observed.id, target.id]),
                add_path(org_id, target.id, 100, [observed.id, target.id]),
                add_path(org_id, ipv6.id, 50, [ipv6.id]),
            }
            add_path(org_id, target.id, 999, [observed.id, foreign.id, target.id])
            add_path(org_id, foreign.id, 999, [observed.id, foreign.id])
            add_path(org_id, unrelated.id, 999, [unrelated.id])
            add_path(other_org_id, foreign.id, 999, [foreign.id])
            db.commit()

        unresolved_hosts = ["duplicate.invalid", "203.0.113.7", "foreign-only.invalid"]
        observations = [" OBSERVED.INVALID. ", "2001:0db8:0:0::77", "hostonly.invalid", *unresolved_hosts]
        engine = SimpleNamespace(forecast=lambda **_: fixture_forecast(observations))
        with patch.object(production_forecast, "_get_engine", return_value=engine):
            upload = self.client.post(
                FORECAST_ROUTE, headers=headers, files={"file": ("fixture.csv", b"fixture")}
            )
        self.assertEqual(upload.status_code, 200, upload.text)
        data = upload.json()
        self.assertEqual({asset["id"] for asset in data["matched_assets"]}, expected_asset_ids)
        self.assertEqual({path["path_id"] for path in data["matched_paths"]}, expected_path_ids)
        self.assertCountEqual(data["unresolved_hosts"], unresolved_hosts)
        self.assertEqual(data["graph_exposure_usd"], 200)
        self.assertEqual(data["recalculated_exposure_usd"], 200)
        self.assertEqual(data["recommended_action"], "NONE")
        self.assertIsNone(data["remediation_action_id"])
        self.assertEqual(forecast_row_counts(), (counts[0] + 1, counts[1]))
        with SessionLocal() as db:
            job = db.get(ForecastJob, data["job_id"])
            self.assertIsNotNone(job)
            self.assertEqual(job.org_id, org_id)
            self.assertEqual(job.result_json, data)


class CollectorAuthTest(unittest.TestCase):
    def test_collector_refuses_missing_and_rejected_authentication(self):
        path = Path(__file__).resolve().parents[2] / "agent" / "drishti_watch.py"
        spec = importlib.util.spec_from_file_location("test_legacy_collector", path)
        collector = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(collector)
        with (patch.object(sys, "argv", [str(path)]),
              patch.dict(os.environ, {}, clear=True),
              patch.object(collector, "sweep_and_report_devices") as collect):
            self.assertEqual(collector.main(), 1)
            collect.assert_not_called()

        def rejected_report(server, token, auth_rejected):
            collector._post_report(server, "/api/live/devices", {}, collector._report_headers(token), auth_rejected)

        rejection = HTTPError("http://127.0.0.1", 401, "Synthetic rejection", {}, None)
        with (patch.object(sys, "argv", [str(path)]),
              patch.object(collector, "get_auth_token", return_value="synthetic-token"),
              patch.object(collector, "sweep_and_report_devices", side_effect=rejected_report) as collect,
              patch.object(collector.urllib.request, "urlopen", side_effect=rejection)):
            self.assertEqual(collector.main(), 1)
            collect.assert_called_once()
