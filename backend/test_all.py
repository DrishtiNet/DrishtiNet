#!/usr/bin/env python3
"""
[INPUT]: depends on the FastAPI lifespan and TestClient, SQLAlchemy, account registration, and the committed benign forecast sample
[OUTPUT]: provides named outcomes, a pass count against all planned checks, and a process exit status
[POS]: standalone backend regression entry point with a disposable SQLite workspace and synthetic inventory
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
import os
import secrets
import sys
import tempfile
from contextlib import chdir
from math import isclose
from pathlib import Path
from unittest.mock import patch

BENIGN_CAPTURE = Path(__file__).resolve().parent / "test_data" / "benign_traffic.csv"

CHECKS = (
    ("Health", "GET", "/health"),
    ("Login", "POST", "/api/auth/login"),
    ("Stats", "GET", "/api/stats"),
    ("Recompute", "POST", "/api/recompute"),
    ("Attack paths list", "GET", "/api/attack-paths"),
    ("Attack paths recompute", "POST", "/api/attack-paths/recompute"),
    ("Graph", "GET", "/api/graph"),
    ("Dashboard", "GET", "/api/dashboard"),
    ("Assets", "GET", "/api/assets"),
    ("Findings", "GET", "/api/findings"),
    ("Hardening report", "GET", "/api/report/hardening"),
    ("ML report", "GET", "/api/report/ml"),
    ("CVEs report", "GET", "/api/report/cves"),
    ("Distribution report", "GET", "/api/report/distribution"),
    ("Live coverage", "GET", "/api/live/coverage"),
    ("Network threats", "GET", "/api/live/network-threats"),
    ("Forecast", "POST", "/api/v1/forecast"),
)

EXCLUDED = (
    ("Live devices", "LAN discovery"),
    ("Demo attack", "demo activity"),
    ("URL trust", "external URL analysis"),
    ("Deep scan", "active scanning and external CVE lookups"),
    ("AI impact", "external LLM inference"),
    ("Netconfig analyze", "host network configuration probes"),
)


def _run_checks(client, credentials, asset_id, results):
    for name, method, path in CHECKS:
        try:
            if name == "Forecast":
                with BENIGN_CAPTURE.open("rb") as capture:
                    response = client.request(
                        method, path, files={"file": (BENIGN_CAPTURE.name, capture, "text/csv")}
                    )
            else:
                options = {"json": credentials} if name == "Login" else {}
                response = client.request(method, path, **options)
            if response.status_code != 200:
                raise RuntimeError(f"HTTP {response.status_code}, expected 200")

            if name == "Health" and response.json().get("status") != "ok":
                raise RuntimeError("Service did not report healthy status")
            if name == "Login":
                token = response.json().get("access_token")
                if not isinstance(token, str) or not token:
                    raise RuntimeError("Login did not return an access token")
                client.headers["Authorization"] = f"Bearer {token}"
            if name == "Assets" and [asset["id"] for asset in response.json()] != [asset_id]:
                raise RuntimeError("Inventory did not contain exactly the fixture asset")
            if name == "Forecast":
                _check_benign_forecast(response.json())
        except Exception as exc:
            results.append((name, f"{type(exc).__name__}: {exc}"))
            if name in ("Health", "Login"):
                break
        else:
            results.append((name, None))


def _check_benign_forecast(forecast):
    steps = forecast["rollout_steps"]
    if len(steps) != 5 or steps[0]["predicted_class"] != "NORMAL" or steps[0]["mitre"] is not None:
        raise RuntimeError("The pinned benign capture did not produce a normal first step")
    confidence = steps[0]["prediction_confidence"]
    if not isclose(forecast["risk_score"], 1 - confidence, abs_tol=1e-6):
        raise RuntimeError("The non-normal model score did not complement normal-class confidence")
    if (forecast["threat_probability"] is not None or forecast["recommended_action"] != "NONE"
            or forecast["remediation_action_id"] is not None):
        raise RuntimeError("The benign capture produced a calibrated claim or a remediation")


def _run_fixture(workspace, results):
    if any(name == "app" or name.startswith("app.") for name in sys.modules):
        raise RuntimeError("The baseline requires a fresh Python process before app import")

    settings = {
        "APP_ENV": "development",
        "DATABASE_URL": f"sqlite:///{(workspace / 'baseline.sqlite').as_posix()}",
        "JWT_SECRET": secrets.token_urlsafe(32),
        "AUTO_SEED": "false",
        "DEMO_SEED": "false",
        "ALLOW_REGISTER": "false",
        "TMPDIR": str(workspace),
    }
    with (
        chdir(workspace),
        patch.dict(os.environ, settings, clear=True),
        patch.object(tempfile, "tempdir", str(workspace)),
        patch.object(sys, "dont_write_bytecode", True),
    ):
        from fastapi.testclient import TestClient

        from app.db import SessionLocal, engine

        try:
            from app import main as application
            from app.models import Asset
            from app.services.accounts import register_account

            bootstrap = application._bootstrap
            bootstrapped = False

            def fixture_bootstrap():
                # The legacy lifespan logs bootstrap errors and continues.
                nonlocal bootstrapped
                bootstrap()
                bootstrapped = True

            with (
                patch.object(application, "_bootstrap", fixture_bootstrap),
                TestClient(application.app, raise_server_exceptions=False) as client,
            ):
                if not bootstrapped:
                    raise RuntimeError("Application database bootstrap did not complete")

                suffix = secrets.token_hex(8)
                credentials = {
                    "email": f"baseline-{suffix}@example.invalid",
                    "password": secrets.token_urlsafe(32),
                }
                with SessionLocal() as db:
                    _, org = register_account(
                        db, "Baseline Analyst", credentials["email"], credentials["password"],
                        "L01 Synthetic",
                    )
                    asset = Asset(
                        org_id=org.id, hostname=f"baseline-{suffix}.invalid", ip="203.0.113.77"
                    )
                    db.add(asset)
                    db.commit()
                    asset_id = asset.id

                _run_checks(client, credentials, asset_id, results)
        finally:
            engine.dispose()


def main() -> int:
    results = []
    try:
        with tempfile.TemporaryDirectory(prefix="drishtinet-baseline-") as directory:
            _run_fixture(Path(directory).resolve(), results)
    except Exception as exc:
        results.append(("Fixture setup or cleanup", f"{type(exc).__name__}: {exc}"))

    passed = sum(error is None for _, error in results)
    print(f"\nResults: {passed}/{len(CHECKS)} tests passed")
    for name, error in results:
        if error is None:
            print(f"  [PASS] {name}")
        else:
            print(f"  [FAIL] {name} ({error})")

    attempted = {name for name, _ in results}
    for name, _, _ in CHECKS:
        if name not in attempted:
            print(f"  [NOT RUN] {name}")

    print("\nExcluded legacy checks (outside the pass/fail count)")
    for name, reason in EXCLUDED:
        print(f"  [SKIP] {name} ({reason})")

    return 0 if passed == len(results) == len(CHECKS) else 1


if __name__ == "__main__":
    raise SystemExit(main())
