"""
[INPUT]: Uses the desktop broker fixture, disposable SQLite workspaces, and mocked forecast inference.
[OUTPUT]: Verifies scoped CSV import, rejection and cleanup, and safe workspace report export.
[POS]: Exercises the L09 desktop routes through the app factory in isolated processes.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from types import ModuleType
from unittest.mock import Mock, patch

from test_l02_boundaries import fixture_forecast
from test_l08_desktop_features import (
    BACKEND,
    BROKER_HEADERS,
    FOREIGN_ORG,
    GENERATION,
    GENERATION_HEADER,
    ROUTER,
    TOKEN,
    _desktop_app_and_client,
    _json_response,
    _seed_topology,
)

IMPORT_ROUTE = "/desktop/v1/forecast/import"
PREVIEW_ROUTE = "/desktop/v1/captures/preview-csv"
REPORT_ROUTE = "/desktop/v1/report"
CSV_HEADERS = {**BROKER_HEADERS, "Content-Type": "text/csv"}
CSV_HEADER = b"src_ip,dst_ip,total_bytes\n"
FLOW_CSV = CSV_HEADER + b"192.0.2.10,192.0.2.11,128\n"


def _mock_engine(inference):
    engine = ModuleType("ml_engine.engine")
    engine.WorldModelEngine = Mock(return_value=Mock(forecast=inference))
    return patch.dict(sys.modules, {engine.__name__: engine})


def _assert_rejection(checks, response, status, code):
    body = _json_response(checks, response, status)
    checks.assertEqual(body.keys(), {"error"})
    checks.assertEqual(body["error"]["code"], code)
    checks.assertNotIn(TOKEN, response.text)


def _assert_no_remediation(checks, connection):
    for table in ("remediations", "remediation_actions"):
        checks.assertEqual(connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone(), (0,))


def _assert_no_import(checks, database):
    with closing(sqlite3.connect(database)) as connection:
        checks.assertEqual(connection.execute("SELECT COUNT(*) FROM forecast_jobs").fetchone(), (0,))
        _assert_no_remediation(checks, connection)
    checks.assertEqual(list(database.parent.glob("forecast-import-*")), [])


def _probe_import_success():
    from app.schemas.forecast import ForecastResponse
    from ml_engine.artifact_integrity import BASELINE_SHA256
    from ml_engine.forecast_contract import make_model_contract

    checks = unittest.TestCase()
    prediction = fixture_forecast()
    selected_path = Path.cwd() / "private-capture-name.csv"

    def forecast(*, csv_path, pcap_path=None):
        staged_csv = Path(csv_path)
        checks.assertIsNone(pcap_path)
        checks.assertEqual(staged_csv.read_bytes(), FLOW_CSV)
        return prediction

    inference = Mock(side_effect=forecast)
    with _mock_engine(inference):
        app, client = _desktop_app_and_client()
        with client:
            database = app.state.workspace_database
            local_org = app.state.workspace.principal.organization_id
            _seed_topology(database, local_org)
            response = client.post(
                IMPORT_ROUTE,
                params={"org_id": FOREIGN_ORG, "path": str(selected_path)},
                content=FLOW_CSV,
                headers={**CSV_HEADERS, "Content-Disposition": f'attachment; filename="{selected_path}"'},
            )
            body = _json_response(checks, response)

    inference.assert_called_once()
    staged_csv = Path(inference.call_args.kwargs["csv_path"])
    checks.assertEqual(staged_csv.parent.parent, database.parent)
    checks.assertFalse(staged_csv.parent.exists())
    checks.assertEqual(body.keys(), {"source", "forecast"})
    checks.assertEqual(body["source"], "imported_capture")
    parsed = ForecastResponse.model_validate(body["forecast"], strict=True)
    checks.assertTrue(parsed.job_id)
    expected = ForecastResponse(
        **prediction,
        job_id=parsed.job_id,
        model_contract=make_model_contract(BASELINE_SHA256, topology_available=True),
        evidence_status="insufficient_evidence",
    ).model_dump(mode="json")
    checks.assertEqual(body["forecast"], expected)

    with closing(sqlite3.connect(database)) as connection:
        rows = connection.execute(
            "SELECT id, org_id, status, filename, result_json FROM forecast_jobs"
        ).fetchall()
        checks.assertEqual(len(rows), 1)
        job_id, org_id, status, filename, saved_json = rows[0]
        checks.assertEqual((job_id, org_id, status), (parsed.job_id, local_org, "completed"))
        checks.assertEqual(json.loads(saved_json), expected)
        _assert_no_remediation(checks, connection)
    for private_path in (selected_path, staged_csv):
        for output in (response.text, saved_json, filename or ""):
            checks.assertNotIn(str(private_path), output)
            checks.assertNotIn(private_path.name, output)


def _probe_csv_preview():
    checks = unittest.TestCase()
    inference = Mock()
    with _mock_engine(inference):
        app, client = _desktop_app_and_client()
        with client:
            database = app.state.workspace_database
            denied = client.post(PREVIEW_ROUTE, headers={"Content-Type": "text/csv"}, content=FLOW_CSV)
            _assert_rejection(checks, denied, 401, "unauthorized")
            oversized = client.post(PREVIEW_ROUTE, headers={**CSV_HEADERS, "Content-Length": str(32 * 1024**2 + 1)},
                                    content=FLOW_CSV)
            _assert_rejection(checks, oversized, 413, "import_too_large")
            rejected = client.post(PREVIEW_ROUTE, headers=CSV_HEADERS, content=CSV_HEADER)
            _assert_rejection(checks, rejected, 400, "invalid_capture")
            result = client.post(PREVIEW_ROUTE, headers=CSV_HEADERS, content=FLOW_CSV)
            checks.assertEqual(_json_response(checks, result), {
                "format": "flow_csv", "row_count": 1,
                "protocols": [{"name": "Unknown", "flow_count": 1}],
            })
            _assert_no_import(checks, database)
    inference.assert_not_called()


def _probe_import_rejections():
    checks = unittest.TestCase()
    inference = Mock()
    length = len(FLOW_CSV)
    with _mock_engine(inference):
        app, client = _desktop_app_and_client()
        with client:
            database = app.state.workspace_database
            for label, extra_headers, content, status, code in (
                ("media type", [("Content-Type", "application/json")], FLOW_CSV, 415, "unsupported_media_type"),
                ("duplicate length", [("Content-Length", str(length))] * 2, FLOW_CSV, 400, "invalid_content_length"),
                ("nonnumeric length", [("Content-Length", "abc")], FLOW_CSV, 400, "invalid_content_length"),
                ("zero length", [("Content-Length", "0")], FLOW_CSV, 400, "invalid_content_length"),
                ("transfer encoding", [("Content-Length", str(length)), ("Transfer-Encoding", "chunked")],
                 FLOW_CSV, 400, "invalid_content_length"),
                ("short body", [("Content-Length", str(length + 1))], FLOW_CSV, 400, "invalid_content_length"),
                ("long body", [("Content-Length", str(length - 1))], FLOW_CSV, 400, "invalid_content_length"),
                ("over cap", [("Content-Length", str(100 * 1024**2 + 1))], FLOW_CSV, 413, "import_too_large"),
                ("no data rows", [], CSV_HEADER, 400, "invalid_capture"),
            ):
                with checks.subTest(label=label):
                    headers = [(key, value) for key, value in CSV_HEADERS.items()
                               if all(key != extra for extra, _ in extra_headers)]
                    response = client.post(IMPORT_ROUTE, headers=headers + extra_headers, content=content)
                    _assert_rejection(checks, response, status, code)
                    _assert_no_import(checks, database)

            request = client.build_request("POST", IMPORT_ROUTE, headers=CSV_HEADERS, content=FLOW_CSV)
            del request.headers["Content-Length"]
            _assert_rejection(checks, client.send(request), 400, "invalid_content_length")
            _assert_no_import(checks, database)
    inference.assert_not_called()


def _probe_import_authorization():
    checks = unittest.TestCase()
    inference = Mock()
    with _mock_engine(inference):
        app, client = _desktop_app_and_client()
        with client:
            for headers, status, code in (
                ({"Content-Type": "text/csv", GENERATION_HEADER: str(GENERATION)}, 401, "unauthorized"),
                ({**CSV_HEADERS, GENERATION_HEADER: str(GENERATION - 1)}, 409, "stale_generation"),
            ):
                with checks.subTest(code=code):
                    response = client.post(IMPORT_ROUTE, headers=headers, content=FLOW_CSV)
                    _assert_rejection(checks, response, status, code)
                    _assert_no_import(checks, app.state.workspace_database)
    inference.assert_not_called()


def _probe_import_failure():
    checks = unittest.TestCase()

    def invalid_forecast(*, csv_path, pcap_path=None):
        return {**fixture_forecast(), "risk_score": str(csv_path)}

    inference = Mock(side_effect=invalid_forecast)
    with _mock_engine(inference):
        app, client = _desktop_app_and_client()
        with client:
            response = client.post(IMPORT_ROUTE, headers=CSV_HEADERS, content=FLOW_CSV)
            _assert_rejection(checks, response, 503, "forecast_unavailable")
            inference.assert_called_once()
            staged_csv = Path(inference.call_args.kwargs["csv_path"])
            checks.assertNotIn(str(staged_csv), response.text)
            checks.assertNotIn(staged_csv.name, response.text)
            checks.assertFalse(staged_csv.parent.exists())
            _assert_no_import(checks, app.state.workspace_database)


def _probe_recover_staging():
    checks = unittest.TestCase()
    app, client = _desktop_app_and_client()
    with client:
        database = app.state.workspace_database
    abandoned = Path(tempfile.mkdtemp(prefix="forecast-import-", dir=database.parent))
    with tempfile.NamedTemporaryFile(dir=abandoned, suffix=".csv", delete=False) as output:
        output.write(FLOW_CSV)
    retained = database.parent / "forecast-import-not-a-stage"
    retained.mkdir(mode=0o700)
    (retained / "user.txt").write_text("Preserve files outside staging")

    _, reopened = _desktop_app_and_client()
    with reopened:
        health = _json_response(checks, reopened.get("/health", headers=BROKER_HEADERS))
        checks.assertTrue(health["ready"])
        checks.assertFalse(abandoned.exists())
        checks.assertTrue((retained / "user.txt").exists())


def _get_report(checks, client, **kwargs):
    body = _json_response(checks, client.get(REPORT_ROUTE, headers=BROKER_HEADERS, **kwargs))
    checks.assertEqual(body.keys(), {"html"})
    report = body["html"]
    checks.assertIsInstance(report, str)
    checks.assertTrue(report.lower().startswith("<!doctype html>"))
    checks.assertTrue(report.rstrip().lower().endswith("</html>"))
    return report


def _probe_report():
    checks = unittest.TestCase()
    inference = Mock()
    markup_name = '<fixture-name title="A&B">'
    markup_field = '<fixture-field title="X&Y">'
    with _mock_engine(inference):
        app, client = _desktop_app_and_client()
        with client:
            report = _get_report(checks, client)
            checks.assertIn("No assets are stored in this workspace", report)
            checks.assertIn("No stored topology is available", report)
            checks.assertIn("No saved forecast", report)

            database = app.state.workspace_database
            local_org = app.state.workspace.principal.organization_id
            _seed_topology(database, local_org)
            with closing(sqlite3.connect(database)) as connection, connection:
                connection.execute("UPDATE organizations SET name = ? WHERE id = ?", (markup_name, local_org))
                connection.execute("UPDATE assets SET hostname = ? WHERE id = ?", (markup_name, ROUTER))
                connection.executemany(
                    """INSERT INTO forecast_jobs (
                        id, org_id, scenario, status, risk_score, risk_level,
                        recommended_action, result_json, created_at
                    ) VALUES (?, ?, 'imported_capture', 'completed', ?, ?, 'NONE', '{}', ?)""",
                    (
                        ("local-report-job", local_org, 0.2345, markup_field, "2026-11-27 12:00:00"),
                        ("foreign-report-job", FOREIGN_ORG, 0.9876, "CRITICAL", "2026-11-28 12:00:00"),
                    ),
                )

            report = _get_report(checks, client, params={"org_id": FOREIGN_ORG})
            checks.assertRegex(report, r"Stored assets</dt>\s*<dd>2</dd>")
            checks.assertRegex(report, r"Distinct directed connections</dt>\s*<dd>1</dd>")
            checks.assertIn("0.2345", report)
            for private_value in ("0.9876", "foreign-router.invalid", markup_name, markup_field):
                checks.assertNotIn(private_value, report)
    inference.assert_not_called()


_PROBES = {
    "csv-preview": _probe_csv_preview,
    "import-success": _probe_import_success,
    "import-rejections": _probe_import_rejections,
    "import-authorization": _probe_import_authorization,
    "import-failure": _probe_import_failure,
    "recover-staging": _probe_recover_staging,
    "report": _probe_report,
}


class DesktopNativeWorkflowsTest(unittest.TestCase):
    def run_probe(self, probe):
        with tempfile.TemporaryDirectory(prefix="drishtinet-l09-") as directory:
            sandbox = Path(directory).resolve()
            completed = subprocess.run(
                [sys.executable, "-B", str(Path(__file__).resolve()), "--probe", probe],
                cwd=sandbox,
                env={"PYTHONPATH": str(BACKEND), "APP_ENV": "desktop-release",
                     "DRISHTI_DESKTOP_DATA_ROOT": str(sandbox / "private-workspace")},
                capture_output=True, text=True, timeout=30,
            )
        output = completed.stdout + completed.stderr
        self.assertNotIn(TOKEN, output)
        self.assertEqual(completed.returncode, 0, output)

    def test_csv_import_saves_one_scoped_validated_forecast(self):
        self.run_probe("import-success")

    def test_csv_preview_is_authenticated_read_only_and_cleans_staging(self):
        self.run_probe("csv-preview")

    def test_csv_import_rejects_invalid_type_framing_size_and_capture(self):
        self.run_probe("import-rejections")

    def test_csv_import_requires_broker_authorization_and_current_generation(self):
        self.run_probe("import-authorization")

    def test_csv_import_cleans_staging_after_invalid_inference(self):
        self.run_probe("import-failure")

    def test_desktop_removes_abandoned_staging_with_the_writer_lease(self):
        self.run_probe("recover-staging")

    def test_report_renders_empty_and_scoped_workspace_safely(self):
        self.run_probe("report")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--probe":
        _PROBES[sys.argv[2]]()
    else:
        unittest.main()
