"""
[INPUT]: depends on unittest, subprocess, and backend/test_all.py
[OUTPUT]: verifies fixture success, caller configuration isolation, complete check counts, failed-check exit status, and cleanup
[POS]: process-level regression coverage for the standalone backend baseline
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

RUNNER = Path(__file__).resolve().parents[1] / "test_all.py"

FAIL_REQUEST = """
import runpy
import sys
from pathlib import Path
from unittest.mock import patch

from httpx import Response
from fastapi.testclient import TestClient

failed_request = tuple(sys.argv[1:3])
runner = Path(sys.argv[3])
sys.path.insert(0, str(runner.parent))
request = TestClient.request

def fail_request(self, method, url, **options):
    if (method, url) == failed_request:
        return Response(503)
    return request(self, method, url, **options)

with patch.object(TestClient, "request", fail_request):
    runpy.run_path(str(runner), run_name="__main__")
"""


class LegacyBaselineTest(unittest.TestCase):
    def run_baseline(self, *args):
        with tempfile.TemporaryDirectory() as directory:
            caller = Path(directory)
            (caller / ".env").write_text("JWT_ACCESS_MINUTES=invalid\n", encoding="utf-8")
            fixture_parent = caller / "tmp"
            fixture_parent.mkdir()
            caller_db = caller / "caller.sqlite"
            env = {
                **os.environ,
                "APP_ENV": "production",
                "DATABASE_URL": f"sqlite:///{caller_db.as_posix()}",
                "AUTO_SEED": "true",
                "DEMO_SEED": "true",
                "TMPDIR": str(fixture_parent),
                "TEMP": str(fixture_parent),
                "TMP": str(fixture_parent),
                "PYTHONDONTWRITEBYTECODE": "1",
            }

            completed = subprocess.run(
                [sys.executable, *args, str(RUNNER)],
                cwd=caller,
                env=env,
                capture_output=True,
                text=True,
                timeout=180,
            )
            self.assertFalse(caller_db.exists())
            self.assertEqual(list(fixture_parent.iterdir()), [])
            return completed

    def test_isolated_baseline_passes(self):
        completed = self.run_baseline()
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        self.assertIn("Results: 17/17 tests passed", completed.stdout)
        self.assertIn("[PASS] Login", completed.stdout)
        self.assertIn("[PASS] Assets", completed.stdout)
        self.assertIn("[PASS] Forecast", completed.stdout)
        self.assertEqual(completed.stdout.count("[SKIP]"), 6)

    def test_failed_check_reaches_process_exit(self):
        completed = self.run_baseline("-c", FAIL_REQUEST, "GET", "/api/stats")
        self.assertEqual(completed.returncode, 1, completed.stdout + completed.stderr)
        self.assertIn("Results: 16/17 tests passed", completed.stdout)
        self.assertIn("[FAIL] Stats (RuntimeError: HTTP 503, expected 200)", completed.stdout)
        self.assertIn("[PASS] Forecast", completed.stdout)

    def test_login_failure_reports_all_unattempted_checks(self):
        completed = self.run_baseline("-c", FAIL_REQUEST, "POST", "/api/auth/login")
        self.assertEqual(completed.returncode, 1, completed.stdout + completed.stderr)
        self.assertIn("Results: 1/17 tests passed", completed.stdout)
        self.assertIn("[FAIL] Login (RuntimeError: HTTP 503, expected 200)", completed.stdout)
        self.assertEqual(completed.stdout.count("[NOT RUN]"), 15)


if __name__ == "__main__":
    unittest.main()
