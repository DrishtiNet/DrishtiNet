"""
[INPUT]: Uses the desktop broker app, a disposable workspace, and synthetic engine credentials.
[OUTPUT]: Verifies private sensor identity remains stable across engine generations.
[POS]: Exercises the monitor identity route without collecting telemetry.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from test_l08_desktop_features import BACKEND, LOCAL_CLIENT, LOCAL_URL

_ROUTE = "/desktop/v1/monitor/identity"


def _probe():
    from fastapi.testclient import TestClient

    from app.local_runtime.broker_session import BrokerSession
    from app.main import _create_desktop_app

    checks = unittest.TestCase()
    observed = []
    for generation, token in ((1, "a8" * 32), (2, "b9" * 32)):
        app = _create_desktop_app(BrokerSession(generation=generation, token=token))
        with TestClient(app, base_url=LOCAL_URL, client=LOCAL_CLIENT) as client:
            headers = {"Authorization": f"Bearer {token}", "X-Drishti-Generation": str(generation)}
            checks.assertEqual(client.get(_ROUTE).status_code, 401)
            checks.assertEqual(client.get(_ROUTE, headers={**headers, "X-Drishti-Generation": "3"}).status_code, 409)
            checks.assertEqual(client.get(_ROUTE, headers={**headers, "Origin": "https://fixture.invalid"}).status_code, 403)
            response = client.get(_ROUTE, headers=headers)
            checks.assertEqual(response.status_code, 200)
            checks.assertEqual(response.headers["cache-control"], "no-store")
            checks.assertEqual(response.json(), {"sensor_id": app.state.workspace.principal.installation_id})
            observed.append(response.json()["sensor_id"])
            app.state.workspace = None
            checks.assertEqual(client.get(_ROUTE, headers=headers).status_code, 503)
    checks.assertEqual(observed[0], observed[1])


class MonitorIdentityTest(unittest.TestCase):
    def test_broker_only_identity_is_stable_across_engine_restarts(self):
        with tempfile.TemporaryDirectory(prefix="drishti-monitor-identity-") as directory:
            workspace = Path(directory).resolve() / "workspace"
            run = subprocess.run(
                [sys.executable, "-B", str(Path(__file__).resolve()), "--probe"],
                env={"APP_ENV": "desktop-release", "PYTHONPATH": str(BACKEND), "DRISHTI_DESKTOP_DATA_ROOT": str(workspace)},
                cwd=workspace.parent, capture_output=True, text=True, timeout=15,
            )
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)


if __name__ == "__main__":
    if sys.argv[1:] == ["--probe"]:
        _probe()
    else:
        unittest.main()
