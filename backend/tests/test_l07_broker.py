"""
[INPUT]: Uses in-memory bootstrap streams and the desktop application factory in an isolated process.
[OUTPUT]: Verifies broker framing, credential redaction, request authorization, and the workspace gate.
[POS]: Exercises the L07 boundary with synthetic credentials and a disposable data root.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from io import BytesIO
from pathlib import Path
from unittest.mock import patch

BACKEND = Path(__file__).resolve().parents[1]
LOCAL_URL = "http://127.0.0.1"
LOCAL_CLIENT = ("127.0.0.1", 34567)
GENERATION = 7
TOKEN = "a5" * 32
BOOTSTRAP_LIMIT = 1024


def _bootstrap_frame(**overrides):
    payload = {
        "type": "drishtinet-bootstrap-v1",
        "generation": GENERATION,
        "token": TOKEN,
        **overrides,
    }
    return json.dumps(payload).encode("utf-8") + b"\n"


def _probe_without_broker():
    from fastapi.testclient import TestClient

    from app.main import _create_desktop_app

    checks = unittest.TestCase()
    root = Path(os.environ["DRISHTI_DESKTOP_DATA_ROOT"])
    with patch("app.local_runtime.workspace.open_workspace") as open_workspace:
        app = _create_desktop_app()
        with TestClient(app, base_url=LOCAL_URL, client=LOCAL_CLIENT) as client:
            checks.assertIsNone(app.state.workspace)
            checks.assertFalse(root.exists())
            checks.assertEqual(client.get("/health").status_code, 401)
        open_workspace.assert_not_called()
    checks.assertFalse(root.exists())


def _probe_request_headers():
    from fastapi.testclient import TestClient

    from app.local_runtime.broker_session import BrokerSession
    from app.main import _create_desktop_app

    checks = unittest.TestCase()
    session = BrokerSession(generation=GENERATION, token=TOKEN)
    app = _create_desktop_app(session)
    authorization = ("Authorization", f"Bearer {session.token}")
    generation = ("X-Drishti-Generation", str(session.generation))
    with TestClient(app, base_url=LOCAL_URL, client=LOCAL_CLIENT) as client:
        authorized = client.get("/health", headers=[authorization, generation])
        checks.assertEqual(authorized.status_code, 200)
        checks.assertNotIn(TOKEN, authorized.text)
        checks.assertNotIn(TOKEN, str(authorized.headers))
        for label, headers in (
            ("missing authorization", [generation]),
            ("missing generation", [authorization]),
            ("duplicate authorization", [authorization, authorization, generation]),
            ("duplicate generation", [authorization, generation, generation]),
            ("previous generation", [authorization, (generation[0], str(GENERATION - 1))]),
            ("future generation", [authorization, (generation[0], str(GENERATION + 1))]),
        ):
            with checks.subTest(label=label):
                denied = client.get("/health", headers=headers)
                checks.assertIn(denied.status_code, range(400, 500))
                checks.assertNotIn(TOKEN, denied.text)
                checks.assertNotIn(TOKEN, str(denied.headers))


class BrokerBootstrapTest(unittest.TestCase):
    def test_bootstrap_reads_one_bounded_frame_through_eof(self):
        from app.local_runtime.broker_session import BootstrapError, BrokerSession, read_bootstrap

        frame = _bootstrap_frame()
        at_limit = frame[:-1].ljust(BOOTSTRAP_LIMIT - 1) + b"\n"
        self.assertEqual(
            read_bootstrap(BytesIO(at_limit)), BrokerSession(generation=GENERATION, token=TOKEN),
        )
        for label, payload in (
            ("empty", b""),
            ("unterminated", frame[:-1]),
            ("over limit", at_limit[:-1] + b" \n"),
            ("second frame", frame + frame),
            ("trailing blank line", frame + b"\n"),
        ):
            with self.subTest(label=label), self.assertRaises(BootstrapError):
                read_bootstrap(BytesIO(payload))

        oversized = BytesIO(frame[:-1].ljust(2 * BOOTSTRAP_LIMIT) + b"\n")
        with self.assertRaises(BootstrapError):
            read_bootstrap(oversized)
        self.assertLessEqual(oversized.tell(), BOOTSTRAP_LIMIT + 1)

    def test_bootstrap_rejects_invalid_fields_without_exposing_credentials(self):
        from app.local_runtime.broker_session import BootstrapError, BrokerSession, read_bootstrap

        frame = _bootstrap_frame()
        for label, payload in (
            ("invalid UTF-8", frame[:-2] + b"\xff}\n"),
            ("malformed JSON", frame[:-2] + b",}\n"),
            ("duplicate generation", frame[:-2] + b', "generation": 7}\n'),
            ("extra field", _bootstrap_frame(extra=True)),
            ("unexpected type", _bootstrap_frame(type="drishtinet-bootstrap-v0")),
            ("boolean generation", _bootstrap_frame(generation=True)),
            ("out-of-range generation", _bootstrap_frame(generation=1 << 64)),
            ("invalid credential", _bootstrap_frame(token=TOKEN + "!")),
        ):
            with self.subTest(label=label):
                with self.assertRaises(BootstrapError) as raised:
                    read_bootstrap(BytesIO(payload))
                self.assertNotIn(TOKEN, str(raised.exception))
                self.assertNotIn(TOKEN, repr(raised.exception))
                self.assertIsNone(raised.exception.__cause__)
                self.assertIsNone(raised.exception.__context__)

        session = BrokerSession(generation=GENERATION, token=TOKEN)
        self.assertNotIn(TOKEN, repr(session))


class BrokerDesktopTest(unittest.TestCase):
    def run_probe(self, probe, *, with_data_root=False):
        with tempfile.TemporaryDirectory(prefix="drishtinet-l07-") as directory:
            sandbox = Path(directory).resolve()
            env = {"PYTHONPATH": str(BACKEND), "APP_ENV": "desktop-release"}
            if with_data_root:
                env["DRISHTI_DESKTOP_DATA_ROOT"] = str(sandbox / "private-workspace")
            completed = subprocess.run(
                [sys.executable, "-B", str(Path(__file__).resolve()), probe],
                cwd=sandbox,
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
            )
        output = completed.stdout + completed.stderr
        self.assertNotIn(TOKEN, output)
        self.assertEqual(completed.returncode, 0, output)

    def test_desktop_factory_without_broker_does_not_open_workspace(self):
        self.run_probe("without-broker", with_data_root=True)

    def test_desktop_requires_one_authorization_and_current_generation(self):
        self.run_probe("request-headers")


if __name__ == "__main__":
    {"without-broker": _probe_without_broker, "request-headers": _probe_request_headers}[sys.argv[1]]()
