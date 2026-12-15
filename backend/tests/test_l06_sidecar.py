"""
[INPUT]: Sends synthetic broker sessions over inherited stdin to disposable sidecar processes.
[OUTPUT]: Verifies the loopback announcement, authenticated readiness, session rotation, and shutdown.
[POS]: Exercises the sidecar through its supervisor-facing process boundary.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
import json
import queue
import signal
import subprocess
import sys
import tempfile
import threading
import unittest
from contextlib import closing
from http.client import HTTPConnection
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[1]
LOOPBACK = "127.0.0.1"
STARTUP_TIMEOUT = 30
SHUTDOWN_TIMEOUT = 10
FIRST_TOKEN = "a" * 64
SECOND_TOKEN = "b" * 64

PROBE = """
import json
import runpy
import sys
import weakref
from pathlib import Path

observe_server = sys.argv.pop(1) == "observe"
bound_socket = None

def guard_socket(event, arguments):
    global bound_socket
    if event == "socket.bind":
        listener, address = arguments
        if not observe_server or bound_socket is not None or address != ("127.0.0.1", 0):
            Path("unexpected-socket").touch()
            raise AssertionError("Unexpected socket bind")
        bound_socket = weakref.ref(listener)
    elif event in ("socket.connect", "socket.getaddrinfo"):
        Path("unexpected-socket").touch()
        raise AssertionError("The sidecar must not make outbound connections")

sys.addaudithook(guard_socket)

if observe_server:
    from uvicorn import Server

    startup = Server.startup
    shutdown = Server.shutdown

    async def observe_startup(server, sockets=None):
        assert sockets and len(sockets) == 1
        assert bound_socket is not None and sockets[0] is bound_socket()
        address = sockets[0].getsockname()
        await startup(server, sockets=sockets)
        Path("listener.json").write_text(json.dumps(address), encoding="utf-8")

    async def observe_shutdown(server, sockets=None):
        await shutdown(server, sockets=sockets)
        assert server.config.app.state.workspace is None
        Path("shutdown-complete").touch()

    Server.startup = observe_startup
    Server.shutdown = observe_shutdown

runpy.run_module("app.local_runtime.sidecar", run_name="__main__", alter_sys=True)
"""
SIDECAR = [sys.executable, "-B", "-c", PROBE]


def _bootstrap(generation, token):
    return json.dumps({
        "type": "drishtinet-bootstrap-v1",
        "generation": generation,
        "token": token,
    }) + "\n"


class SidecarStartupTest(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(tempfile.TemporaryDirectory(prefix="drishtinet-l06-sidecar-"))
        self.sandbox = Path(directory).resolve()
        self.root = self.sandbox / "desktop-data"
        self.env = {
            "PYTHONPATH": str(BACKEND),
            "DATABASE_URL": "sqlite:///:memory:",
        }
        self.desktop_env = {
            **self.env,
            "APP_ENV": "desktop-release",
            "DRISHTI_DESKTOP_DATA_ROOT": str(self.root),
        }

    def test_rejects_missing_or_wrong_desktop_configuration(self):
        cases = (
            ("missing profile", {"DRISHTI_DESKTOP_DATA_ROOT": str(self.root)}),
            ("wrong profile", {"APP_ENV": "development", "DRISHTI_DESKTOP_DATA_ROOT": str(self.root)}),
            ("missing data root", {"APP_ENV": "desktop-release"}),
            ("relative data root", {"APP_ENV": "desktop-release", "DRISHTI_DESKTOP_DATA_ROOT": self.root.name}),
        )
        for problem, overrides in cases:
            with self.subTest(problem=problem):
                completed = subprocess.run(
                    [*SIDECAR, "reject"],
                    cwd=self.sandbox,
                    env={**self.env, **overrides},
                    input=_bootstrap(1, FIRST_TOKEN),
                    capture_output=True,
                    text=True,
                    timeout=STARTUP_TIMEOUT,
                )
                self.assertEqual(completed.returncode, 2, completed.stderr)
                self.assertEqual(completed.stdout, "", completed.stderr)
                self.assertIn("DRISHTI_DESKTOP_DATA_ROOT", completed.stderr)
                self.assertEqual(list(self.sandbox.iterdir()), [])

    def test_rejected_bootstrap_leaves_workspace_unopened(self):
        valid = _bootstrap(1, FIRST_TOKEN)
        cases = (
            ("missing record", ""),
            ("unterminated record", valid.rstrip("\n")),
            ("invalid token", _bootstrap(1, FIRST_TOKEN.upper())),
            ("extra record", valid + valid),
        )
        for problem, bootstrap in cases:
            with self.subTest(problem=problem):
                completed = subprocess.run(
                    [*SIDECAR, "reject"],
                    cwd=self.sandbox,
                    env=self.desktop_env,
                    input=bootstrap,
                    capture_output=True,
                    text=True,
                    timeout=STARTUP_TIMEOUT,
                )
                self.assertEqual(completed.returncode, 1, completed.stderr)
                self.assertEqual(completed.stdout, "", completed.stderr)
                self.assertEqual(list(self.sandbox.iterdir()), [])

    def test_announces_held_loopback_listener_and_shuts_down_gracefully(self):
        child, port, stopped = self._launch(1, FIRST_TOKEN)
        status, body = self._health(port, 1, FIRST_TOKEN)
        self.assertEqual(status, 200)
        health = json.loads(body)
        self.assertEqual(health["status"], "ok")
        self.assertEqual(health["profile"], "desktop-release")
        self.assertEqual(health["egress"], "offline")
        self.assertIs(health["ready"], True)
        self.assertIs(health["capabilities"]["workspace"], True)
        self.assertEqual(health["schema_version"], 22)
        self.assertEqual(health["generation"], 1)
        self.assertTrue((self.root / "workspace" / "state.sqlite3").is_file())
        self._stop(child, stopped)

    def test_relaunch_rejects_stale_token_and_generation(self):
        child, port, stopped = self._launch(1, FIRST_TOKEN)
        self.assertEqual(self._health(port, 1, FIRST_TOKEN)[0], 200)
        self._stop(child, stopped)

        child, port, stopped = self._launch(2, SECOND_TOKEN)
        for reason, generation, token, expected_status in (
            ("stale token", 2, FIRST_TOKEN, 401),
            ("stale generation", 1, SECOND_TOKEN, 409),
        ):
            with self.subTest(reason=reason):
                status, body = self._health(port, generation, token)
                self.assertEqual(status, expected_status, body)
        status, body = self._health(port, 2, SECOND_TOKEN)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["generation"], 2)
        self._stop(child, stopped)

    def _launch(self, generation, token):
        launch_dir = self.sandbox / f"launch-{generation}"
        launch_dir.mkdir()
        child = self.enterContext(subprocess.Popen(
            [*SIDECAR, "observe"],
            cwd=launch_dir,
            env=self.desktop_env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
        ))
        self.addCleanup(self._reap_child, child)
        with child.stdin as stream:
            stream.write(_bootstrap(generation, token).encode("ascii"))
        # Closing stdin delivers EOF before startup. communicate() must skip the closed stream.
        child.stdin = None

        lines = queue.Queue(maxsize=1)
        threading.Thread(target=lambda: lines.put(child.stdout.readline(4096)), daemon=True).start()
        try:
            line = lines.get(timeout=STARTUP_TIMEOUT)
        except queue.Empty:
            self.fail("Sidecar did not announce its listener before the startup deadline")
        if not line:
            _, stderr = child.communicate(timeout=SHUTDOWN_TIMEOUT)
            self.fail(f"Sidecar exited before announcing its listener: {stderr.decode(errors='replace')}")
        self.assertTrue(line.endswith(b"\n"), line)
        announcement = json.loads(line)
        port = announcement["port"]
        self.assertIs(type(port), int)
        self.assertTrue(1 <= port <= 65535, port)
        self.assertIs(type(announcement["generation"]), int)
        self.assertEqual(announcement, {
            "type": "drishtinet-sidecar-v2",
            "pid": child.pid,
            "port": port,
            "generation": generation,
        })
        actual_address = json.loads((launch_dir / "listener.json").read_text(encoding="utf-8"))
        self.assertEqual(actual_address, [LOOPBACK, port])
        self.assertIsNone(child.poll())
        return child, port, launch_dir / "shutdown-complete"

    @staticmethod
    def _health(port, generation, token):
        with closing(HTTPConnection(LOOPBACK, port, timeout=5)) as connection:
            connection.request("GET", "/health", headers={
                "Authorization": f"Bearer {token}",
                "X-Drishti-Generation": str(generation),
            })
            response = connection.getresponse()
            return response.status, response.read()

    def _stop(self, child, stopped):
        self.assertFalse(stopped.exists())
        self.assertIsNone(child.poll())
        child.terminate()
        stdout, stderr = child.communicate(timeout=SHUTDOWN_TIMEOUT)
        log = stderr.decode(errors="replace")
        # Uvicorn can re-raise SIGTERM after the ASGI shutdown completes.
        self.assertIn(child.returncode, (0, -signal.SIGTERM), log)
        self.assertFalse((stopped.parent / "unexpected-socket").exists(), log)
        self.assertTrue(stopped.is_file(), log)
        self.assertEqual(stdout, b"", log)

    @staticmethod
    def _reap_child(child):
        if child.poll() is None:
            child.kill()
            child.wait(timeout=SHUTDOWN_TIMEOUT)
