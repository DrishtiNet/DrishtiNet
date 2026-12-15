"""
[INPUT]: Reads the desktop sidecar source, the native provider status source, and an ordinary recovered workspace.
[OUTPUT]: Boundary assertions for loopback bind, default-off provider settings, and read-only recovery.
[POS]: DN-B03 source and local-runtime checks. The provider check is source text, not native proof.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import ast
import sys
import tempfile
import unittest
from pathlib import Path

_REPO = Path(__file__).resolve().parents[2]
_LOOPBACK = frozenset({"127.0.0.1", "::1"})
_PEER_MUTATIONS = frozenset({
    "commit_endpoint_peer",
    "rotate_endpoint_peer",
    "revoke_endpoint_peer",
})


def _string_literal(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and type(node.value) is str:
        return node.value
    return None


def _bind_host(node: ast.AST) -> str | None:
    if isinstance(node, ast.Tuple) and node.elts:
        return _string_literal(node.elts[0])
    return _string_literal(node)


def desktop_server_bind_literals(source: str) -> list[str]:
    """Return host strings from bind() calls and host= keywords in sidecar.py.

    A non-literal host is reported as '<nonliteral>' so the loopback check fails closed.
    """
    found = []
    for node in ast.walk(ast.parse(source)):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if isinstance(func, ast.Attribute) and func.attr == "bind" and node.args:
            host = _bind_host(node.args[0])
            found.append(host if host is not None else "<nonliteral>")
        for keyword in node.keywords:
            if keyword.arg == "host":
                host = _string_literal(keyword.value)
                found.append(host if host is not None else "<nonliteral>")
    return found


def _rust_function_body(text: str, signature: str, *, start: int = 0) -> str:
    found = text.find(signature, start)
    if found < 0:
        raise AssertionError(f"missing Rust signature {signature}")
    brace = text.find("{", found)
    if brace < 0:
        raise AssertionError(f"missing body for {signature}")
    depth = 0
    for index in range(brace, len(text)):
        character = text[index]
        if character == "{":
            depth += 1
        elif character == "}":
            depth -= 1
            if depth == 0:
                return text[brace:index + 1]
    raise AssertionError(f"unclosed body for {signature}")


class DanieBoundaryTests(unittest.TestCase):
    def test_desktop_sidecar_bind_literals_are_loopback(self):
        """Import the bind function and scan sidecar.py for desktop server hosts.

        `_serve` is the function that binds the desktop server. It is not called:
        calling it starts the application. The broker is the authenticated client of
        the port this process announces. This scan is the bind check for sidecar.py.
        """
        import app.local_runtime.sidecar as sidecar

        self.assertTrue(callable(sidecar._serve))
        source = Path(sidecar.__file__).read_text(encoding="utf-8")
        literals = desktop_server_bind_literals(source)
        self.assertGreaterEqual(len(literals), 2, literals)
        self.assertLessEqual(set(literals), _LOOPBACK, literals)
        self.assertIn("127.0.0.1", literals)
        self.assertNotIn("0.0.0.0", literals)
        self.assertNotIn("<nonliteral>", literals)

    def test_ai_provider_default_is_off_in_source(self):
        """Source boundary check of ai_provider_status.rs. This is not native proof.

        The desktop provider default is Settings::default in that file. The legacy
        service client is a different path and is not treated as this default.
        """
        path = _REPO / "frontend/src-tauri/src/ai_provider_status.rs"
        text = path.read_text(encoding="utf-8")
        impl = text.find("impl Default for Settings")
        self.assertGreaterEqual(impl, 0, "source boundary check failed: Default for Settings is missing")
        body = _rust_function_body(text, "fn default", start=impl)
        self.assertIn("enabled: false", body)
        self.assertNotIn("enabled: true", body)
        snapshot = _rust_function_body(text, "fn snapshot")
        self.assertIn('(false, _) => "off"', snapshot)

    def test_ordinary_recovery_is_read_only_and_does_not_copy_peer_grants(self):
        """Call validate_recovery and show it does not write or mutate peer grants."""
        from app.local_runtime.recovery_open import validate_recovery
        from app.local_runtime.workspace import open_workspace, read_workspace

        temporary = tempfile.TemporaryDirectory(prefix="drishtinet-danie-b03-")
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name).resolve()
        with open_workspace(root) as opened:
            principal = opened.principal
            schema_version = opened.schema_version
        database = root / "workspace" / "state.sqlite3"
        before = database.read_bytes()
        before_names = sorted(path.name for path in (root / "workspace").iterdir())
        with read_workspace(database) as connection:
            peer_count = connection.execute("SELECT count(*) FROM main.endpoint_peers").fetchone()[0]
        self.assertEqual(peer_count, 0)

        import app.local_runtime.recovery_open as recovery_open

        calls: list[str] = []
        uris: list[object] = []

        def trace(frame, event, arg):
            if event == "call":
                name = frame.f_code.co_name
                if name in _PEER_MUTATIONS or ("peer" in name and ("grant" in name or "copy" in name)):
                    module = frame.f_globals.get("__name__", "")
                    calls.append(f"{module}.{name}")
            return trace

        real_connect = recovery_open.sqlite3.connect

        def connect(*args, **kwargs):
            if args:
                uris.append(args[0])
            return real_connect(*args, **kwargs)

        previous = sys.getprofile()
        sys.setprofile(trace)
        recovery_open.sqlite3.connect = connect
        try:
            recovered = validate_recovery(root)
        finally:
            recovery_open.sqlite3.connect = real_connect
            sys.setprofile(previous)

        self.assertEqual(calls, [])
        self.assertEqual(recovered.principal, principal)
        self.assertEqual(recovered.schema_version, schema_version)
        self.assertEqual(database.read_bytes(), before)
        self.assertEqual(sorted(path.name for path in (root / "workspace").iterdir()), before_names)
        self.assertTrue(uris)
        self.assertTrue(all(isinstance(uri, str) and "mode=ro" in uri and "mode=rw" not in uri for uri in uris))
        with read_workspace(database) as connection:
            after_count = connection.execute("SELECT count(*) FROM main.endpoint_peers").fetchone()[0]
        self.assertEqual(after_count, 0)


if __name__ == "__main__":
    unittest.main()
