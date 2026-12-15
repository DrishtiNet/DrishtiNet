"""
[INPUT]: Uses synthetic Tauri NSIS scripts with small and large resource lists and two disposable Windows binary fixtures.
[OUTPUT]: Verifies installer size and digest binding, input rejection and redaction of builder failures.
[POS]: Exercises the Windows packaging handoff parser on any Python build host.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

from contextlib import redirect_stderr
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
from runpy import run_path
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch


sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from scripts.installer import windows_webview2_handoff as cli
from scripts.installer.windows_webview2_handoff import embedded_input, handoff


_GUID = "12345678-abcd-1234-abcd-abcdef123456"
_FILENAME = "MicrosoftEdgeWebView2RuntimeInstallerX64.exe"
_PATH = f"C:\\Build $$ Cache\\Tauri\\x64\\{_GUID}\\{_FILENAME}"


def script(path=_PATH, *, mode="offlineInstaller", arch="x64"):
    return (f'!define ARCH "{arch}"\r\n!define INSTALLWEBVIEW2MODE "{mode}"\r\n'
            f'!define WEBVIEW2INSTALLERPATH "{path}"\r\n'
            '  File "/oname=$TEMP\\MicrosoftEdgeWebView2RuntimeInstaller.exe" "${WEBVIEW2INSTALLERPATH}"\r\n'
            ).encode("utf-8-sig")


class WebView2HandoffTests(TestCase):
    def test_cli_reports_only_fixed_stage_and_reason(self):
        with TemporaryDirectory() as root:
            source = Path(root, "private-build-script.nsi")
            output = Path(root, "result.json")
            argv = ["handoff", "--script", str(source), "--installer", str(Path(root, "setup.exe")),
                    "--output", str(output)]
            for data, code in (
                (None, "script-read:missing"),
                (b"", "script-check:empty"),
                (script().ljust(cli._MAX_SCRIPT + 1, b";"), "script-check:oversize"),
                (b"\xff", "script-check:encoding"),
                (script(arch="arm64"), "script-check:definitions"),
                (script().replace(b"File ", b"Exec "), "script-check:embedding"),
                (script(_PATH.replace("x64", "x86")), "script-check:path"),
                (script(), "binary-check:access-denied"),
            ):
                with self.subTest(code=code):
                    if data is not None:
                        source.write_bytes(data)
                    stderr = StringIO()
                    with (
                        patch.object(cli, "os", SimpleNamespace(name="nt")),
                        patch.object(sys, "argv", argv),
                        patch.object(cli, "handoff", side_effect=PermissionError("private error", _PATH)),
                        redirect_stderr(stderr),
                        self.assertRaises(SystemExit) as exit_status,
                    ):
                        cli.main()
                    self.assertEqual(exit_status.exception.code, 2)
                    self.assertIn(f"[{code}]", stderr.getvalue())
                    for private in (root, source.name, "private error", _GUID, "Build"):
                        self.assertNotIn(private, stderr.getvalue())
                    self.assertFalse(output.exists())

    def test_large_resource_list_is_hashed_and_checked_through_eof(self):
        resources = [rf"binaries\runtime\_internal\torch\distributed\checkpoint\module_{i:04d}.py"
                     for i in range(4096)]
        copies = "".join(f'    File /a "/oname={name}" "C:\\build\\frontend\\src-tauri\\{name}"\r\n'
                         for name in resources)
        deletes = "".join(f'    Delete "$INSTDIR\\{name}"\r\n' for name in resources)
        source = script() + (copies + deletes).encode()
        self.assertGreater(len(source), 1024 * 1024)
        with TemporaryDirectory() as root:
            setup, installer = Path(root, "setup.exe"), Path(root, _FILENAME)
            setup.write_bytes(b"MZsetup")
            installer.write_bytes(b"MZoffline input")
            evidence = handoff(source, setup, installer)
        self.assertEqual(evidence["nsis_script_sha256"], sha256(source).hexdigest())
        with self.assertRaisesRegex(ValueError, "NSIS must select one"):
            embedded_input(source + b'!define ARCH "x64"\r\n')

    def test_binds_exact_setup_executable_and_selected_input_without_paths(self):
        with TemporaryDirectory() as root:
            setup, installer = Path(root, "DrishtiNet_0.1.0_x64-setup.exe"), Path(root, _FILENAME)
            setup_bytes, installer_bytes = b"MZsynthetic setup", b"MZtest offline WebView2 bytes"
            setup.write_bytes(setup_bytes)
            installer.write_bytes(installer_bytes)
            evidence = handoff(script(), setup, installer)
        self.assertEqual(evidence["installer"]["sha256"], sha256(setup_bytes).hexdigest())
        self.assertEqual(evidence["webview2"], {
            "mode": "offlineInstaller", "architecture": "x64", "artifact_id": f"webview2-x64-{_GUID}",
            "sha256": sha256(installer_bytes).hexdigest(),
        })
        self.assertEqual(evidence["nsis_script_sha256"], sha256(script()).hexdigest())
        self.assertNotIn("Build", json.dumps(evidence))
        self.assertIn("$ Cache", str(embedded_input(script())))

    def test_rejects_inconsistent_architectures_and_unbound_or_unsafe_paths(self):
        for invalid in (
            script(mode="embedBootstrapper"), script(arch="arm64"), script(_PATH.replace("x64", "x86")),
            script(_PATH.replace(_GUID, "..")), script(_PATH.replace("$$", "$TEMP")),
            script(_PATH.replace("C:", "")), script(_PATH + ":alternate"),
            script().replace(b'File ', b'Exec '), script() + b'!define ARCH "x64"\n',
        ):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                embedded_input(invalid)

    def test_rejects_missing_or_non_windows_bytes(self):
        with TemporaryDirectory() as root:
            setup, installer = Path(root, "setup.exe"), Path(root, _FILENAME)
            setup.write_bytes(b"MZsetup")
            with self.assertRaises(OSError):
                handoff(script(), setup, installer)
            installer.write_bytes(b"not an executable")
            with self.assertRaises(ValueError):
                handoff(script(), setup, installer)

    def test_tester_cli_compares_setup_size_even_when_digest_matches(self):
        path = Path(__file__).resolve().parents[2] / "scripts/qualification/verify-windows-installer-evidence.py"
        verifier = run_path(str(path))
        with TemporaryDirectory() as root:
            setup = Path(root, verifier["INSTALLER_FILENAME"])
            installer, record = Path(root, _FILENAME), Path(root, "WEBVIEW2-HANDOFF.json")
            setup.write_bytes(b"MZsynthetic setup")
            installer.write_bytes(b"MZoffline input")
            evidence = handoff(script(), setup, installer)
            digest = evidence["installer"]["sha256"]
            pending = {"outcome": "pending", "observations": {}, "evidence_ids": [], "blocker_id": None}
            observed = {
                "schema_version": 1, "source_commit": "a" * 40, "packaged_changes_id": None,
                "installer_filename": setup.name, "expected_installer_sha256": digest,
                "observed_installer_sha256": digest, "workspace_schema": 22, "webview2": evidence["webview2"],
                "windows": {"edition": "test", "version": "1", "build": "1", "architecture": "x64"},
                "run_at": "2026-01-01T00:00:00Z", "network_isolation_id": "fixture",
                "checks": {key: pending for key in verifier["REQUIRED_OBSERVATIONS"]},
                "limitations": verifier["LIMITATIONS"],
            }
            for delta in (0, -1, 1):
                with self.subTest(delta=delta):
                    evidence["installer"]["size_bytes"] = setup.stat().st_size + delta
                    record.write_text(json.dumps(evidence), encoding="utf-8")
                    result = subprocess.run(
                        [sys.executable, "-I", "-B", str(path), "--installer", str(setup),
                         "--webview2-handoff", str(record), "--workspace-schema", "22"],
                        input=json.dumps(observed), text=True, capture_output=True, timeout=15,
                    )
                    self.assertEqual(result.returncode, 2 if delta else 1, result.stderr)
                    decision = json.loads(result.stdout)
                    self.assertEqual(decision["decision"], "blocked" if delta else "pending")
                    if delta:
                        self.assertEqual(decision["error"], "builder handoff does not match the supplied installer size")

    def test_tester_accepts_matching_handoff_and_rejects_another_setup(self):
        verifier = run_path(str(Path(__file__).resolve().parents[2]
                                / "scripts/qualification/verify-windows-installer-evidence.py"))
        with TemporaryDirectory() as root:
            setup = Path(root, verifier["INSTALLER_FILENAME"])
            installer, record = Path(root, _FILENAME), Path(root, "WEBVIEW2-HANDOFF.json")
            setup.write_bytes(b"MZactual setup")
            installer.write_bytes(b"MZoffline input")
            evidence = handoff(script(), setup, installer)
            record.write_text(json.dumps(evidence), encoding="utf-8")
            builder_digest, artifact_id, webview2_digest = verifier["load_builder_handoff"](record)
            args = SimpleNamespace(installer=setup, webview2_setup_sha256=builder_digest,
                                   webview2_artifact_id=artifact_id, webview2_sha256=webview2_digest)
            observed = {"installer_filename": setup.name, "expected_installer_sha256": builder_digest,
                        "observed_installer_sha256": builder_digest, "webview2": evidence["webview2"]}
            verifier["validate_identity"](observed, args)
            setup.write_bytes(b"MZother setup")
            with self.assertRaisesRegex(verifier["RecordError"], "builder handoff does not match"):
                verifier["validate_identity"](observed, args)
