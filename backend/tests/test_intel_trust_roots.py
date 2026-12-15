"""
[INPUT]: Uses disposable trust-root inputs and stand-ins for PyInstaller collection.
[OUTPUT]: Verifies build admission, exact-byte staging, and runtime trust fallback.
[POS]: Exercises the engine spec and its shared public-root schema without freezing an executable.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

import json
import os
import sys
import unittest
from hashlib import sha256
from pathlib import Path
from runpy import run_path
from tempfile import TemporaryDirectory
from types import ModuleType, SimpleNamespace
from unittest.mock import patch

from app.local_runtime import intel_pack_service
from intel_pack_fixtures import SYNTHETIC_KEY_ID, SYNTHETIC_PUBLIC_KEY

_SPEC = Path(__file__).resolve().parents[2] / "packaging/engine/drishtinet_engine.spec"
_FILE_VAR = "DRISHTI_INTEL_TRUST_FILE"
_DIGEST_VAR = "DRISHTI_INTEL_TRUST_SHA256"
_KEY_HEX = SYNTHETIC_PUBLIC_KEY.hex()


class IntelTrustRootsTest(unittest.TestCase):
    def setUp(self):
        self.source = Path(self.enterContext(TemporaryDirectory())) / "intel_trust_roots.json"
        self.raw = json.dumps({SYNTHETIC_KEY_ID: _KEY_HEX}, indent=2).encode("utf-8")

    def freeze(self, inputs, on_collect=None):
        environment = dict(os.environ)
        environment.pop(_FILE_VAR, None)
        environment.pop(_DIGEST_VAR, None)
        environment.update(inputs)
        modules = {name: ModuleType(name) for name in (
            "PyInstaller", "PyInstaller.utils", "PyInstaller.utils.hooks",
        )}
        modules["PyInstaller.utils.hooks"].collect_data_files = lambda *args, **kwargs: []

        def analysis(_scripts, *, datas, **options):
            return SimpleNamespace(pure=[], scripts=[], binaries=[], datas=datas)

        def collect(_executable, _binaries, datas, **options):
            inputs = [Path(source) for source, dest in datas if dest == "app/local_runtime"]
            if on_collect is not None:
                on_collect(inputs)
            return inputs

        with (
            patch.dict(os.environ, environment, clear=True),
            patch.dict(sys.modules, modules),
            patch.object(sys, "platform", "darwin"),
            patch("platform.machine", return_value="arm64"),
        ):
            return run_path(str(_SPEC), init_globals={
                "SPECPATH": str(_SPEC.parent), "Analysis": analysis,
                "PYZ": lambda *_: None, "EXE": lambda *args, **kwargs: None, "COLLECT": collect,
            })["bundle"]

    def runtime_keys(self):
        with patch.object(intel_pack_service, "_TRUST_FILE", self.source):
            intel_pack_service._trusted_keys.cache_clear()
            try:
                return intel_pack_service._trusted_keys()
            finally:
                intel_pack_service._trusted_keys.cache_clear()

    def provisioned_inputs(self, raw):
        return {_FILE_VAR: str(self.source), _DIGEST_VAR: sha256(raw).hexdigest()}

    def test_unkeyed_default(self):
        self.assertEqual(self.freeze({}), [])
        self.assertEqual(self.runtime_keys(), {})

    def test_rejects_one_sided_or_noncanonical_digest(self):
        self.source.write_bytes(self.raw)
        inputs = self.provisioned_inputs(self.raw)
        cases = (
            {_FILE_VAR: inputs[_FILE_VAR]},
            {_DIGEST_VAR: inputs[_DIGEST_VAR]},
            {**inputs, _DIGEST_VAR: inputs[_DIGEST_VAR].upper()},
            {**inputs, _DIGEST_VAR: ""},
        )
        for index, case in enumerate(cases):
            with self.subTest(case=index), self.assertRaisesRegex(SystemExit, "Set both"):
                self.freeze(case)

    def test_rejects_digest_mismatch(self):
        self.source.write_bytes(self.raw)
        with self.assertRaisesRegex(SystemExit, "SHA-256 mismatch"):
            self.freeze(self.provisioned_inputs(self.raw + b"\n"))

    def test_rejects_malformed_roots_with_matching_digest(self):
        cases = {
            "duplicate key": f'{{"{SYNTHETIC_KEY_ID}":"{_KEY_HEX}","{SYNTHETIC_KEY_ID}":"{_KEY_HEX}"}}'.encode(),
            "invalid key ID": json.dumps({"-invalid": _KEY_HEX}).encode(),
            "uppercase hex": json.dumps({SYNTHETIC_KEY_ID: _KEY_HEX.upper()}).encode(),
            "whitespace in hex": json.dumps({SYNTHETIC_KEY_ID: _KEY_HEX + " "}).encode(),
            "empty object": b"{}",
            "invalid UTF-8": b"\xff",
            "too many keys": json.dumps({f"fixture-{i}": _KEY_HEX for i in range(17)}).encode(),
        }
        for name, raw in cases.items():
            with self.subTest(case=name):
                self.source.write_bytes(raw)
                with self.assertRaisesRegex(SystemExit, "Invalid advisory trust-root JSON"):
                    self.freeze(self.provisioned_inputs(raw))
                self.assertEqual(self.runtime_keys(), {})

    def test_rejects_oversized_source(self):
        raw = self.raw.ljust(4097, b" ")
        self.source.write_bytes(raw)
        with self.assertRaisesRegex(SystemExit, "regular intel_trust_roots.json"):
            self.freeze(self.provisioned_inputs(raw))
        self.assertEqual(self.runtime_keys(), {})

    def test_rejects_directory_source(self):
        self.source.mkdir()
        with self.assertRaisesRegex(SystemExit, "regular intel_trust_roots.json"):
            self.freeze(self.provisioned_inputs(self.raw))

    def test_rejects_symlink_source(self):
        target = self.source.with_name("roots-target.json")
        target.write_bytes(self.raw)
        try:
            self.source.symlink_to(target)
        except OSError:
            self.skipTest("Symlink creation is unavailable.")
        with self.assertRaisesRegex(SystemExit, "regular intel_trust_roots.json"):
            self.freeze(self.provisioned_inputs(self.raw))

    def test_collects_exact_validated_bytes_from_private_copy(self):
        roots = {f"fixture-{i}": _KEY_HEX for i in range(16)}
        raw = json.dumps(roots, indent=2).encode().ljust(4096, b" ")
        self.source.write_bytes(raw)
        self.assertTrue(self.runtime_keys() == dict.fromkeys(roots, SYNTHETIC_PUBLIC_KEY))

        def replace_source(staged):
            self.source.write_bytes(b"{}")
            self.assertEqual(len(staged), 1)
            self.assertNotEqual(staged[0], self.source)
            self.assertEqual(staged[0].name, self.source.name)
            self.assertTrue(staged[0].read_bytes() == raw)

        staged = self.freeze(self.provisioned_inputs(raw), on_collect=replace_source)
        self.assertFalse(staged[0].exists())
