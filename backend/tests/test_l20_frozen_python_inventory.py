"""Verify exact frozen Python archive and source provenance.

[INPUT]: Uses synthetic CArchive, PYZ, builder TOC, and installed wheel fixtures.
[OUTPUT]: Checks digest pins, copied builder evidence, bounded archive parsing, and source attribution.
[POS]: Exercises L20 frozen Python evidence independently of installer approval.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

from base64 import urlsafe_b64encode
from hashlib import sha256
import marshal
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts.release.inventory_frozen_python import (
    CARCHIVE_ENTRY,
    COOKIE,
    COOKIE_MAGIC,
    PYZ_HEADER,
    inventory,
)


class FrozenPythonInventoryTests(TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.site = (self.root / "site-packages")
        self.project = self.root / "project"
        self.stdlib = self.root / "stdlib"
        self.dist_info = self.site / "demo_package-2.4.dist-info"
        self.dist_info.mkdir(parents=True)
        (self.dist_info / "METADATA").write_bytes(b"Name: Demo-Package\nVersion: 2.4\n")
        self.wheel = self.write_source(self.site / "demo_package" / "__init__.py", b"wheel source\n")
        self.project_file = self.write_source(self.project / "application.py", b"project source\n")
        self.stdlib_file = self.write_source(self.stdlib / "pathlib.py", b"stdlib source\n")
        digest = urlsafe_b64encode(sha256(self.wheel.read_bytes()).digest()).decode().rstrip("=")
        self.record = f"demo_package/__init__.py,sha256={digest},{self.wheel.stat().st_size}\n"
        (self.dist_info / "RECORD").write_text(self.record, encoding="utf-8")
        self.builder_pyz = self.root / "PYZ-00.pyz"
        self.build_toc = self.root / "PYZ-00.toc"
        self.engine = self.root / "drishtinet-engine"
        self.rows = [
            ("demo_package", str(self.wheel), "PYMODULE"),
            ("application", str(self.project_file), "PYMODULE"),
            ("pathlib", str(self.stdlib_file), "PYMODULE"),
            ("namespace", "-", "PYMODULE"),
        ]
        self.table = [("demo_package", (1, 17, 1)), ("application", (0, 18, 1)),
                      ("pathlib", (0, 19, 1)), ("namespace", (3, 20, 0))]
        self.write_archive(marshal.dumps(self.table, 4))
        self.build_toc.write_text(repr((str(self.builder_pyz), self.rows)), encoding="utf-8")

    def write_source(self, path, content):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        return path

    def write_archive(self, python_table, *, carchive_offset=0):
        archive = PYZ_HEADER.pack(b"PYZ\0", b"\x00\x00\x00\x00", 20) + b"\0" * 5 + b"abc" + python_table
        self.builder_pyz.write_bytes(archive)
        name = b"PYZ.pyz\0"
        toc = CARCHIVE_ENTRY.pack(CARCHIVE_ENTRY.size + len(name), carchive_offset, len(archive), len(archive), 0, b"z") + name
        cookie = COOKIE.pack(COOKIE_MAGIC, len(archive) + len(toc) + COOKIE.size, len(archive), len(toc), 312, b"libpython3.12.dylib")
        self.engine.write_bytes(b"bootloader" + archive + toc + cookie + b"signature padding")

    def create_inventory(self, **overrides):
        options = {"engine": self.engine, "engine_sha256": sha256(self.engine.read_bytes()).hexdigest(),
                   "builder_pyz": self.builder_pyz, "pyz_sha256": sha256(self.builder_pyz.read_bytes()).hexdigest(),
                   "build_toc": self.build_toc, "build_toc_sha256": sha256(self.build_toc.read_bytes()).hexdigest(),
                   "site_packages": self.site, "project_root": self.project, "stdlib_root": self.stdlib}
        return inventory(**{**options, **overrides})

    def test_reports_exact_archive_members_and_versioned_source_provenance(self):
        result = self.create_inventory()
        self.assertEqual(result["closure"], "incomplete")
        self.assertEqual(result["engine"]["filename"], "drishtinet-engine")
        self.assertEqual(result["pyz"]["sha256"], sha256(self.builder_pyz.read_bytes()).hexdigest())
        self.assertEqual(result["counts"], {"namespace": 1, "project": 1, "stdlib": 1, "wheel-record": 1})
        self.assertEqual(result["distributions"][0]["name"], "demo-package")
        self.assertEqual(result["distributions"][0]["version"], "2.4")
        members = {entry["module"]: entry for entry in result["entries"]}
        self.assertEqual(members["demo_package"]["compressed_sha256"], sha256(b"a").hexdigest())
        self.assertEqual(members["demo_package"]["source_sha256"], sha256(self.wheel.read_bytes()).hexdigest())
        self.assertEqual(members["demo_package"]["dist_info"], self.dist_info.name)
        self.assertNotIn("source_path", members["namespace"])
        self.assertNotIn(str(self.root), repr(result))

    def test_requires_all_three_hash_pins_and_an_independent_identical_builder_archive(self):
        for option in ("engine_sha256", "pyz_sha256", "build_toc_sha256"):
            with self.subTest(option=option), self.assertRaisesRegex(ValueError, "SHA-256"):
                self.create_inventory(**{option: "a" * 64})
        self.builder_pyz.write_bytes(self.builder_pyz.read_bytes() + b"different content")
        with self.assertRaisesRegex(ValueError, "embedded and builder PYZ"):
            self.create_inventory()

    def test_copied_builder_evidence_checks_the_recorded_original_path(self):
        original = self.root / "removed-build-directory" / self.builder_pyz.name
        self.build_toc.write_text(repr((str(original), self.rows)), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "does not identify"):
            self.create_inventory()
        result = self.create_inventory(original_builder_pyz=original)
        self.assertEqual(result["pyz"]["builder_filename"], self.builder_pyz.name)
        self.assertNotIn(str(original), repr(result))
        with self.assertRaisesRegex(ValueError, "does not identify"):
            self.create_inventory(original_builder_pyz=self.root / "other" / original.name)
        with self.assertRaisesRegex(ValueError, "absolute path"):
            self.create_inventory(original_builder_pyz=Path(original.name))

    def test_rejects_bad_archive_ranges_names_and_non_table_objects(self):
        for corrupted in (
            self.table + [self.table[0]],
            [*self.table[:-1], ("namespace", (3, 20, 1))],
            [("demo_package", (1, 18, 1)), *self.table[1:]],
            compile("raise RuntimeError", "fixture.py", "exec"),
        ):
            with self.subTest(corrupted=corrupted), self.assertRaisesRegex(ValueError, "PYZ"):
                self.write_archive(marshal.dumps(corrupted, 4))
                self.create_inventory()
        self.write_archive(marshal.dumps(self.table, 4), carchive_offset=1)
        with self.assertRaisesRegex(ValueError, "CArchive"):
            self.create_inventory()

    def test_rejects_toc_aliases_mismatches_and_executable_expressions(self):
        for bad_toc in (
            (str(self.builder_pyz), self.rows[:-1]),
            (str(self.builder_pyz), [*self.rows, self.rows[0]]),
            (str(self.builder_pyz), [*self.rows[:-1], ("namespace", str(self.wheel), "PYMODULE")]),
            (str(self.builder_pyz), [*self.rows[:-1], ("namespace", "-", [])]),
        ):
            with self.subTest(toc=bad_toc), self.assertRaises(ValueError):
                self.build_toc.write_text(repr(bad_toc), encoding="utf-8")
                self.create_inventory()
        marker = self.root / "side_effect"
        self.build_toc.write_text(f"open({str(marker)!r}, 'w')", encoding="utf-8")
        with self.assertRaises(ValueError):
            self.create_inventory()
        self.assertFalse(marker.exists())

    def test_rejects_outside_traversal_and_symlinked_source(self):
        outside = self.write_source(self.root / "outside.py", b"outside\n")
        link = self.project / "source-link.py"
        link.symlink_to(outside)
        for origin in (str(outside), str(link), f"{self.project}/../outside.py"):
            with self.subTest(origin=origin), self.assertRaises(ValueError):
                rows = [self.rows[0], ("application", origin, "PYMODULE"), *self.rows[2:]]
                self.build_toc.write_text(repr((str(self.builder_pyz), rows)), encoding="utf-8")
                self.create_inventory()

    def test_rejects_ambiguous_and_drifted_wheel_record_sources(self):
        record = self.dist_info / "RECORD"
        record.write_text(self.record * 2, encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "Ambiguous"):
            self.create_inventory()
        record.write_text(self.record, encoding="utf-8")
        self.wheel.write_bytes(b"modified data")
        with self.assertRaisesRegex(ValueError, "RECORD match"):
            self.create_inventory()

    def test_rejects_package_and_archive_module_identity_mismatches(self):
        for origin, error in (
            (self.site / "demo_package.py", "archive package status"),
            (self.site / "another_package" / "__init__.py", "archive module name"),
        ):
            with self.subTest(origin=origin), self.assertRaisesRegex(ValueError, error):
                rows = [("demo_package", str(origin), "PYMODULE"), *self.rows[1:]]
                self.build_toc.write_text(repr((str(self.builder_pyz), rows)), encoding="utf-8")
                self.create_inventory()
