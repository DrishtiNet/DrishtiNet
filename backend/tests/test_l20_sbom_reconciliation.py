"""
[INPUT]: Synthetic Cargo metadata, mounted app and installer inventories, freeze RECORD and frozen Python inventory.
[OUTPUT]: Verifies portable dependency evidence, candidate binding, model and preview fingerprints, declared licenses and exact Python references.
[POS]: Exercises the release inventory reconciliation before any publication decision.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

from base64 import urlsafe_b64encode
from copy import deepcopy
import csv
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts.release.generate_sbom import FROZEN_ENGINE, FROZEN_INTERNAL_PREFIX, bundle_components, cargo_declarations, make_bom
from scripts.release.inventory_macos_bundle import inventory_bundle, inventory_installer


class ReconciliationTests(TestCase):
    def setUp(self):
        self.digest = "a" * 64
        self.payload = {
            "schema_version": 1, "artifact_sha256": self.digest,
            "coverage": "bundle files and symlinks only",
            "entries": [
                {"path": "Contents/Info.plist", "type": "file", "size_bytes": 2, "sha256": "b" * 64},
                {"path": "Contents/Resources/checkpoint.pt", "type": "file", "size_bytes": 20, "sha256": "c" * 64},
                {"path": "Contents/Resources/nested/current", "type": "symlink", "target": "../checkpoint.pt"},
            ],
        }

    def test_installer_inventory_records_outer_files_and_the_canonical_install_alias(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            contents = root / "DrishtiNet.app" / "Contents"
            contents.mkdir(parents=True)
            (contents / "Info.plist").write_bytes(b"application fixture")
            background = root / ".background"
            background.mkdir()
            (background / "default.png").write_bytes(b"background fixture")
            (root / "Applications").symlink_to("/Applications", target_is_directory=True)

            outer = inventory_installer(root, self.digest)
            self.assertEqual(outer["artifact_sha256"], self.digest)
            self.assertEqual(outer["entries"], [
                {"path": ".background/default.png", "type": "file", "size_bytes": 18,
                 "sha256": hashlib.sha256(b"background fixture").hexdigest()},
                {"path": "Applications", "type": "symlink", "target": "/Applications"},
                {"path": "DrishtiNet.app", "type": "application_tree"},
            ])
            self.assertEqual([entry["path"] for entry in inventory_bundle(contents.parent, self.digest)["entries"]],
                             ["Contents/Info.plist"])
            (root / "another-alias").symlink_to("/Applications", target_is_directory=True)
            with self.assertRaises(ValueError):
                inventory_installer(root, self.digest)

    def test_file_facts_link_role_digest_and_relative_path(self):
        metadata, checkpoint, link = bundle_components(self.payload, self.digest)
        self.assertEqual(metadata["name"], "Info.plist")
        self.assertEqual(checkpoint["hashes"], [{"alg": "SHA-256", "content": "c" * 64}])
        self.assertIn({"name": "drishtinet:sbom:payload-role", "value": "model-artifact"}, checkpoint["properties"])
        self.assertIn({"name": "drishtinet:sbom:license-status", "value": "reconciliation-pending"},
                      checkpoint["properties"])
        self.assertNotIn("hashes", link)

    def test_sbom_keeps_outer_files_separate_and_checks_candidate_and_app_marker(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            contents = root / "DrishtiNet.app" / "Contents"
            contents.mkdir(parents=True)
            (contents / "Info.plist").write_bytes(b"app metadata")
            (root / ".VolumeIcon.icns").write_bytes(b"volume icon")
            (root / "Applications").symlink_to("/Applications", target_is_directory=True)
            installer = inventory_installer(root, self.digest)
            packages = root / "site-packages"
            self._python_notice_fixture(packages)
            bom = make_bom(self.digest, packages, bundle=self.payload, installer=installer)
            outer = {entry["name"]: entry for entry in bom["components"]
                     if entry["bom-ref"].startswith("urn:drishtinet:installer:")}
            self.assertEqual(set(outer), {".VolumeIcon.icns", "Applications"})
            self.assertEqual(outer[".VolumeIcon.icns"]["hashes"], [
                {"alg": "SHA-256", "content": hashlib.sha256(b"volume icon").hexdigest()},
            ])
            self.assertIn({"name": "drishtinet:sbom:symlink-target", "value": "/Applications"},
                          outer["Applications"]["properties"])
            self.assertEqual(bom["compositions"], [{"aggregate": "incomplete"}])
            with self.assertRaisesRegex(ValueError, "requires the mounted bundle"):
                make_bom(self.digest, packages, installer=installer)
            with self.assertRaisesRegex(ValueError, "does not match this candidate"):
                make_bom(self.digest, packages, bundle=self.payload, installer={**installer, "artifact_sha256": "b" * 64})
            entries = installer["entries"]
            for invalid in (
                entries[:-1], [*entries, entries[0]],
                [*entries, {**entries[0], "path": "DrishtiNet.app/Contents/icon"}],
                [entries[0], {**entries[1], "target": "/etc"}, entries[2]],
            ):
                with self.subTest(entries=invalid), self.assertRaises(ValueError):
                    make_bom(self.digest, packages, bundle=self.payload, installer={**installer, "entries": invalid})

    def test_scope_and_unsafe_inventory_records_fail_closed(self):
        with self.assertRaises(ValueError):
            list(bundle_components(self.payload, "c" * 64))
        for changed in (
            {"path": "Contents/../private"}, {"path": "/private/model.pt"},
            {"path": "Contents/Info.plist"}, {"sha256": "bad"},
        ):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                candidate = deepcopy(self.payload)
                candidate["entries"][1].update(changed)
                list(bundle_components(candidate, self.digest))
        self.payload["entries"][2]["target"] = "../../../outside"
        with self.assertRaises(ValueError):
            list(bundle_components(self.payload, self.digest))

    def test_cargo_license_declared_by_exact_resolved_source(self):
        source = "registry+https://github.com/rust-lang/crates.io-index"
        package = {"name": "fixture", "version": "1.0.0", "source": source,
                   "id": "synthetic-package-id", "license": "MIT OR Apache-2.0"}
        document = {"version": 1, "packages": [package], "resolve": {"nodes": [{"id": package["id"]}]}}
        self.assertEqual(cargo_declarations(document), {
            ("fixture", "1.0.0", source): ([{"expression": "MIT OR Apache-2.0"}], True),
        })
        document["packages"].append({**package})
        with self.assertRaises(ValueError):
            cargo_declarations(document)

    def _python_notice_fixture(self, site_packages, *, duplicate=False):
        metadata_path = "example_package-1.2.3.dist-info/METADATA"
        notice_path = "example_package-1.2.3.dist-info/licenses/nested/NOTICE"
        contents = b"fixture notice text\n"
        (site_packages / notice_path).parent.mkdir(parents=True)
        (site_packages / notice_path).write_bytes(contents)
        (site_packages / metadata_path).write_text(
            "Metadata-Version: 2.4\nName: Example-Package\nVersion: 1.2.3\nLicense-Expression: MIT\n",
            encoding="utf-8",
        )
        digest = hashlib.sha256(contents)
        record_digest = urlsafe_b64encode(digest.digest()).decode("ascii").rstrip("=")
        with (site_packages / metadata_path).with_name("RECORD").open("w", newline="", encoding="utf-8") as stream:
            writer = csv.writer(stream)
            writer.writerow((metadata_path, "", ""))
            record = (notice_path, f"sha256={record_digest}", len(contents))
            writer.writerow(record)
            if duplicate:
                writer.writerow(record)
        return {"path": FROZEN_INTERNAL_PREFIX + notice_path, "type": "file",
                "size_bytes": len(contents), "sha256": digest.hexdigest()}

    def test_l20_project_asset_references_need_exact_mounted_records(self):
        checkpoint = {
            "path": FROZEN_INTERNAL_PREFIX + "ml_engine/checkpoints/baseline_weights.pt",
            "type": "file", "size_bytes": 15_831_889,
            "sha256": "6a28b54e756ed9201d14febd16e726bf1c93a4d298eca8af05549ead6df39d03",
        }
        preview = {
            "path": FROZEN_INTERNAL_PREFIX + "test_data/benign_traffic.csv",
            "type": "file", "size_bytes": 407_305,
            "sha256": "af74aa58e8b660a6ab4a7ec6e923ff8f5e892ef8d37909386913f0dfdf3ec7a3",
        }
        packages = Path(self.enterContext(TemporaryDirectory()))
        self._python_notice_fixture(packages)
        for extra, expected in (
            ([preview, checkpoint], ("matched", "matched")),
            ([{**checkpoint, "size_bytes": 1}, {**preview, "sha256": "0" * 64}], ("mismatched", "mismatched")),
            ([{**checkpoint, "path": "Contents/baseline_weights.pt"},
              {"path": preview["path"], "type": "symlink", "target": "other.csv"}], ("missing", "symlink")),
            ([checkpoint], ("matched", "missing")),
        ):
            with self.subTest(expected=expected):
                bundle = {**self.payload, "entries": [*self.payload["entries"], *extra]}
                bom = make_bom(self.digest, packages, bundle=bundle)
                props = {item["name"]: item["value"] for item in bom["metadata"]["properties"]}
                actual = props.get("drishtinet:sbom:l20-checkpoint"), props.get("drishtinet:sbom:l20-preview")
                self.assertEqual(actual, expected)
                self.assertEqual(bom["compositions"], [{"aggregate": "incomplete"}])
                self.assertIn("model/data rights", props["drishtinet:sbom:pending-reconciliation"])

        dependencies = make_bom(self.digest, packages)
        self.assertFalse(any(
            item["name"].startswith("drishtinet:sbom:l20-") for item in dependencies["metadata"]["properties"]
        ))

    def test_loose_notice_match_links_frozen_file_to_declaring_distribution(self):
        with TemporaryDirectory() as directory:
            site_packages = Path(directory)
            notice = self._python_notice_fixture(site_packages)
            alternate = {**notice, "path": notice["path"].replace("NOTICE", "LICENSE")}
            self.payload["entries"].extend((notice, alternate))
            bom = make_bom(self.digest, site_packages, bundle=self.payload)

        def properties(component):
            return {item["name"]: item["value"] for item in component["properties"]}

        python = next(item for item in bom["components"] if item.get("purl", "").startswith("pkg:pypi/"))
        self.assertEqual(python["licenses"], [{"expression": "MIT"}])
        by_path = {properties(item).get("drishtinet:sbom:relative-path"): item for item in bom["components"]}
        matched = properties(by_path[notice["path"]])
        unmatched = properties(by_path[alternate["path"]])
        self.assertEqual(matched["drishtinet:sbom:python-notice-record-status"], "matched")
        self.assertEqual(matched["drishtinet:sbom:python-notice-record-distribution"], python["bom-ref"])
        self.assertEqual(matched["drishtinet:sbom:license-status"], "reconciliation-pending")
        self.assertEqual(unmatched["drishtinet:sbom:python-notice-record-status"], "unmatched")
        self.assertNotIn("drishtinet:sbom:python-notice-record-distribution", unmatched)
        self.assertEqual(properties(bom["metadata"])["drishtinet:sbom:python-notice-record-matches"], "1")
        self.assertEqual(properties(bom["metadata"])["drishtinet:sbom:python-notice-record-unmatched"], "1")
        self.assertEqual(bom["compositions"], [{"aggregate": "incomplete"}])

    def test_notice_without_one_exact_regular_file_record_stays_unmatched(self):
        for defect in ("size", "digest", "symlink", "duplicate record"):
            with self.subTest(defect=defect), TemporaryDirectory() as directory:
                site_packages = Path(directory)
                notice = self._python_notice_fixture(site_packages, duplicate=defect == "duplicate record")
                if defect == "size":
                    notice["size_bytes"] += 1
                elif defect == "digest":
                    notice["sha256"] = "d" * 64
                elif defect == "symlink":
                    notice = {"path": notice["path"], "type": "symlink", "target": "LICENSE"}
                payload = deepcopy(self.payload)
                payload["entries"].append(notice)
                bom = make_bom(self.digest, site_packages, bundle=payload)
                document = next(item for item in bom["components"] if item["name"] == "NOTICE")
                self.assertIn({"name": "drishtinet:sbom:python-notice-record-status", "value": "unmatched"},
                              document["properties"])
                self.assertNotIn("drishtinet:sbom:python-notice-record-distribution",
                                 {item["name"] for item in document["properties"]})

    def _frozen_python_fixture(self, site_packages):
        self._python_notice_fixture(site_packages)
        dist_info = "example_package-1.2.3.dist-info"
        directory = site_packages / dist_info
        source_path = "example_package/__init__.py"
        source = b"example source\n"
        source_hash = hashlib.sha256(source)
        record_digest = urlsafe_b64encode(source_hash.digest()).decode("ascii").rstrip("=")
        with (directory / "RECORD").open("a", newline="", encoding="utf-8") as stream:
            csv.writer(stream).writerow((source_path, f"sha256={record_digest}", len(source)))
        payload = deepcopy(self.payload)
        payload["entries"].append({"path": FROZEN_ENGINE, "type": "file", "size_bytes": 900, "sha256": "a" * 64})
        inventory = {
            "schema_version": 1, "coverage": "PYZ membership and builder source provenance only", "closure": "incomplete",
            "engine": {"filename": "drishtinet-engine", "size_bytes": 900, "sha256": "a" * 64},
            "pyz": {"entry": "PYZ.pyz", "builder_filename": "PYZ-00.pyz", "size_bytes": 500, "sha256": "b" * 64,
                    "build_toc_filename": "PYZ-00.toc", "build_toc_sha256": "c" * 64},
            "counts": {"wheel-record": 1, "namespace": 1},
            "entries": [
                {"module": "example_package", "kind": "package", "scope": "wheel-record", "dist_info": dist_info,
                 "compressed_size_bytes": 42, "compressed_sha256": "d" * 64, "source_path": source_path,
                 "source_size_bytes": len(source), "source_sha256": source_hash.hexdigest()},
                {"module": "shared", "kind": "namespace", "scope": "namespace"},
            ],
            "distributions": [{"name": "example-package", "version": "1.2.3", "dist_info": dist_info,
                               "metadata_sha256": hashlib.sha256((directory / "METADATA").read_bytes()).hexdigest(),
                               "record_sha256": hashlib.sha256((directory / "RECORD").read_bytes()).hexdigest()}],
        }
        return inventory, payload

    def _make_bom_with_frozen_python(self, site_packages, inventory, bundle, *, digest=None):
        raw = inventory if isinstance(inventory, bytes) else json.dumps(inventory).encode("utf-8")
        return make_bom(self.digest, site_packages, bundle=bundle, frozen_python=raw,
                        frozen_python_sha256=digest or hashlib.sha256(raw).hexdigest())

    def test_pyz_archive_and_versioned_membership_bind_to_exact_mounted_engine(self):
        with TemporaryDirectory() as directory:
            packages = Path(directory)
            evidence, payload = self._frozen_python_fixture(packages)
            bom = self._make_bom_with_frozen_python(packages, evidence, payload)
            original = make_bom(self.digest, packages, bundle=payload)
        engine = next(entry for entry in bom["components"] if entry["name"] == "drishtinet-engine")
        self.assertTrue(all("components" not in entry for entry in original["components"]))
        archive, = engine["components"]
        self.assertEqual(archive["name"], "PYZ.pyz")
        self.assertEqual(archive["hashes"], [{"alg": "SHA-256", "content": evidence["pyz"]["sha256"]}])
        archive_properties = {entry["name"]: entry["value"] for entry in archive["properties"]}
        self.assertEqual(archive_properties["drishtinet:sbom:pyz-member-count"], "2")
        self.assertEqual(archive_properties["drishtinet:sbom:pyz-member-wheel-record"], "example_package")
        self.assertEqual(archive_properties["drishtinet:sbom:pyz-member-namespace"], "shared")
        self.assertEqual(archive_properties["drishtinet:sbom:license-status"], "reconciliation-pending")
        self.assertNotIn("licenses", archive)
        distribution = next(entry for entry in bom["components"] if entry["bom-ref"] == "pkg:pypi/example-package@1.2.3")
        distribution_properties = {entry["name"]: entry["value"] for entry in distribution["properties"]}
        self.assertEqual(distribution_properties["drishtinet:sbom:pyz-source-attribution-archive"], archive["bom-ref"])
        self.assertEqual(distribution_properties["drishtinet:sbom:pyz-source-attributed-member"], "example_package")
        self.assertEqual(bom["compositions"], [{"aggregate": "incomplete"}])

    def test_pyz_attachment_rejects_missing_different_and_symlinked_mounted_engine(self):
        with TemporaryDirectory() as directory:
            packages = Path(directory)
            evidence, payload = self._frozen_python_fixture(packages)
            original = payload["entries"].pop()
            with self.assertRaisesRegex(ValueError, "mounted regular engine"):
                self._make_bom_with_frozen_python(packages, evidence, payload)
            for changed in ({**original, "sha256": "e" * 64}, {**original, "size_bytes": 901},
                            {"path": original["path"], "type": "symlink", "target": "other-engine"}):
                with self.subTest(changed=changed), self.assertRaisesRegex(ValueError, "mounted regular engine"):
                    self._make_bom_with_frozen_python(packages, evidence, {**payload, "entries": [*payload["entries"], changed]})

    def test_pyz_attachment_rejects_bad_counts_unknown_versions_and_duplicate_records(self):
        with TemporaryDirectory() as directory:
            packages = Path(directory)
            evidence, payload = self._frozen_python_fixture(packages)
            for field, incorrect in (
                ("counts", {"wheel-record": True, "namespace": 1}),
                ("entries", [*evidence["entries"], evidence["entries"][0]]),
                ("entries", [{**evidence["entries"][0], "dist_info": "example_package-0.0.0.dist-info"}, *evidence["entries"][1:]]),
                ("entries", [{**evidence["entries"][0], "source_sha256": "e" * 64}, *evidence["entries"][1:]]),
                ("distributions", [*evidence["distributions"], evidence["distributions"][0]]),
                ("distributions", [{**evidence["distributions"][0], "version": "0.0.0", "dist_info": "example_package-0.0.0.dist-info"}]),
                ("distributions", [{**evidence["distributions"][0], "record_sha256": "e" * 64}]),
            ):
                with self.subTest(field=field, incorrect=incorrect), self.assertRaises(ValueError):
                    self._make_bom_with_frozen_python(packages, {**evidence, field: incorrect}, payload)

    def test_dependency_cli_without_posix_file_flags(self):
        # Run the Windows workflow arguments in a fresh interpreter without POSIX open flags.
        launch = (
            "import os, runpy, sys\n"
            "for flag in ('O_DIRECTORY', 'O_NOFOLLOW', 'O_NONBLOCK'):\n"
            "    vars(os).pop(flag, None)\n"
            "sys.argv = sys.argv[1:]\n"
            "runpy.run_path(sys.argv[0], run_name='__main__')"
        )
        with TemporaryDirectory() as directory:
            root = Path(directory)
            packages = root / "site-packages"
            evidence, payload = self._frozen_python_fixture(packages)
            cargo = root / "cargo-metadata.json"
            cargo.write_text('{"version":1,"packages":[],"resolve":{"nodes":[]}}', encoding="utf-8")
            script = Path(__file__).resolve().parents[2] / "scripts/release/generate_sbom.py"
            cli = [sys.executable, "-I", "-B", "-c", launch, str(script),
                   "--artifact-sha256", self.digest, "--python-site-packages", str(packages),
                   "--cargo-metadata", str(cargo)]
            run = subprocess.run(cli, capture_output=True, text=True, check=False)
            self.assertEqual(run.returncode, 0, run.stderr)
            bom = json.loads(run.stdout)
            self.assertEqual(bom["metadata"]["component"]["bom-ref"], f"urn:sha256:{self.digest}")
            self.assertEqual(bom["compositions"], [{"aggregate": "incomplete"}])
            self.assertNotIn("verified PYZ", run.stdout)
            self.assertIn("pkg:pypi/example-package@1.2.3", run.stdout)
            self.assertIn("drishtinet:sbom:cargo-resolve", run.stdout)

            bundle, frozen = root / "bundle.json", root / "frozen.json"
            bundle.write_text(json.dumps(payload), encoding="utf-8")
            frozen.write_text(json.dumps(evidence), encoding="utf-8")
            blocked = subprocess.run(
                [*cli, "--bundle-inventory", str(bundle), "--frozen-python-inventory", str(frozen),
                 "--frozen-python-inventory-sha256", hashlib.sha256(frozen.read_bytes()).hexdigest()],
                capture_output=True, text=True, check=False)
            self.assertEqual(blocked.returncode, 2)
            self.assertIn("requires POSIX file safeguards", blocked.stderr)
            self.assertEqual(blocked.stdout, "")

    def test_pyz_attachment_pins_raw_json_and_requires_paired_cli_arguments(self):
        with TemporaryDirectory() as directory:
            packages = Path(directory).resolve()
            evidence, payload = self._frozen_python_fixture(packages)
            with self.assertRaisesRegex(ValueError, "pinned SHA-256"):
                self._make_bom_with_frozen_python(packages, evidence, payload, digest="e" * 64)
            duplicate = b'{"schema_version":1,' + json.dumps(evidence).encode("utf-8")[1:]
            with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
                self._make_bom_with_frozen_python(packages, duplicate, payload)
            archive_path = packages / "pyz.json"
            archive_path.write_text(json.dumps(evidence), encoding="utf-8")
            bundle_path = packages / "bundle.json"
            bundle_path.write_text(json.dumps(payload), encoding="utf-8")
            cli = [sys.executable, "-I", "-B", str(Path(__file__).resolve().parents[2] / "scripts/release/generate_sbom.py"),
                   "--artifact-sha256", self.digest, "--python-site-packages", str(packages),
                   "--bundle-inventory", str(bundle_path), "--frozen-python-inventory", str(archive_path)]
            incomplete = subprocess.run(cli, capture_output=True, text=True, check=False)
            self.assertEqual(incomplete.returncode, 2)
            self.assertIn("requires both its file and SHA-256", incomplete.stderr)
            complete = subprocess.run([*cli, "--frozen-python-inventory-sha256", hashlib.sha256(archive_path.read_bytes()).hexdigest()],
                                      capture_output=True, text=True, check=True)
            self.assertEqual(json.loads(complete.stdout)["compositions"], [{"aggregate": "incomplete"}])

    def test_pyz_attachment_counts_metadata_towards_aggregate_input_limit(self):
        with TemporaryDirectory() as directory:
            packages = Path(directory)
            evidence, payload = self._frozen_python_fixture(packages)
            record_size = (packages / evidence["distributions"][0]["dist_info"] / "RECORD").stat().st_size
            with patch("scripts.release.generate_sbom.MAX_PYZ_RECORD_BYTES", record_size):
                with self.assertRaisesRegex(ValueError, "metadata and RECORD data exceed"):
                    self._make_bom_with_frozen_python(packages, evidence, payload)
