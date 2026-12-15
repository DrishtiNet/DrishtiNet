"""
[INPUT]: Uses synthetic signed advisory packs, package intervals, and scoped software observations.
[OUTPUT]: Exercises range admission, package identity, temporal scope, and evidence provenance.
[POS]: Covers the pure T01 software and advisory projection without workspace or network access.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

import json
import unittest
from dataclasses import replace
from hashlib import sha256

from app.local_runtime.intel_pack_signature import verify_intel_pack_envelope
from app.local_runtime.software_advisory_projection import (
    SOFTWARE_PACKAGE_RANGES_SOURCE_ID,
    SoftwareObservation,
    project_software_advisories,
)
from intel_pack_fixtures import (
    CVE_ID,
    FIXED_NOW,
    PACK_ID,
    SYNTHETIC_KEY_ID,
    SYNTHETIC_PUBLIC_KEY,
    make_payload,
    sign_pack,
    source_records,
)

_PACKAGE = "@fixture/widget"
_CUTOFF_MS = 100
_OBSERVATION = SoftwareObservation("workspace", "asset", "npm", _PACKAGE, "1.2.0", "inventory", _CUTOFF_MS)


def _range_source(**overrides) -> bytes:
    return json.dumps([{
        "cve_id": CVE_ID,
        "ecosystem": "npm",
        "package_name": _PACKAGE,
        "lower": "1.2.0",
        "upper": "2.0.0",
        **overrides,
    }]).encode("utf-8")


def _verified_pack(source: bytes | None, *, expires_at: str = "2099-02-01T00:00:00Z"):
    payload = make_payload(revision=7, expires_at=expires_at)
    if source is not None:
        payload["sources"] = [*source_records(), {
            "source_id": SOFTWARE_PACKAGE_RANGES_SOURCE_ID,
            "sha256": sha256(source).hexdigest(),
        }]
    return verify_intel_pack_envelope(sign_pack(payload), {SYNTHETIC_KEY_ID: SYNTHETIC_PUBLIC_KEY})


class SoftwareAdvisoryProjectionTests(unittest.TestCase):
    def project(self, observations=(_OBSERVATION,), **overrides):
        source = _range_source()
        return project_software_advisories(**{
            "workspace_id": _OBSERVATION.workspace_id,
            "asset_ids": (_OBSERVATION.asset_id,),
            "observations": observations,
            "observation_cutoff_ms": _CUTOFF_MS,
            "now": FIXED_NOW,
            "verified_pack": _verified_pack(source),
            "package_range_source": source,
            **overrides,
        })

    def test_release_bounds_use_numeric_and_inclusive_or_exclusive_comparison(self):
        for version, matches in (("1.1.9", False), ("1.2.0", True), ("1.10.0", True), ("2.0.0", False)):
            with self.subTest(version=version):
                group, = self.project((replace(_OBSERVATION, version=version),))["software"]
                self.assertEqual(group["version"], version)
                self.assertEqual(group["advisories"], [{"cve_id": CVE_ID, "applicability": "range_match"}] if matches else [])

        source = _range_source(lower_inclusive=False, upper_inclusive=True)
        for version, matches in (("1.2.0", False), ("2.0.0", True)):
            with self.subTest(version=version):
                group, = self.project(
                    (replace(_OBSERVATION, version=version),),
                    verified_pack=_verified_pack(source), package_range_source=source,
                )["software"]
                self.assertEqual(bool(group["advisories"]), matches)

    def test_similar_or_cross_ecosystem_package_names_do_not_match(self):
        result = self.project((
            replace(_OBSERVATION, package_name="@fixture/widget-extra"),
            replace(_OBSERVATION, package_name="@other/widget"),
            replace(_OBSERVATION, package_name="@fixture/Widget"),
            replace(_OBSERVATION, ecosystem="PyPI"),
        ))
        for group in result["software"]:
            self.assertEqual(group["advisories"], [])
            if group["ecosystem"] == "PyPI":
                self.assertIsNone(group["version"])

    def test_missing_conflicting_and_unsupported_versions_stay_unknown(self):
        fallback = [{"cve_id": CVE_ID, "applicability": "version_unknown"}]
        for version in (None, "latest", "1.2", "1.2.x", "1.2.0-rc.1", "1.2.0+fixture"):
            with self.subTest(version=version):
                group, = self.project((replace(_OBSERVATION, version=version),))["software"]
                self.assertIsNone(group["version"])
                self.assertEqual(group["advisories"], fallback)

        for second in (
            replace(_OBSERVATION, version="1.2.1"),
            replace(_OBSERVATION, version="1.2.1", source="second-inventory", observed_at_ms=99),
        ):
            with self.subTest(second=second):
                group, = self.project((_OBSERVATION, second))["software"]
                self.assertIsNone(group["version"])
                self.assertEqual(group["advisories"], fallback)
                self.assertEqual(len(group["evidence"]), 2)

        source = _range_source(upper="2.0.0-rc.1")
        group, = self.project(verified_pack=_verified_pack(source), package_range_source=source)["software"]
        self.assertEqual(group["advisories"], fallback)

    def test_preserves_cutoff_latest_source_and_verified_pack_provenance(self):
        source = _range_source()
        pack = _verified_pack(source)
        observations = (
            replace(_OBSERVATION, version="3.0.0", observed_at_ms=_CUTOFF_MS + 1),
            _OBSERVATION,
            replace(_OBSERVATION, version="1.1.0", observed_at_ms=_CUTOFF_MS - 1),
        )
        result = self.project(observations, verified_pack=pack)
        self.assertEqual(result, self.project(tuple(reversed(observations)), verified_pack=pack))
        self.assertEqual(result["observation_cutoff_ms"], _CUTOFF_MS)
        self.assertEqual(result["pack"], {
            "pack_id": PACK_ID, "revision": 7, "signing_key_id": SYNTHETIC_KEY_ID,
            "payload_sha256": pack.payload_sha256, "status": "fresh",
            "range_source_sha256": sha256(source).hexdigest(),
        })
        group, = result["software"]
        self.assertEqual(group["evidence"], [{"source": "inventory", "observed_at_ms": _CUTOFF_MS, "version": "1.2.0"}])

    def test_foreign_workspace_and_asset_references_are_rejected(self):
        for observation in (
            replace(_OBSERVATION, workspace_id="foreign"),
            replace(_OBSERVATION, asset_id="foreign", observed_at_ms=_CUTOFF_MS + 1),
        ):
            with self.subTest(observation=observation), self.assertRaisesRegex(ValueError, "^foreign_software_observation$"):
                self.project((_OBSERVATION, observation))

    def test_absent_observations_pack_or_ranges_provide_no_association(self):
        self.assertEqual(self.project(())["software"], [])
        self.assertEqual(self.project(observation_cutoff_ms=_CUTOFF_MS - 1)["software"], [])
        result = self.project(verified_pack=None, package_range_source=None)
        self.assertIsNone(result["pack"])
        self.assertEqual(result["software"][0]["advisories"], [])
        result = self.project(verified_pack=_verified_pack(None), package_range_source=None)
        self.assertEqual(result["pack"]["revision"], 7)
        self.assertEqual(result["software"][0]["advisories"], [])

    def test_stale_pack_associations_keep_historical_provenance(self):
        pack = _verified_pack(_range_source(), expires_at="2099-01-08T00:00:00Z")
        result = self.project(verified_pack=pack)
        self.assertEqual(result["pack"]["status"], "stale")
        self.assertEqual(result["software"][0]["advisories"], [{"cve_id": CVE_ID, "applicability": "range_match"}])

    def test_range_source_must_be_bound_to_signed_digest_and_advisory_id(self):
        with self.assertRaisesRegex(ValueError, "^unbound_package_ranges$"):
            self.project(package_range_source=_range_source(upper="3.0.0"))
        source = _range_source(cve_id="CVE-2099-900002")
        with self.assertRaisesRegex(ValueError, "^invalid_package_ranges$"):
            self.project(verified_pack=_verified_pack(source), package_range_source=source)

    def test_observation_and_association_limits(self):
        with self.assertRaisesRegex(ValueError, "^software_projection_limit$"):
            self.project((_OBSERVATION,) * 1001)

        package_names = [f"fixture-{index:03}" for index in range(201)]
        template, = json.loads(_range_source())
        source = json.dumps([{**template, "package_name": name} for name in package_names]).encode("utf-8")
        observations = [replace(_OBSERVATION, package_name=name) for name in reversed(package_names)]
        result = self.project(observations, verified_pack=_verified_pack(source), package_range_source=source)
        self.assertTrue(result["truncated"])
        self.assertEqual(sum(len(group["advisories"]) for group in result["software"]), 200)
        self.assertEqual(result["software"][-1]["package_name"], package_names[-1])
        self.assertEqual(result["software"][-1]["advisories"], [])
