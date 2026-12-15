"""
[INPUT]: Disposable workspace, signed counter frames and controlled broker clocks.
[OUTPUT]: Exercises prospective replay and retention, governed reference admission, and one-use chronological evaluation.
[POS]: Calls production intake while a synthetic clock controls chronology.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
import base64
import hashlib
import json
import sqlite3
import unittest
from contextlib import closing
from dataclasses import replace
from unittest.mock import patch

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from app.local_runtime.danie_runtime import counter_broker, endpoint_flow, flow_grants, training
from app.local_runtime.danie_runtime.coordinator import DanieRuntime, DanieRuntimeError
from app.local_runtime.danie_runtime.counter_cadence import BrokerClock
from app.local_runtime.danie_runtime.fusion_aligned import read_aligned_shadow
from app.local_runtime.danie_runtime.fusion_shadow import read_fusion_shadow
from app.local_runtime.danie_runtime.model_activation import _EVALUATOR, LaboratoryCohort, ModelActivation, served_bundle
from app.local_runtime.danie_runtime.prospective import _digest, _json, read_shadow
from app.local_runtime.danie_runtime.reference import (
    _math_document, load_prospective_reference, load_reference, reference_sample_count,
)
from app.local_runtime.danie_runtime.training import training_action
from app.local_runtime.endpoint_peer_registry import commit_endpoint_peer
from app.local_runtime.identity import initialize_principal
from app.local_runtime.migrations import migrate
from ml_engine.adaptive_network.features import parse_counter_document
from ml_engine.adaptive_network.memory import MemoryConfig, ReferenceMemory
from ml_engine.adaptive_network.bundle import export_bundle, load_bundle
from tests.test_danie_counter_intake import frame_for
from tests.test_danie_endpoint_flow import _fixture_window, _INTERFACE, _LOCAL

BASE = 1_800_000_000_000
COLLECTION = "12" * 16


def clock(ms):
    return BrokerClock(BASE + ms, (100_000 + ms) * 1_000_000)


def independent_cohort(training, origin=BASE + 20_000):
    rows = []
    for index in range(40):
        start = origin + index * 2000
        row = replace(training[-1], evidence_id=hashlib.sha256(str(start).encode()).hexdigest(),
                      sequence=100 + index, interval_start_ms=start, interval_end_ms=start + 1000,
                      available_at_ms=start + 1000)
        rows.append((row, "event" if index >= 35 else "benign"))
    return LaboratoryCohort(tuple(rows[:30]), tuple(rows[30:]))


class ProspectiveBrokerTests(unittest.TestCase):
    def setUp(self):
        self.db = self.enterContext(closing(sqlite3.connect(":memory:", isolation_level=None)))
        self.db.execute("PRAGMA trusted_schema = OFF")
        self.db.execute("PRAGMA foreign_keys = ON")
        principal = []
        migrate(self.db, finalize=lambda db: principal.append(initialize_principal(db)))
        self.runtime = DanieRuntime(principal[0], 1)
        self.runtime.attach(self.db)
        self.enroll_counter_peer(self.db, self.runtime)

    def enroll_counter_peer(self, connection, runtime, *, collection=COLLECTION):
        self.db = connection
        self.runtime = runtime
        self.collection = collection
        self.key = ec.generate_private_key(ec.SECP256R1())
        der = self.key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        self.fingerprint = hashlib.sha256(der).digest()
        peer = commit_endpoint_peer(self.db, self.runtime.principal, der, self.fingerprint, enrolled_at_ms=BASE - 40_000)
        self.endpoint = peer.endpoint_id
        for action in ("authorize_host", "authorize_endpoint"):
            self.runtime.authorize(self.db, self.endpoint, action, os_permission="granted",
                                   source_state="counter_only", now_ms=BASE)

    def frame(self, sequence, *, end=None, counts=None):
        end = sequence * 2000 if end is None else end
        with patch.object(BrokerClock, "read", return_value=clock(end - 4)):
            offer = counter_broker.issue(self.db, self.runtime, self.endpoint, BASE + end - 4, with_clock=True)
        sid = offer["session_id"]
        probe = self.runtime.counter_clocks.probes[sid]
        signature = self.key.sign(probe.transcript(BASE + end, end, self.collection), ec.ECDSA(hashes.SHA256())).hex()
        proof = {"nonce": offer["clock"]["nonce"], "endpoint_ms": BASE + end,
                 "elapsed_ms": end, "signature": signature, "collection_session_id": self.collection}
        raw, _ = frame_for(
            endpoint_id=self.endpoint, signer=self.key, fingerprint=self.fingerprint, sequence=sequence,
            counts=counts if counts is not None else (16, 24, 150 + sequence, 250 + sequence * 20),
            start_ms=BASE + end - 2000, end_ms=BASE + end,
            nonce=bytes.fromhex(offer["nonce"]), issued=offer["issued_at_ms"], expires=offer["expires_at_ms"],
            principal=self.runtime.principal,
        )
        return sid, base64.b64encode(raw).decode("ascii"), proof

    def submit(self, sequence, request=None, *, end=None):
        sid, frame, proof = self.frame(sequence) if request is None else request
        end = 2000 * sequence if end is None else end
        with patch.object(BrokerClock, "read", side_effect=[clock(end + 6), clock(end + 7)]):
            return counter_broker.submit(self.db, self.runtime, sid, frame, BASE + end + 4,
                                         clock=proof, received=clock(end + 4))

    def read(self, ms):
        return read_shadow(self.db, self.runtime, self.endpoint, clock(ms))["records"]

    def warm(self):
        for seq in range(1, 5):
            self.submit(seq)
        with patch.object(BrokerClock, "read", side_effect=[clock(8100), clock(8101)]):
            self.assertEqual(self.runtime.approve_reference(self.db, self.endpoint, 4), 4)
        timed = self.db.execute(
            """SELECT COUNT(*) FROM danie_counter_timing AS timing
               JOIN danie_evidence AS evidence ON evidence.commit_evidence_id = timing.evidence_id
               WHERE evidence.endpoint_id = ?""", (self.endpoint,),
        ).fetchone()[0]
        self.assertEqual(timed, 3)

    def test_prospective_issue_and_exact_target_retry(self):
        self.warm()
        prior = self.submit(5)["evidence_id"]
        forecast = self.read(10_020)[0]
        self.assertEqual(forecast["state"], "pending_target")
        self.assertEqual(forecast["forecast"]["prior_id"], prior)
        self.assertEqual(forecast["forecast"]["target_start_ms"], BASE + 14_000)
        self.assertLess(forecast["commit_observed_at_ms"], forecast["forecast"]["target_start_ms"] - 250)
        self.submit(6)
        self.submit(7)
        request = self.frame(8)
        target = self.submit(8, request)["evidence_id"]
        shadow = next(row for row in self.read(16_030) if row["forecast_id"] == forecast["forecast_id"])
        self.assertEqual((shadow["state"], shadow["target_id"]), ("eligible_shadow", target))
        self.assertGreater(shadow["evaluation"]["score"], 0)
        self.assertGreater(shadow["evaluation"]["target_available_at_ms"], shadow["evaluation"]["target_received_at_ms"])
        self.assertTrue(self.submit(8, (request[0], request[1], None))["duplicated"])
        self.assertEqual(next(row for row in self.read(16_030) if row["forecast_id"] == forecast["forecast_id"]), shadow)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM incidents").fetchone(), (0,))

    def test_unwitnessed_residual_stays_hidden_until_exact_retry(self):
        self.warm()
        self.submit(5)
        forecast_id = self.read(10_020)[0]["forecast_id"]
        self.submit(6)
        self.submit(7)
        request = self.frame(8)

        def deny_residual_witness(action, table, column, *_):
            if action == sqlite3.SQLITE_UPDATE and (table, column) == ("danie_counter_timing", "residual_committed_at_ms"):
                return sqlite3.SQLITE_DENY
            return sqlite3.SQLITE_OK

        self.db.set_authorizer(deny_residual_witness)
        try:
            committed = self.submit(8, request)
        finally:
            self.db.set_authorizer(None)
        target = committed["evidence_id"]
        self.assertEqual(self.db.execute(
            "SELECT target_id FROM danie_counter_forecast WHERE forecast_id = ?", (forecast_id,),
        ).fetchone(), (target,))
        self.assertEqual(self.db.execute(
            "SELECT residual_committed_at_ms FROM danie_counter_timing WHERE evidence_id = ?", (target,),
        ).fetchone(), (None,))
        unverified = next(item for item in self.read(16_030) if item["forecast_id"] == forecast_id)
        self.assertEqual((unverified["state"], unverified["reason"]), ("abstain", "residual_unwitnessed"))
        self.assertIsNone(unverified["target_id"])
        self.assertIsNone(unverified["evaluation"])
        fusion = read_fusion_shadow(self.db, self.runtime, self.endpoint, target, "D+P")
        self.assertNotIn("P", fusion["components"])
        self.assertEqual(fusion["fusion"]["state"], "abstain")

        recovered = self.submit(8, (request[0], request[1], None))
        self.assertEqual(recovered, {**committed, "duplicated": True})
        witnessed = next(item for item in self.read(16_030) if item["forecast_id"] == forecast_id)
        self.assertEqual((witnessed["state"], witnessed["target_id"]), ("eligible_shadow", target))
        self.assertIn("P", read_fusion_shadow(self.db, self.runtime, self.endpoint, target, "D+P")["components"])

    def test_nonce_is_consumed_after_invalid_signed_time(self):
        sid, frame, proof = self.frame(1)
        with self.assertRaisesRegex(DanieRuntimeError, "counter_clock_signature_invalid"):
            self.submit(1, (sid, frame, {**proof, "elapsed_ms": 4000}))
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM danie_authorized_counter").fetchone(), (0,))
        self.submit(1, (sid, frame, proof))
        self.assertFalse(self.runtime.counter_clocks.observations)

    def test_no_certificate_across_gap_and_pending_target_expires(self):
        self.warm()
        self.submit(5)
        forecast = self.read(10_020)[0]
        self.submit(6, self.frame(6, end=16_000), end=16_000)
        self.assertEqual(len(self.read(16_030)), 1)
        expiry = self.read(20_000)[0]
        self.assertEqual((expiry["forecast_id"], expiry["state"]), (forecast["forecast_id"], "expired"))
        self.assertIsNone(expiry["evaluation"])

    def test_retention_removes_dependent_forecast(self):
        self.warm()
        self.submit(5)
        reference_id = self.read(10_020)[0]["forecast"]["reference"][0]["evidence_id"]
        self.db.execute("DELETE FROM danie_evidence WHERE commit_evidence_id = ?", (reference_id,))
        self.assertEqual(self.read(10_020), [])

    def test_collection_clock_continues_across_signing_challenge_rollover(self):
        self.warm()
        prior_session = next(iter(self.runtime.counter_challenges._by_period.values())).source_session_id
        self.runtime.counter_challenges._by_period.clear()  # Force the short-lived challenge replacement.
        self.submit(5)
        self.assertNotEqual(next(iter(self.runtime.counter_challenges._by_period.values())).source_session_id,
                            prior_session)
        self.assertEqual(self.read(10_020)[0]["state"], "pending_target")

    def test_clocked_report_rolls_over_before_expiry_without_losing_the_prior_receipt(self):
        original = self.runtime.issue_counter_challenge(self.db, self.endpoint, BASE)
        first = self.frame(1, end=58_000)
        self.assertEqual(first[0], original.source_session_id)
        initial = self.submit(1, first, end=58_000)
        second = self.frame(2, end=60_000)
        self.assertNotEqual(second[0], first[0])
        self.assertEqual(self.runtime.counter_challenges.get(first[0], BASE + 59_999), original)
        retry = counter_broker.submit(self.db, self.runtime, first[0], first[1], BASE + 59_999)
        self.assertEqual(retry, {**initial, "duplicated": True})
        with self.assertRaisesRegex(DanieRuntimeError, "counter_session_expired"):
            counter_broker.submit(self.db, self.runtime, first[0], first[1], BASE + 60_000)
        target = self.submit(2, second, end=60_000)
        self.assertEqual(self.db.execute(
            "SELECT collection_session_id FROM danie_counter_timing WHERE evidence_id = ?",
            (target["evidence_id"],),
        ).fetchone(), (COLLECTION,))

    def test_damaged_frozen_vector_is_ineligible(self):
        self.warm()
        self.submit(5)
        forecast = self.read(10_020)[0]["forecast_id"]
        self.db.execute("UPDATE danie_counter_forecast SET forecast_json = '{}' WHERE forecast_id = ?", (forecast,))
        self.assertEqual(self.read(10_020), [])
        for sequence in (6, 7, 8):
            self.submit(sequence)
        self.assertEqual(self.db.execute(
            "SELECT target_id FROM danie_counter_forecast WHERE forecast_id = ?", (forecast,),
        ).fetchone(), (None,))

    def test_fusion_uses_exact_counter_components_and_abstains_without_aligned_flow(self):
        self.runtime.memory = ReferenceMemory(MemoryConfig(min_reference=3))
        self.warm()
        self.submit(5)
        bridge = self.submit(6)["evidence_id"]
        self.submit(7)
        target = self.submit(8)["evidence_id"]
        snapshot = read_fusion_shadow(self.db, self.runtime, self.endpoint, target, "D+P")
        components = snapshot["components"]
        self.assertEqual(set(components), {"D", "P"})
        self.assertAlmostEqual(snapshot["fusion"]["fused"], (components["D"]["score"] + components["P"]["score"]) / 2)
        self.assertIsNone(snapshot["fusion"]["decision"])
        self.assertEqual(read_fusion_shadow(self.db, self.runtime, self.endpoint, target, "D+P"), snapshot)
        with_flow = read_fusion_shadow(self.db, self.runtime, self.endpoint, target, "D+P+G")
        self.assertIsNone(with_flow["fusion"]["fused"])
        self.assertEqual(with_flow["fusion"]["reason"], "missing_component")
        self.db.execute("DELETE FROM danie_evidence WHERE commit_evidence_id = ?", (bridge,))
        after_retention = read_fusion_shadow(self.db, self.runtime, self.endpoint, target, "D+P")
        self.assertIsNone(after_retention["fusion"]["fused"])
        self.assertNotIn("P", after_retention["components"])
        self.runtime.authorize(self.db, self.endpoint, "pause", os_permission="granted",
                               source_state="counter_only", now_ms=BASE + 17_000)
        retired = read_fusion_shadow(self.db, self.runtime, self.endpoint, target, "D+P")
        self.assertEqual(retired["clock_alignment"], "stale_counter_scope")
        self.assertEqual(retired["components"], {})

    def approve_flow(self):
        offer = flow_grants.approve_host(self.db, self.runtime, self.endpoint, self.fingerprint.hex(), BASE - 31_000)
        session_id = offer["session_id"]
        context = self.runtime.flow_challenges.get(self.runtime, session_id, BASE - 30_999, report=False)
        sig = self.key.sign(context.permission_transcript(_INTERFACE, _LOCAL), ec.ECDSA(hashes.SHA256()))
        flow_grants.approve_endpoint(self.db, self.runtime, session_id, sig.hex(), _INTERFACE, _LOCAL, BASE - 30_999)
        return offer

    def certified_flow(self, start, *, partial=False, collection="3a" * 16, attest=True, monotonic_shift=0):
        window_start = BASE + start
        end = start + 5000
        service = self.runtime.flow_clocks
        offer = flow_grants.issue(self.db, self.runtime, self.endpoint, window_start - 40, report=True)
        session = offer["session_id"]
        context = self.runtime.flow_challenges.get(self.runtime, session, window_start, report=True)
        window = _fixture_window(offer, window_start, partial=partial)
        raw = json.dumps(window, separators=(",", ":")).encode("ascii")
        digest = hashlib.sha256(raw).digest()
        def flow_clock(ms):
            captured = clock(ms)
            return BrokerClock(captured.utc_ms, captured.monotonic_ns + monotonic_shift)

        if attest:
            for stage, sent, bound_digest in (("before", start - 25, bytes(32)), ("after", end + 15, digest)):
                sent_clock = flow_clock(sent)
                nonce = service.offer(self.db, self.runtime, session, stage, sent_clock)["offer"]["nonce"]
                endpoint_ms = sent_clock.utc_ms + 2
                elapsed = sent + 40_000
                transcript = context.clock_transcript(stage == "after", bytes.fromhex(nonce), sent_clock.utc_ms,
                                                       endpoint_ms, elapsed, bytes.fromhex(collection), bound_digest)
                proof = {"nonce": nonce, "endpoint_ms": endpoint_ms, "elapsed_ms": elapsed,
                         "collection_id": collection, "window_digest": bound_digest.hex(),
                         "signature": self.key.sign(transcript, ec.ECDSA(hashes.SHA256())).hex()}
                self.assertEqual(service.observe(self.db, self.runtime, session, proof, flow_clock(sent + 5)),
                                 {"accepted": True})
        signature = self.key.sign(context.report_transcript(window["seq"], digest), ec.ECDSA(hashes.SHA256()))
        with patch.object(BrokerClock, "read", return_value=flow_clock(end + 55)):
            return endpoint_flow.submit(self.db, self.runtime, session, signature.hex(),
                                        base64.b64encode(raw).decode("ascii"), BASE + end + 50,
                                        received=flow_clock(end + 50))["evidence_id"]

    def test_aligned_shadow_uses_full_flow_envelope_and_retrospective_cutoff(self):
        self.runtime.memory = ReferenceMemory(MemoryConfig(min_reference=3))
        grant = self.approve_flow()
        references = [self.certified_flow(start) for start in (-21_000, -15_500, -10_000)]
        self.warm()
        for seq in (5, 6, 7):
            self.submit(seq)
        counter_id = self.submit(8)["evidence_id"]
        flow_id = self.certified_flow(13_000)
        late_flow = self.certified_flow(19_000, partial=True)
        incidents = self.db.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]

        def read(profile, cutoff, evidence_id=counter_id, endpoint=None):
            return read_aligned_shadow(self.db, self.runtime, endpoint or self.endpoint, evidence_id, profile,
                                       BASE + cutoff, BASE + 26_000)

        self.assertEqual(read("D+G", 18_052)["eligibility"]["G"]["reason"], "no_cutoff_visible_certified_flow")
        for profile, expected in (("D", {"D"}), ("P", {"P"}), ("G", {"G"}), ("D+P", {"D", "P"}),
                                  ("D+G", {"D", "G"}), ("D+P+G", {"D", "P", "G"})):
            with self.subTest(profile=profile):
                target = flow_id if profile == "G" else counter_id
                result = read(profile, 18_060, target)
                self.assertEqual(set(result["components"]), expected)
                self.assertEqual(result["fusion"]["state"], "scored")
                self.assertIsNone(result["fusion"]["threshold"])
                self.assertEqual(read(profile, 18_060, target), result)
                if "G" in expected:
                    self.assertEqual(result["components"]["G"]["reference_evidence_ids"], references)
                    self.assertEqual(result["flow"]["target"]["evidence_id"], flow_id)
                if "G" in expected and "D" in expected:
                    self.assertEqual(result["clock_alignment"], "certified_flow_contains_counter")
                    self.assertEqual(result["interval_contract"], "danie-certified-flow-envelope-v1")
                    self.assertLess(result["flow"]["target"]["guaranteed_start_ms"], result["target"]["outer_start_ms"])
                    self.assertGreater(result["flow"]["target"]["guaranteed_end_ms"], result["target"]["outer_end_ms"])
        self.assertEqual(read("G", 25_000, late_flow)["eligibility"]["G"]["reason"], "incomplete_window")
        self.assertEqual(read("D+G", 25_000, "a" * 64)["clock_alignment"], "no_certified_counter")
        other_endpoint = "00000000-0000-4000-8000-000000000001"
        self.assertEqual(read("D+G", 25_000, endpoint=other_endpoint)["clock_alignment"], "no_certified_counter")
        self.db.execute("DELETE FROM danie_evidence WHERE commit_evidence_id = ?", (references[0],))
        lost = read("D+G", 25_000)
        self.assertEqual(lost["eligibility"]["G"]["reason"], "insufficient_reference")
        self.assertIsNone(lost["fusion"]["fused"])
        flow_grants.retire(self.db, self.runtime, self.endpoint, grant["authorization_id"], self.fingerprint.hex(),
                           "paused", BASE + 25_001)
        retired = read("D+G", 25_000)
        self.assertEqual(retired["eligibility"]["G"]["reason"], "no_current_flow_grant")
        self.assertTrue(retired["eligibility"]["D"]["eligible"])
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM incidents").fetchone()[0], incidents)

    def test_aligned_shadow_rejects_overlap_without_containment_and_discontinuous_broker_clock(self):
        self.runtime.memory = ReferenceMemory(MemoryConfig(min_reference=3))
        self.approve_flow()
        self.warm()
        for seq in (5, 6, 7):
            self.submit(seq)
        target = self.submit(8)["evidence_id"]
        self.certified_flow(15_000)
        def read(counter_id, cutoff, *, db=None, runtime=None):
            return read_aligned_shadow(db or self.db, runtime or self.runtime, self.endpoint, counter_id, "D+G",
                                       BASE + cutoff, BASE + 29_000)
        result = read(target, 20_060)
        self.assertEqual(result["eligibility"]["G"]["reason"], "no_cutoff_visible_certified_flow")
        self.assertIsNone(result["fusion"]["fused"])
        self.submit(9, self.frame(9, end=21_999), end=21_999)
        self.submit(10, self.frame(10, end=23_999), end=23_999)
        drift_target = self.submit(11, self.frame(11, end=25_999), end=25_999)["evidence_id"]
        self.certified_flow(22_500, collection="c3" * 16, monotonic_shift=35_000_000)
        result = read(drift_target, 27_600)
        self.assertEqual(result["eligibility"]["G"]["reason"], "incompatible_broker_clock")
        with closing(sqlite3.connect(":memory:", isolation_level=None)) as other:
            principal = []
            migrate(other, finalize=lambda db: principal.append(initialize_principal(db)))
            runtime = DanieRuntime(principal[0], 1)
            runtime.attach(other)
            isolated = read(target, 27_600, db=other, runtime=runtime)
            self.assertEqual(isolated["clock_alignment"], "no_certified_counter")

    def test_training_consent_freezes_normal_certified_references_and_replays_candidate(self):
        stable_counts = (18, 24, 4096, 6144)

        def record(first, last):
            for sequence in range(first, last + 1):
                end = sequence * 2000
                self.submit(sequence, self.frame(sequence, counts=stable_counts), end=end)

        def approve_eligible(through, *, seen=None):
            seen = through * 2000 + 200 if seen is None else seen
            with patch.object(BrokerClock, "read", side_effect=[clock(seen), clock(seen + 1)]):
                return self.runtime.approve_reference(self.db, self.endpoint, through)

        def request(operation, at, **arguments):
            return training_action(self.db, self.runtime,
                                   {"operation": operation, "endpoint_id": self.endpoint, **arguments}, BASE + at)

        record(1, 120)
        self.assertEqual(approve_eligible(120), 120)
        record(121, 243)
        self.assertGreaterEqual(approve_eligible(243), 120)
        self.assertEqual(request("training_status", 486_301)["state"], "off")
        with self.assertRaisesRegex(DanieRuntimeError, "training_not_authorized"):
            request("training_manifest", 486_301, consent_id="unapproved")
        with self.assertRaisesRegex(DanieRuntimeError, "training_scope_inactive"):
            request("training_approve", 486_303, fingerprint="a" * 64, cutoff_ms=BASE + 486_302)

        def consent(at, cutoff):
            return request("training_approve", at, cutoff_ms=BASE + cutoff, fingerprint=self.fingerprint.hex())

        first = consent(486_305, 486_301)
        selector = {"consent_id": first["consent_id"]}
        prepared = request("training_manifest", 486_306, **selector)["manifest"]
        self.assertEqual(prepared["input_count"], 123)
        self.assertIsNone(prepared["candidate_digest"])
        cancelled_clock = (0.0, 5.0)
        with patch("app.local_runtime.danie_runtime.training.monotonic", side_effect=cancelled_clock):
            with self.assertRaisesRegex(DanieRuntimeError, "training_build_cancelled"):
                request("training_build", 486_307, **selector)

        read_manifest, status = training._read_manifest, training._status
        pending_state = list(self.db.iterdump())

        def build_after_final_work(at, delay, *, after_status=False, cancel=False):
            elapsed = 0.0
            reads = 0

            def revalidate(*args):
                nonlocal elapsed, reads
                result = read_manifest(*args)
                reads += 1
                if reads == 2 and not after_status:
                    elapsed = delay
                    if cancel:
                        self.runtime.training_builds.cancel(first["consent_id"])
                return result

            def response(*args):
                nonlocal elapsed
                result = status(*args)
                if after_status:
                    self.assertIsNotNone(result["manifest"]["candidate_digest"])
                    elapsed = delay
                return result

            with (
                patch.object(training, "_read_manifest", side_effect=revalidate),
                patch.object(training, "_status", side_effect=response),
                patch.object(training, "monotonic", side_effect=lambda: elapsed),
            ):
                return request("training_build", at, **selector)["manifest"]

        near_consent_expiry = first["expires_at_ms"] - BASE - 500
        delayed_builds = (
            (486_307, 3.125, False, False, "training_build_cancelled"),
            (near_consent_expiry, 0.5, False, False, "training_not_authorized"),
            (486_307, 3.125, True, False, "training_build_cancelled"),
            (near_consent_expiry, 0.5, True, False, "training_not_authorized"),
            (486_307, 0.0, False, True, "training_build_cancelled"),
        )
        for at, delay, after_status, cancel, error in delayed_builds:
            with self.subTest(error=error, after_status=after_status, cancel=cancel):
                with self.assertRaisesRegex(DanieRuntimeError, f"^{error}$"):
                    build_after_final_work(at, delay, after_status=after_status, cancel=cancel)
                self.assertEqual(list(self.db.iterdump()), pending_state)

        stored = build_after_final_work(486_308, 0.25)
        self.assertEqual(stored["id"], prepared["id"])
        self.assertEqual(request("training_build", 486_309, **selector)["manifest"], stored)
        self.assertEqual(self.db.execute("SELECT built_at_ms FROM danie_training_artifact").fetchone(),
                         (BASE + 486_558,))

        evaluation = {**selector, "manifest_id": stored["id"], "candidate_digest": stored["candidate_digest"]}
        for overrides, reason in (({}, "invalid_training_evaluation_scope"),
                                  ({**evaluation, "manifest_id": "1" * 64}, "stale_training_manifest"),
                                  ({**evaluation, "candidate_digest": "2" * 64}, "training_candidate_mismatch")):
            with self.assertRaisesRegex(DanieRuntimeError, reason):
                request("training_evaluate", 486_310, **(overrides or selector))
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM danie_evaluation_seal").fetchone(), (0,))
        unavailable = request("training_evaluate", 486_310, **evaluation)["manifest"]
        self.assertEqual(unavailable["evaluation"], "independent_cohort_required")
        with self.assertRaisesRegex(DanieRuntimeError, "independent_model_evaluation_unavailable"):
            self.runtime.model_activation.prepare(self.db, self.runtime, "activate", stored["candidate_digest"],
                                                  BASE + 486_311)
        candidate = load_bundle(self.db.execute(
            "SELECT candidate_blob FROM danie_training_artifact WHERE manifest_id = ?", (stored["id"],)
        ).fetchone()[0], expected_digest=stored["candidate_digest"])
        self.runtime.model_activation = ModelActivation(independent_cohort(candidate.observations, BASE + 486_400))
        with self.assertRaisesRegex(DanieRuntimeError, "invalid_evaluation_cohort"):
            request("training_evaluate", 580_000, **evaluation)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM danie_evaluation_seal").fetchone(), (0,))

        def cancel_evaluation(*_args):
            request("training_cancel", 580_001, **selector)
            return {"accepted": True}

        self.runtime.model_activation = ModelActivation(independent_cohort(candidate.observations, BASE + 500_000))
        with patch("app.local_runtime.danie_runtime.model_activation._evaluate", side_effect=cancel_evaluation):
            with self.assertRaisesRegex(DanieRuntimeError, "candidate_evaluation_cancelled"):
                request("training_evaluate", 580_000, **evaluation)
        self.assertEqual(request("training_status", 580_001)["manifest"]["evaluation"], "ready")
        self.runtime.model_activation = ModelActivation(independent_cohort(candidate.observations, BASE + 600_000))
        evaluated = request("training_evaluate", 680_000, **evaluation)["manifest"]
        self.assertEqual(evaluated["evaluation"], "accepted")
        model = self.runtime.model_activation
        baseline = served_bundle(self.db, self.runtime.principal.workspace_id)[0]
        approval = model.prepare(self.db, self.runtime, "activate", candidate.digest, BASE + 680_001)
        activation = model.commit(self.db, self.runtime, approval["approval_id"], BASE + 680_002)
        self.assertEqual(activation["active_digest"], candidate.digest)
        self.assertEqual(model.commit(self.db, self.runtime, approval["approval_id"], BASE + 680_003), activation)
        active_frame = self.frame(244, end=684_000, counts=stable_counts)
        approved_score = self.submit(244, active_frame, end=684_000)["evidence_id"]
        self.assertEqual(self.db.execute(
            "SELECT model_digest FROM danie_ecrnd_decision WHERE evidence_id = ?", (approved_score,)
        ).fetchone()[0], candidate.digest)

        rollback = model.prepare(self.db, self.runtime, "rollback", None, BASE + 684_100)
        restored = model.commit(self.db, self.runtime, rollback["approval_id"], BASE + 684_110)
        self.assertEqual(restored["active_digest"], baseline)
        self.assertFalse(restored["reactivated_training"])
        self.assertEqual(request("training_status", 684_120)["state"], "off")
        self.submit(245, self.frame(245, end=686_000, counts=stable_counts), end=686_000)
        self.assertEqual(approve_eligible(245, seen=686_200), 2)
        second = consent(686_305, 686_301)
        self.assertNotEqual(second["consent_id"], first["consent_id"])
        with self.assertRaisesRegex(DanieRuntimeError, "training_not_authorized"):
            request("training_build", 686_306, **selector)
        later = {"consent_id": second["consent_id"]}
        request("training_manifest", 686_307, **later)
        second_built = request("training_build", 686_308, **later)["manifest"]
        self.assertNotEqual(stored["candidate_digest"], second_built["candidate_digest"])
        cohort = independent_cohort(candidate.observations, BASE + 800_000)
        foreign = "00000000-0000-4000-8000-000000000001"
        self.runtime.model_activation = ModelActivation(LaboratoryCohort(
            tuple((replace(row, endpoint_id=foreign), label) for row, label in cohort.validation),
            tuple((replace(row, endpoint_id=foreign), label) for row, label in cohort.heldout),
        ))
        later_evaluation = {**later, "manifest_id": second_built["id"], "candidate_digest": second_built["candidate_digest"]}
        rejected = request("training_evaluate", 880_000, **later_evaluation)["manifest"]
        self.assertEqual(rejected["evaluation"], "rejected")
        self.assertEqual(request("training_evaluate", 880_001, **later_evaluation)["manifest"], rejected)
        self.assertEqual(self.db.execute(
            "SELECT COUNT(*) FROM danie_evaluation_seal WHERE implementation_version = ?", (_EVALUATOR,),
        ).fetchone()[0], 2)
        self.assertEqual(served_bundle(self.db, self.runtime.principal.workspace_id)[0], baseline)

        id_to_remove = self.db.execute(
            "SELECT evidence_id FROM danie_training_input WHERE manifest_id = ? LIMIT 1", (second_built["id"],)
        ).fetchone()[0]
        self.db.execute("DELETE FROM danie_evidence WHERE commit_evidence_id = ?", (id_to_remove,))
        status = request("training_status", 880_010)["manifest"]
        self.assertFalse(status["valid"])
        self.assertIsNone(status["candidate_digest"])
        with self.assertRaisesRegex(DanieRuntimeError, "stale_training_manifest"):
            request("training_build", 880_011, **later)
        self.assertEqual(request("training_revoke", 880_012)["state"], "off")
        self.assertEqual(request("training_status", 880_013)["state"], "off")

    def test_unopened_high_deviation_cannot_enter_reference_or_training_after_approval(self):
        stable = (18, 24, 4096, 6144)
        for sequence in range(1, 121):
            self.submit(sequence, self.frame(sequence, counts=stable))
        with patch.object(BrokerClock, "read", side_effect=[clock(240_200), clock(240_201)]):
            self.assertEqual(self.runtime.approve_reference(self.db, self.endpoint, 120), 120)
        for sequence in range(121, 241):
            self.submit(sequence, self.frame(sequence, counts=stable))
        exact = self.frame(241, counts=(80, 24, 9000, 6144))
        high = self.submit(241, exact)
        self.assertEqual(self.db.execute(
            """SELECT status, score_milli, notification, incident_id
               FROM danie_ecrnd_decision WHERE evidence_id = ?""", (high["evidence_id"],),
        ).fetchone(), ("normal_score", 600, "none", None))
        with patch.object(BrokerClock, "read", side_effect=[clock(482_200), clock(482_201)]):
            self.assertEqual(self.runtime.approve_reference(self.db, self.endpoint, 241), 120)
        self.assertIsNone(self.db.execute(
            "SELECT approval_id FROM danie_reference_approval WHERE evidence_id = ?", (high["evidence_id"],),
        ).fetchone())
        retry = self.submit(241, exact)
        self.assertEqual(retry, {**high, "duplicated": True})

        def request(operation, offset, **arguments):
            return training_action(
                self.db, self.runtime, {"operation": operation, "endpoint_id": self.endpoint, **arguments},
                BASE + offset,
            )

        def consent(cutoff):
            return request("training_approve", cutoff + 1, cutoff_ms=BASE + cutoff, fingerprint=self.fingerprint.hex())

        fresh = consent(482_301)["consent_id"]
        clean = request("training_manifest", 482_303, consent_id=fresh)["manifest"]
        self.assertEqual(clean["input_count"], 120)
        document = json.loads(self.db.execute(
            "SELECT document FROM danie_training_manifest WHERE manifest_id = ?", (clean["id"],),
        ).fetchone()[0])

        # Simulate the retained rows written before score-based quarantine existed.
        workspace = self.runtime.principal.workspace_id
        evidence = high["evidence_id"]
        projection, policy, decision, digest, scoring_policy = self.db.execute(
            """SELECT e.projection_json, e.policy_revision, d.decision_id, d.model_digest, d.policy_revision
               FROM danie_evidence AS e JOIN danie_ecrnd_decision AS d ON d.evidence_id = e.commit_evidence_id
               WHERE e.commit_evidence_id = ?""", (evidence,),
        ).fetchone()
        counter_document = _math_document(json.loads(projection), policy)
        observation = parse_counter_document(counter_document)
        self.db.execute("INSERT INTO danie_behaviour_sample VALUES (?, ?, ?, ?, ?, ?, ?, ?)", (
            workspace, self.endpoint, observation.source_contract, self.fingerprint.hex(), policy, evidence,
            241, counter_document.decode("ascii"),
        ))
        approval, = self.db.execute(
            "SELECT approval_id FROM danie_reference_approval WHERE evidence_id = ?", (document["inputs"][-1]["evidence_id"],),
        ).fetchone()
        self.db.execute("INSERT INTO danie_reference_approval VALUES (?, ?, ?, ?, ?)", (
            evidence, approval, BASE + 482_200, BASE + 482_201, clock(482_201).monotonic_ns,
        ))
        reference = load_reference(self.db, workspace, MemoryConfig(), endpoint_id=self.endpoint,
                                   credential_revision=self.fingerprint.hex())
        self.assertEqual(reference.snapshot(observation.context, BASE + 482_400).sample_count, 240)
        self.assertEqual(reference_sample_count(self.db, workspace, self.endpoint, self.fingerprint.hex(), policy), 240)
        prospective = load_prospective_reference(
            self.db, workspace_id=workspace, endpoint_id=self.endpoint, credential_revision=self.fingerprint.hex(),
            authorization_id=high["authorization_id"], source_session_id=COLLECTION, policy_revision=policy,
            issue_clock=clock(482_400), target_earliest_ms=BASE + 484_000, clock=None,
            config=MemoryConfig(min_reference=3, max_reference=12),
        )
        self.assertEqual(len(prospective), 12)
        self.assertNotIn(evidence, {row.evidence_id for row in prospective})

        previous = consent(482_401)["consent_id"]
        inputs = document["inputs"]
        inputs.append({
            "evidence_id": evidence, "projection_digest": hashlib.sha256(projection.encode("ascii")).hexdigest(),
            "approval_id": approval, "approval_committed_at_ms": BASE + 482_201, "evidence_policy": policy,
            "decision_id": decision, "model_digest": digest, "decision_policy": scoring_policy,
        })
        document.update(consent_id=previous, cutoff_ms=BASE + 482_401, selection_policy="approved-normal-certified-counter-v1")
        manifest_id = _digest(document)
        self.db.execute("INSERT INTO danie_training_manifest VALUES (?, ?, ?, ?, ?)", (
            manifest_id, previous, BASE + 482_403, len(inputs), _json(document),
        ))
        self.db.executemany("INSERT INTO danie_training_input VALUES (?, ?)", (
            (manifest_id, row["evidence_id"]) for row in inputs
        ))
        self.assertFalse(request("training_status", 482_404)["manifest"]["valid"])
        with self.assertRaisesRegex(DanieRuntimeError, "stale_training_manifest"):
            request("training_build", 482_405, consent_id=previous)
        with self.assertRaisesRegex(DanieRuntimeError, "stale_training_manifest"):
            request("training_evaluate", 482_406, consent_id=previous, manifest_id=manifest_id, candidate_digest="a" * 64)
        self.assertEqual(self.db.execute(
            "SELECT evidence_id FROM danie_training_input WHERE manifest_id = ? AND evidence_id = ?", (manifest_id, evidence),
        ).fetchone(), (evidence,))

    def test_governed_evaluation_rejection_consumes_independent_holdout(self):
        self.warm()
        first = export_bundle(self.runtime.memory)
        training = load_bundle(first).observations
        changed = ReferenceMemory()
        for row in training:
            changed.admit(replace(row, tx_bytes=row.tx_bytes + 1), approved=True)
        second = export_bundle(changed)
        cohort = independent_cohort(training)
        activation = ModelActivation(cohort)
        with self.assertRaisesRegex(DanieRuntimeError, "candidate_evaluation_rejected"):
            activation.stage(self.db, self.runtime, first, BASE + 130_000)
        self.assertEqual(self.db.execute(
            "SELECT accepted FROM danie_evaluation_seal WHERE implementation_version = ?", (_EVALUATOR,),
        ).fetchall(), [(0,)])
        changed_validation = (replace(cohort.validation[0][0], evidence_id="a" * 64), "benign")
        different_cohort = ModelActivation(LaboratoryCohort((changed_validation, *cohort.validation[1:]), cohort.heldout))
        changed_holdout = (replace(cohort.heldout[-1][0], evidence_id="b" * 64), "event")
        partial_overlap = ModelActivation(LaboratoryCohort(
            (changed_validation, *cohort.validation[1:]), (*cohort.heldout[:-1], changed_holdout),
        ))
        with patch("app.local_runtime.danie_runtime.model_activation._evaluate") as evaluate:
            with self.assertRaisesRegex(DanieRuntimeError, "candidate_evaluation_rejected"):
                activation.stage(self.db, self.runtime, first, BASE + 130_000)
            with self.assertRaisesRegex(DanieRuntimeError, "evaluation_cohort_already_used"):
                different_cohort.stage(self.db, self.runtime, second, BASE + 130_000)
            with self.assertRaisesRegex(DanieRuntimeError, "evaluation_cohort_already_used"):
                partial_overlap.stage(self.db, self.runtime, second, BASE + 130_000)
            evaluate.assert_not_called()

    def test_previous_holdout_cannot_become_validation_training_or_baseline(self):
        self.warm()
        candidate = export_bundle(self.runtime.memory)
        training_rows = load_bundle(candidate).observations
        evidence_id = self.submit(5, self.frame(5, end=90_000), end=90_000)["evidence_id"]
        projection, policy = self.db.execute(
            "SELECT projection_json, policy_revision FROM danie_evidence WHERE commit_evidence_id = ?", (evidence_id,),
        ).fetchone()
        previous_holdout = parse_counter_document(_math_document(json.loads(projection), policy))
        first = independent_cohort(training_rows)
        heldout = (*first.heldout[:4], (previous_holdout, "benign"), *first.heldout[5:])
        with self.assertRaisesRegex(DanieRuntimeError, "candidate_evaluation_rejected"):
            ModelActivation(LaboratoryCohort(first.validation, heldout)).stage(
                self.db, self.runtime, candidate, BASE + 130_000,
            )

        later = independent_cohort(training_rows, BASE + 220_000)
        new_validation = ((previous_holdout, "benign"), *later.validation[1:])
        expanded = ReferenceMemory()
        for observation in (*training_rows, previous_holdout):
            self.assertEqual(expanded.admit(observation, approved=True).status, "admitted")
        cases = ((LaboratoryCohort(new_validation, later.heldout), candidate),
                 (later, export_bundle(expanded)))
        with patch("app.local_runtime.danie_runtime.model_activation._evaluate") as evaluate:
            for cohort, raw in cases:
                with self.assertRaisesRegex(DanieRuntimeError, "evaluation_cohort_already_used"):
                    ModelActivation(cohort).stage(self.db, self.runtime, raw, BASE + 320_000)

            with patch.object(BrokerClock, "read", side_effect=[clock(131_000), clock(131_001)]):
                self.assertEqual(self.runtime.approve_reference(self.db, self.endpoint, 5), 1)
            with self.assertRaisesRegex(DanieRuntimeError, "evaluation_cohort_already_used"):
                ModelActivation(later).stage(self.db, self.runtime, candidate, BASE + 320_000)
            evaluate.assert_not_called()
        self.assertEqual(self.db.execute(
            "SELECT accepted FROM danie_evaluation_seal WHERE implementation_version = ?", (_EVALUATOR,),
        ).fetchall(), [(0,)])

    def test_baseline_must_be_available_and_approved_before_validation(self):
        self.warm()
        bundle = export_bundle(self.runtime.memory)
        cohort = independent_cohort(load_bundle(bundle).observations)
        activation = ModelActivation(cohort)
        evidence_id = load_bundle(bundle).observations[0].evidence_id
        update_witness = """UPDATE danie_reference_approval SET commit_observed_at_ms = ?,
                            commit_observed_monotonic_ns = ? WHERE evidence_id = ?"""
        cutoff = cohort.validation[0][0].interval_start_ms
        with patch("app.local_runtime.danie_runtime.model_activation._evaluate") as evaluate:
            for witnessed_at, monotonic_ns in ((None, None), (cutoff, clock(20_000).monotonic_ns)):
                self.db.execute(update_witness, (witnessed_at, monotonic_ns, evidence_id))
                with self.assertRaisesRegex(DanieRuntimeError, "invalid_evaluation_cohort"):
                    activation.stage(self.db, self.runtime, bundle, BASE + 130_000)
            self.db.execute(update_witness, (BASE + 8101, clock(8101).monotonic_ns, evidence_id))

            late_id = self.submit(5, self.frame(5, end=22_000), end=22_000)["evidence_id"]
            with patch.object(BrokerClock, "read", side_effect=[clock(22_100), clock(22_101)]):
                self.assertEqual(self.runtime.approve_reference(self.db, self.endpoint, 5), 1)
            self.assertNotIn(late_id, {row.evidence_id for row, _ in cohort.validation + cohort.heldout})
            with self.assertRaisesRegex(DanieRuntimeError, "invalid_evaluation_cohort"):
                activation.stage(self.db, self.runtime, bundle, BASE + 130_000)
            evaluate.assert_not_called()
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM danie_evaluation_seal").fetchone(), (0,))

    def test_activation_rechecks_the_exact_laboratory_baseline_reference(self):
        self.warm()
        bundle = export_bundle(self.runtime.memory)
        observations = load_bundle(bundle).observations
        cohort = independent_cohort(observations)
        activation = ModelActivation(cohort)
        issue = BASE + 130_000
        with patch("app.local_runtime.danie_runtime.model_activation._evaluate", return_value={
            "accepted": True, "evaluator": "danie-independent-lab-v1",
            "candidate_digest": load_bundle(bundle).digest,
        }) as evaluate:
            digest = activation.stage(self.db, self.runtime, bundle, issue)
            self.assertEqual(activation.stage(self.db, self.runtime, bundle, issue + 1), digest)
            evaluate.assert_called_once()
        approval = activation.prepare(self.db, self.runtime, "activate", digest, issue)
        evidence_id = observations[0].evidence_id
        update_witness = "UPDATE danie_reference_approval SET commit_observed_at_ms = ? WHERE evidence_id = ?"
        self.db.execute(update_witness, (cohort.validation[0][0].interval_start_ms, evidence_id))
        with self.assertRaisesRegex(DanieRuntimeError, "stale_model_evaluation"):
            activation.prepare(self.db, self.runtime, "activate", digest, issue)
        with self.assertRaisesRegex(DanieRuntimeError, "stale_model_evaluation"):
            activation.commit(self.db, self.runtime, approval["approval_id"], issue + 1)
        self.db.execute(update_witness, (BASE + 8101, evidence_id))
        # Retention changes the dynamic baseline without changing its public model digest.
        self.db.execute("DELETE FROM danie_evidence WHERE commit_evidence_id = ?", (evidence_id,))
        with self.assertRaisesRegex(DanieRuntimeError, "stale_model_evaluation"):
            activation.commit(self.db, self.runtime, approval["approval_id"], issue + 1)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM danie_active_model").fetchone(), (0,))
