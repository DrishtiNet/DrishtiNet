"""
[INPUT]: A disposable leased workspace, synthetic P-256 enrollment keys, and scoped native flow metadata.
[OUTPUT]: Regressions for flow consent, proof admission, retry, retirement, migration, graphs, and G shadow reads.
[POS]: Exercises the private broker and committed evidence without opening a capture device.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

from base64 import b64decode, b64encode
from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
from sqlite3 import connect
from tempfile import TemporaryDirectory
from time import time_ns
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch
from uuid import uuid4

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient

from app.local_runtime.broker_session import BrokerSession
from app.local_runtime.danie_evidence.schema import DanieEvidenceError
from app.local_runtime.danie_runtime import endpoint_flow, flow_grants
from app.local_runtime.danie_runtime.counter_cadence import BrokerClock
from app.local_runtime.danie_runtime.coordinator import DanieRuntime, DanieRuntimeError
from app.local_runtime.danie_runtime.flow_reads import endpoint_flow_history
from app.local_runtime.danie_runtime.flow_shadow import read_graph_shadow
from app.local_runtime.danie_runtime.intelligence import graph_status, retain_endpoint
from app.local_runtime.endpoint_peer_registry import commit_endpoint_peer, revoke_endpoint_peer, rotate_endpoint_peer
from app.local_runtime.identity import initialize_principal
from app.local_runtime import migrations
from app.main import _create_desktop_app

_LOCAL = ["192.0.2.7", "2001:db8::7"]
_INTERFACE = 3
_ROUTE = "/desktop/v1/danie/peer-flow"


def _register(connection, principal, key, now):
    der = key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    return commit_endpoint_peer(connection, principal, der, sha256(der).digest(), enrolled_at_ms=now)


def _proof(key, transcript):
    return key.sign(transcript, ec.ECDSA(hashes.SHA256())).hex()


def _fixture_window(challenge, start, *, partial=False):
    return {
        "version": 1,
        "source": "macos_pcap_bpf",
        "session_id": challenge["source_session_id"],
        "generation": challenge["runtime_generation"],
        "interface_index": _INTERFACE,
        "seq": challenge["next_sequence"],
        "start_ms": start,
        "end_ms": start + 5000,
        "coverage": "partial" if partial else "complete",
        "gaps": dict(source_unconfirmed=False, source_drops=True, truncated=False, capacity_loss=False,
                     counter_overflow=False) if partial else None,
        "flows": [
            dict(source_address=_LOCAL[0], destination_address="198.51.100.3", direction="outbound",
                 source_port=50000, destination_port=443, protocol="TCP", packets="2", captured_bytes="200",
                 first_timestamp_ms=start + 100, last_timestamp_ms=start + 200),
            dict(source_address="2001:db8::4", destination_address=_LOCAL[1], direction="inbound",
                 source_port=1234, destination_port=443, protocol="UDP", packets="1", captured_bytes="100",
                 first_timestamp_ms=start + 10, last_timestamp_ms=start + 20),
        ],
    }


class EndpointFlowAdmissionTests(TestCase):
    now = 1_810_000_000_000

    def setUp(self):
        self.connection = connect(":memory:", isolation_level=None)
        self.addCleanup(self.connection.close)
        self.connection.execute("PRAGMA foreign_keys = ON")
        holder = {}
        migrations.migrate(self.connection, finalize=lambda connection: holder.update(principal=initialize_principal(connection)))
        self.principal = holder["principal"]
        self.runtime = DanieRuntime(self.principal, 17)
        self.runtime.attach(self.connection)
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.peer = _register(self.connection, self.principal, self.key, self.now)

    def host_approve(self, now):
        return flow_grants.approve_host(
            self.connection, self.runtime, self.peer.endpoint_id, self.peer.fingerprint.hex(), now,
        )

    def issue(self, now, *, report):
        return flow_grants.issue(self.connection, self.runtime, self.peer.endpoint_id, now, report=report)

    def approve(self, grant, now, *, key=None, interface=_INTERFACE, addresses=_LOCAL):
        context = self.runtime.flow_challenges.get(self.runtime, grant["session_id"], now, report=False)
        proof = _proof(key or self.key, context.permission_transcript(interface, addresses))
        return flow_grants.approve_endpoint(
            self.connection, self.runtime, grant["session_id"], proof, interface, addresses, now,
        )

    def signed_window(self, grant, window, now, *, key=None):
        raw = json.dumps(window, separators=(",", ":")).encode("ascii")
        context = self.runtime.flow_challenges.get(self.runtime, grant["session_id"], now, report=True)
        proof = _proof(key or self.key, context.report_transcript(window["seq"], sha256(raw).digest()))
        return proof, b64encode(raw).decode("ascii")

    def submit(self, grant, signed, now):
        return endpoint_flow.submit(self.connection, self.runtime, grant["session_id"], *signed, now)

    def commit_window(self, start, *, partial=False, outbound_protocol="TCP"):
        grant = self.issue(start, report=True)
        window = _fixture_window(grant, start, partial=partial)
        window["flows"][0]["protocol"] = outbound_protocol
        available = window["end_ms"] + 20
        signed = self.signed_window(grant, window, available)
        return self.submit(grant, signed, available)

    def clock_proof(self, grant, stage, at, *, digest=bytes(32), collection=b"x" * 16,
                    lag=6, elapsed=None, signing_key=None):
        clock = BrokerClock(at, (at - self.now) * 1_000_000)
        session = grant["session_id"]
        service = self.runtime.flow_clocks
        offer = service.offer(self.connection, self.runtime, session, stage, clock)["offer"]
        self.assertIsNotNone(offer)
        context = self.runtime.flow_challenges.get(self.runtime, session, at, report=True)
        endpoint_ms = at + 2
        elapsed = at - self.now if elapsed is None else elapsed
        transcript = context.clock_transcript(
            stage == "after", bytes.fromhex(offer["nonce"]), at, endpoint_ms, elapsed, collection, digest,
        )
        proof = dict(nonce=offer["nonce"], endpoint_ms=endpoint_ms, elapsed_ms=elapsed,
                     collection_id=collection.hex(), window_digest=digest.hex(),
                     signature=_proof(signing_key or self.key, transcript))
        received = BrokerClock(at + lag, clock.monotonic_ns + lag * 1_000_000)
        return service.observe(self.connection, self.runtime, session, proof, received), (proof, received)

    def test_signed_clock_brackets_exact_flow_across_consecutive_reports_and_retention(self):
        self.approve(self.host_approve(self.now), self.now + 1)
        start = self.now + 100
        grant = self.issue(self.now + 2, report=True)
        accepted, (proof, clock) = self.clock_proof(grant, "before", start - 15)
        self.assertEqual(accepted, {"accepted": True})
        service = self.runtime.flow_clocks
        self.assertEqual(service.observe(self.connection, self.runtime, grant["session_id"], proof, clock),
                         {"accepted": False})
        for sequence in (1, 2):
            with self.subTest(sequence=sequence):
                window = _fixture_window(grant, start)
                end = window["end_ms"]
                signed = self.signed_window(grant, window, end + 50)
                digest = sha256(b64decode(signed[1])).digest()
                self.assertEqual(self.clock_proof(grant, "after", end + 12, digest=digest)[0], {"accepted": True})
                receipt = self.submit(grant, signed, end + 50)
                timing = self.connection.execute(
                    """SELECT lower_ms, upper_ms, before_proof, after_proof, attested_at_ms
                       FROM danie_flow_timing WHERE evidence_id = ?""", (receipt["evidence_id"],),
                ).fetchone()
                self.assertEqual((*timing[:2], timing[-1]), (-18, 20, end + 18))
                self.assertNotEqual(timing[2], timing[3])
                self.assertTrue(self.submit(grant, signed, end + 60)["duplicated"])
                start = end
                if sequence == 1:
                    grant = self.issue(start + 70, report=True)
                    self.assertEqual(self.clock_proof(grant, "before", start + 80)[0], {"accepted": True})
        retain_endpoint(self.runtime, self.connection, self.peer.endpoint_id, start + 400 * 86_400_000)
        self.assertEqual(self.connection.execute("SELECT COUNT(*) FROM danie_flow_timing").fetchone(), (0,))

    def test_clock_abstains_on_late_unrelated_unbracketed_or_tampered_proofs(self):
        self.approve(self.host_approve(self.now), self.now + 1)
        start = self.now + 100
        grant = self.issue(self.now + 2, report=True)
        wrong = ec.generate_private_key(ec.SECP256R1())
        with self.assertRaisesRegex(DanieRuntimeError, "invalid_flow_signature"):
            self.clock_proof(grant, "before", start - 40, signing_key=wrong)
        self.assertEqual(self.clock_proof(grant, "before", start - 30, lag=180)[0], {"accepted": False})
        self.assertEqual(self.clock_proof(grant, "before", start - 20)[0], {"accepted": True})
        end = start + 5000
        digest = b"y" * 32
        self.assertEqual(self.clock_proof(grant, "after", end + 12, digest=digest, collection=b"z" * 16)[0],
                         {"accepted": False})
        self.assertEqual(self.clock_proof(grant, "after", end + 24, digest=digest)[0], {"accepted": True})
        service = self.runtime.flow_clocks
        self.assertIsNone(service.certify(grant["session_id"], digest, start - 40, end))
        self.assertIsNone(service.certify(grant["session_id"], bytes(32), start, end))
        signed = self.signed_window(grant, _fixture_window(grant, start), end + 50)
        self.submit(grant, signed, end + 50)
        self.assertEqual(self.connection.execute("SELECT COUNT(*) FROM danie_flow_timing").fetchone(), (0,))
        with self.assertRaisesRegex(DanieRuntimeError, "flow_challenge_expired"):
            self.clock_proof(grant, "before", grant["expires_at_ms"])

    def test_shadow_uses_only_cutoff_visible_flow_and_earlier_references_from_the_current_grant(self):
        host = self.host_approve(self.now)
        self.approve(host, self.now + 1)
        references = [self.commit_window(self.now + start)["evidence_id"] for start in (10, 6010, 12010)]
        late = self.commit_window(self.now + 25010)["evidence_id"]
        target = self.commit_window(self.now + 30010, outbound_protocol="UDP")["evidence_id"]
        cutoff = self.now + 35030
        scope = (self.connection, self.runtime, self.peer.endpoint_id)
        before = self.connection.total_changes
        result = read_graph_shadow(*scope, cutoff, cutoff)
        self.assertEqual(self.connection.total_changes, before)
        self.assertEqual(result["state"], "scored")
        self.assertEqual(result["authorization_id"], host["authorization_id"])
        self.assertEqual(result["credential_revision"], self.peer.fingerprint.hex())
        self.assertEqual(result["target"]["evidence_id"], target)
        self.assertEqual(result["reference_evidence_ids"], references)
        self.assertEqual(result["reference_gap_count"], 2)
        self.assertNotIn(late, result["reference_evidence_ids"])
        self.assertAlmostEqual(result["score"], (1 - 4 / 11 + 1 - 1 / 11) / 2)
        self.assertEqual(result["calibration_claim"], "not_claimed")
        self.assertEqual(read_graph_shadow(*scope, cutoff - 1, cutoff)["target"]["evidence_id"], late)
        self.assertEqual(read_graph_shadow(*scope, self.now + 1, cutoff)["reason"], "no_cutoff_visible_flow")
        other = _register(self.connection, self.principal, ec.generate_private_key(ec.SECP256R1()), cutoff)
        self.assertEqual(read_graph_shadow(self.connection, self.runtime, other.endpoint_id, cutoff, cutoff)["reason"],
                         "no_current_flow_grant")
        flow_grants.retire(self.connection, self.runtime, self.peer.endpoint_id, host["authorization_id"],
                           host["fingerprint"], "permission_revoked", cutoff + 1)
        self.assertEqual(read_graph_shadow(*scope, cutoff, cutoff + 1)["reason"], "no_current_flow_grant")

    def test_shadow_abstains_on_incomplete_windows_including_retained_reference(self):
        self.approve(self.host_approve(self.now), self.now + 1)
        scope = (self.connection, self.runtime, self.peer.endpoint_id)
        self.commit_window(self.now + 10)
        self.assertEqual(read_graph_shadow(*scope, self.now + 5030, self.now + 5030)["reason"],
                         "insufficient_reference")
        self.commit_window(self.now + 6010, partial=True)
        self.assertEqual(read_graph_shadow(*scope, self.now + 11030, self.now + 11030)["reason"],
                         "incomplete_window")
        self.commit_window(self.now + 12010)
        self.assertEqual(read_graph_shadow(*scope, self.now + 17030, self.now + 17030)["reason"],
                         "incomplete_reference")

    def test_shadow_abstains_when_target_exceeds_the_graph_node_bound(self):
        self.approve(self.host_approve(self.now), self.now + 1)
        start = self.now + 10
        grant = self.issue(start, report=True)
        window = _fixture_window(grant, start)
        flow = window["flows"][1]
        window["flows"] = [{**flow, "source_address": f"2001:db8:1::{index:x}"} for index in range(1, 257)]
        cutoff = window["end_ms"] + 20
        self.submit(grant, self.signed_window(grant, window, cutoff), cutoff)
        shadow = read_graph_shadow(self.connection, self.runtime, self.peer.endpoint_id, cutoff, cutoff)
        self.assertEqual(shadow["reason"], "graph_truncated")
        self.assertTrue(shadow["graph_truncated"])
        self.assertIsNone(shadow["score"])

    def test_two_explicit_approvals_and_native_capture_scope_are_independent_of_counters(self):
        with self.assertRaisesRegex(DanieRuntimeError, "flow_not_authorized"):
            self.issue(self.now, report=False)
        for action in ("authorize_host", "authorize_endpoint"):
            self.runtime.authorize(
                self.connection, self.peer.endpoint_id, action, now_ms=self.now,
                os_permission="granted", source_state="counter_only",
            )
        with self.assertRaisesRegex(DanieRuntimeError, "flow_not_authorized"):
            self.issue(self.now, report=True)

        host = self.host_approve(self.now)
        with self.assertRaisesRegex(DanieRuntimeError, "flow_not_authorized"):
            self.issue(self.now + 1, report=True)
        with self.assertRaisesRegex(DanieRuntimeError, "invalid_flow_signature"):
            self.approve(host, self.now + 1, key=ec.generate_private_key(ec.SECP256R1()))
        admitted = self.approve(host, self.now + 2)
        self.assertEqual(admitted["authorization_id"], host["authorization_id"])
        self.assertEqual(self.approve(host, self.now + 3), admitted)
        self.assertTrue(self.runtime.status(self.connection, self.peer.endpoint_id)["collecting"])
        with self.assertRaisesRegex(DanieRuntimeError, "flow_scope_changed"):
            self.approve(host, self.now + 3, interface=4)
        report = self.issue(self.now + 3, report=True)
        self.assertEqual((report["next_sequence"], report["last_end_ms"]), (1, None))

    def test_atomic_storage_and_exact_retry_return_one_evidence_record(self):
        self.approve(self.host_approve(self.now), self.now + 1)
        grant = self.issue(self.now + 2, report=True)
        start = self.now + 10
        commit_clock = start + 5001
        window = _fixture_window(grant, start, partial=True)
        signed = self.signed_window(grant, window, commit_clock)
        self.connection.execute(
            """CREATE TEMP TRIGGER interrupted_flow_commit BEFORE INSERT ON danie_authorized_flow
               BEGIN SELECT RAISE(ABORT, 'fixture'); END"""
        )
        with self.assertRaises(DanieEvidenceError):
            self.submit(grant, signed, commit_clock)
        self.assertEqual(self.connection.execute("SELECT COUNT(*) FROM danie_evidence").fetchone()[0], 0)
        self.assertEqual(self.connection.execute("SELECT last_sequence FROM danie_flow_period").fetchone()[0], 0)
        self.connection.execute("DROP TRIGGER interrupted_flow_commit")
        receipt = self.submit(grant, signed, commit_clock)
        self.assertEqual(self.submit(grant, signed, commit_clock + 1), {**receipt, "duplicated": True})
        self.assertEqual(self.connection.execute(
            "SELECT source_kind, coverage, commit_evidence_id FROM danie_evidence",
        ).fetchone(), ("endpoint_flow_v1", "observed_partial", receipt["evidence_id"]))
        history = endpoint_flow_history(self.connection, self.principal, self.peer.endpoint_id, 1, None)
        row, = history["records"]
        self.assertEqual(row["authorization_id"], grant["authorization_id"])
        self.assertEqual(row["credential_revision"], self.peer.fingerprint.hex())
        self.assertEqual(row["available_at_ms"], commit_clock)
        self.assertEqual(row["window"]["gaps"], window["gaps"])
        next_grant = self.issue(commit_clock + 2, report=True)
        self.assertEqual((next_grant["next_sequence"], next_grant["last_end_ms"]), (2, window["end_ms"]))
        changed = _fixture_window(grant, start, partial=False)
        with self.assertRaisesRegex(DanieRuntimeError, "flow_sequence_conflict"):
            self.submit(grant, self.signed_window(grant, changed, commit_clock + 2), commit_clock + 2)

    def test_source_identifiers_and_inactivity_fence_delayed_reports(self):
        self.approve(self.host_approve(self.now), self.now + 1)
        grant = self.issue(self.now + 2, report=True)
        window = _fixture_window(grant, self.now + 10)
        clock = self.now + 5011
        for replacement in ({"session_id": str(uuid4())}, {"interface_index": 4}, {"generation": 18}):
            wrong = {**window, **replacement}
            with self.assertRaisesRegex(DanieRuntimeError, "stale_live_flow_scope"):
                self.submit(grant, self.signed_window(grant, wrong, clock), clock)
        window["flows"][0]["source_address"] = "192.0.2.5"
        with self.assertRaisesRegex(DanieRuntimeError, "live_flow_tuple_out_of_scope"):
            self.submit(grant, self.signed_window(grant, window, clock), clock)
        revoke_endpoint_peer(self.connection, self.principal, self.peer.endpoint_id, revoked_at_ms=clock)
        with self.assertRaisesRegex(DanieRuntimeError, "flow_not_authorized"):
            self.submit(grant, self.signed_window(grant, window, clock + 1), clock + 1)
        self.assertEqual(self.connection.execute("SELECT retired_at_ms FROM danie_flow_period").fetchone()[0], clock)

    def test_graph_requires_cutoff_visible_enrolled_source_and_marks_ip_neighbors_unknown(self):
        self.approve(self.host_approve(self.now), self.now + 1)
        grant = self.issue(self.now + 2, report=True)
        end = self.now + 5010
        window = _fixture_window(grant, self.now + 10)
        submitted = end + 20
        receipt = self.submit(grant, self.signed_window(grant, window, submitted), submitted)
        scope = (self.connection, self.principal.workspace_id, self.peer.endpoint_id)
        self.assertEqual(graph_status(*scope, end)["edge_count"], 0)
        graph = graph_status(*scope, submitted)
        self.assertEqual(graph["state"], "available")
        self.assertEqual(graph["edge_count"], 2)
        self.assertEqual({edge["evidence_id"] for edge in graph["edges"]}, {receipt["evidence_id"]})
        self.assertEqual({edge["source"]["kind"] for edge in graph["edges"]}, {"enrolled_endpoint", "unknown_remote"})
        self.assertTrue(graph_status(*scope, end + 10_000)["complete"])
        stale_coverage = graph_status(*scope, end + 10_001)
        self.assertEqual((stale_coverage["state"], stale_coverage["reason"], stale_coverage["complete"]),
                         ("partial", "recent_capture_gap", False))
        self.assertEqual(stale_coverage["edges"], graph["edges"])
        self.assertEqual(stale_coverage["partial_count"], 0)
        other = _register(self.connection, self.principal, ec.generate_private_key(ec.SECP256R1()), submitted)
        self.assertEqual(graph_status(self.connection, self.principal.workspace_id, other.endpoint_id, submitted)["edge_count"], 0)
        next_grant = self.issue(submitted + 1, report=True)
        gapped = _fixture_window(next_grant, end + 5000)
        later = gapped["end_ms"]
        self.submit(next_grant, self.signed_window(next_grant, gapped, later), later)
        self.assertEqual(graph_status(*scope, later)["state"], "partial")
        flow_grants.retire(
            self.connection, self.runtime, self.peer.endpoint_id, grant["authorization_id"],
            grant["fingerprint"], "permission_revoked", later + 1,
        )
        self.assertEqual(graph_status(*scope, later + 1)["edge_count"], 0)
        self.assertEqual(graph_status(*scope, submitted)["edge_count"], 2)

    def test_active_grant_is_retired_on_runtime_replacement_and_preserves_history(self):
        self.approve(self.host_approve(self.now), self.now + 1)
        old = self.issue(self.now + 2, report=True)
        renewed = DanieRuntime(self.principal, self.runtime.generation)
        renewed.attach(self.connection)
        with self.assertRaisesRegex(DanieRuntimeError, "flow_not_authorized"):
            flow_grants.issue(self.connection, renewed, self.peer.endpoint_id, self.now + 3, report=True)
        fresh = flow_grants.approve_host(
            self.connection, renewed, self.peer.endpoint_id, self.peer.fingerprint.hex(), self.now + 4,
        )
        self.assertNotEqual(fresh["authorization_id"], old["authorization_id"])
        self.assertNotEqual(fresh["writer_generation"], old["writer_generation"])
        self.assertEqual(self.connection.execute("SELECT COUNT(*) FROM danie_flow_period").fetchone()[0], 2)

    def test_credential_rotation_retires_permissions_and_old_key_cannot_authorize_new_flow(self):
        self.approve(self.host_approve(self.now), self.now + 1)
        prior = self.issue(self.now + 2, report=True)
        replacement_key = ec.generate_private_key(ec.SECP256R1())
        der = replacement_key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        binding = rotate_endpoint_peer(
            self.connection, self.principal, self.peer.endpoint_id, self.peer.fingerprint,
            der, sha256(der).digest(), rotated_at_ms=self.now + 5,
        )
        self.assertEqual(binding.endpoint_id, self.peer.endpoint_id)
        clock = self.now + 5100
        encoded = self.signed_window(prior, _fixture_window(prior, self.now + 50), clock)
        with self.assertRaisesRegex(DanieRuntimeError, "flow_not_authorized"):
            self.submit(prior, encoded, clock)
        with self.assertRaisesRegex(DanieRuntimeError, "flow_not_authorized"):
            self.host_approve(clock)
        self.peer = binding
        new = self.host_approve(clock)
        self.assertNotEqual(new["authorization_id"], prior["authorization_id"])
        with self.assertRaisesRegex(DanieRuntimeError, "invalid_flow_signature"):
            self.approve(new, clock + 1)
        self.approve(new, clock + 1, key=replacement_key)
        self.assertEqual(self.issue(clock + 2, report=True)["next_sequence"], 1)

    def test_declared_consent_receipt_retires_and_expires(self):
        self.approve(self.host_approve(self.now), self.now + 1)
        grant = self.issue(self.now + 2, report=True)
        window = _fixture_window(grant, self.now + 10)
        clock = self.now + 6000
        signed = self.signed_window(grant, window, clock)
        with self.assertRaisesRegex(DanieRuntimeError, "flow_challenge_expired"):
            self.submit(grant, signed, grant["expires_at_ms"])
        time = self.now + 31 * 60_000
        with self.assertRaisesRegex(DanieRuntimeError, "flow_not_authorized"):
            self.issue(time, report=True)

    def test_oversized_malformed_duplicate_and_wrong_signature_inputs_leave_no_evidence(self):
        self.approve(self.host_approve(self.now), self.now + 1)
        grant = self.issue(self.now + 2, report=True)
        clock = self.now + 6000
        signed = self.signed_window(grant, _fixture_window(grant, self.now + 10), clock)
        for invalid in ("*" * 13, "A" * (endpoint_flow.MAX_ENCODED_WINDOW + 1), b64encode(b'{"seq":1,"seq":1}').decode()):
            with self.assertRaisesRegex(DanieRuntimeError, "invalid_flow_window"):
                self.submit(grant, (signed[0], invalid), clock)
        wrong = self.signed_window(grant, _fixture_window(grant, self.now + 10), clock,
                                   key=ec.generate_private_key(ec.SECP256R1()))
        with self.assertRaisesRegex(DanieRuntimeError, "invalid_flow_signature"):
            self.submit(grant, wrong, clock)
        self.assertEqual(self.connection.execute("SELECT COUNT(*) FROM danie_evidence").fetchone()[0], 0)

    def test_retention_removes_directional_metadata_while_preserving_the_grant_watermark(self):
        self.approve(self.host_approve(self.now), self.now + 1)
        grant = self.issue(self.now + 2, report=True)
        clock = self.now + 6000
        signed = self.signed_window(grant, _fixture_window(grant, self.now + 10), clock)
        self.submit(grant, signed, clock)
        retain_endpoint(self.runtime, self.connection, self.peer.endpoint_id, clock + 400 * 86_400_000)
        self.assertEqual(self.connection.execute("SELECT COUNT(*) FROM danie_authorized_flow").fetchone()[0], 0)
        self.assertEqual(self.connection.execute("SELECT last_sequence FROM danie_flow_period").fetchone()[0], 1)


class EndpointFlowMigrationTests(TestCase):
    def test_revision_fourteen_preserves_prior_history_and_migrates_without_synthesizing_scope(self):
        with closing(connect(":memory:", isolation_level=None)) as connection:
            connection.execute("PRAGMA foreign_keys = ON")
            connection.execute(migrations._HISTORY_DDL)
            for number, revision in enumerate(migrations._REVISIONS[:13], 1):
                for statement in revision:
                    connection.execute(statement)
                migrations._record_revision(connection, number)
            connection.execute("BEGIN")
            initialize_principal(connection)
            connection.execute("COMMIT")
            connection.execute("PRAGMA user_version = 13")
            before = tuple(connection.execute("SELECT * FROM schema_migrations ORDER BY version"))
            self.assertEqual(migrations.schema_version(connection), 13)
            self.assertEqual(migrations.migrate(connection), 22)
            self.assertEqual(tuple(connection.execute("SELECT * FROM schema_migrations WHERE version <= 13 ORDER BY version")), before)
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM danie_flow_period").fetchone()[0], 0)
            self.assertEqual(connection.execute("PRAGMA foreign_key_check").fetchall(), [])


class EndpointFlowPrivateRoutesTests(TestCase):
    def test_private_route_checks_generation_and_anchors_window_metadata_before_ack(self):
        session = BrokerSession(generation=17, token="d6" * 32)
        app = _create_desktop_app(session)
        headers = {"Authorization": f"Bearer {session.token}", "X-Drishti-Generation": "17"}
        signer = ec.generate_private_key(ec.SECP256R1())
        with (
            TemporaryDirectory(prefix="drishti-endpoint-flow-") as directory,
            patch("app.main.get_settings", return_value=SimpleNamespace(desktop_data_root=Path(directory).resolve())),
            TestClient(app, base_url="http://127.0.0.1", client=("127.0.0.1", 30000)) as client,
            closing(connect(app.state.workspace_database, isolation_level=None)) as writer,
        ):
            runtime = app.state.danie_runtime
            now = time_ns() // 1_000_000
            peer = _register(writer, runtime.principal, signer, now)

            def send(payload):
                response = client.post(_ROUTE, json=payload, headers=headers)
                self.assertEqual(response.status_code, 200, response.text)
                return response.json()

            selector = {"operation": "challenge", "endpoint_id": peer.endpoint_id}
            self.assertEqual(client.post(_ROUTE, json=selector).status_code, 401)
            self.assertEqual(client.post(_ROUTE, json=selector, headers={**headers, "X-Drishti-Generation": "18"}).status_code, 409)
            self.assertEqual(client.post(_ROUTE, json=selector, headers=headers).status_code, 409)

            start = now - 1000
            with patch("app.local_runtime.danie_runtime.routes.time_ns", return_value=start * 1_000_000):
                host = send({"operation": "approve_host", "endpoint_id": peer.endpoint_id, "fingerprint": peer.fingerprint.hex()})
                context = runtime.flow_challenges.get(runtime, host["session_id"], start, report=False)
                send({"operation": "permission_submit", "session_id": host["session_id"],
                      "signature": _proof(signer, context.permission_transcript(_INTERFACE, _LOCAL)),
                      "interface_index": _INTERFACE, "local_addresses": _LOCAL})
                challenge = send(selector)

            clock = start + 6000
            raw = json.dumps(_fixture_window(challenge, start + 1), separators=(",", ":")).encode("ascii")
            report = runtime.flow_challenges.get(runtime, challenge["session_id"], clock, report=True)
            payload = {"operation": "submit", "session_id": challenge["session_id"],
                       "signature": _proof(signer, report.report_transcript(1, sha256(raw).digest())),
                       "window": b64encode(raw).decode("ascii")}
            with patch("app.local_runtime.danie_runtime.routes.time_ns", return_value=clock * 1_000_000):
                receipt = send(payload)
                self.assertEqual(send(payload), {**receipt, "duplicated": True})
                history = send({"operation": "history", "endpoint_id": peer.endpoint_id, "limit": 1, "before": None})
                self.assertEqual(history["records"][0]["evidence_id"], receipt["evidence_id"])
                lookup = client.post("/desktop/v1/danie/flow", headers=headers, json={
                    "endpoint_id": peer.endpoint_id, "session_id": challenge["source_session_id"], "sequence": 1,
                })
                self.assertEqual(lookup.status_code, 200)
                self.assertEqual(lookup.json()["source_kind"], "endpoint_flow_v1")
                self.assertEqual(writer.execute("SELECT COUNT(*) FROM danie_authorized_flow").fetchone()[0], 1)
                prediction = "/desktop/v1/danie/prediction"
                shadow = {"operation": "graph_shadow", "endpoint_id": peer.endpoint_id, "cutoff_ms": clock}
                self.assertEqual(client.post(prediction, json=shadow).status_code, 401)
                self.assertEqual(client.post(prediction, json=shadow, headers={**headers, "X-Drishti-Generation": "18"}).status_code, 409)
                self.assertEqual(client.post(prediction, json={**shadow, "cutoff_ms": clock + 1}, headers=headers).status_code, 400)
                self.assertEqual(client.post(prediction, json={}, headers=headers).json()["active_profile"], "D")
                with patch("app.local_runtime.danie_runtime.routes.write_workspace", side_effect=AssertionError("writer opened")):
                    response = client.post(prediction, json=shadow, headers=headers)
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.json()["reason"], "insufficient_reference")
