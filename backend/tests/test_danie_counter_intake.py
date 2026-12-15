"""
[INPUT]: Uses the published v1 counter frame, disposable SQLite, and in-memory P-256 keys.
[OUTPUT]: Exercises the intake gate, collector, receipt journal, and coverage projection.
[POS]: Tests DN-C01 through DN-C04 without a second device. DN-C05 stays blocked.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import hashlib
import json
import unittest
from dataclasses import fields, replace
from pathlib import Path
from struct import pack
from tempfile import TemporaryDirectory
from uuid import UUID

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from app.local_runtime.danie_counter_intake import (
    NATIVE_COUNTER_JOURNEY,
    NATIVE_COUNTER_JOURNEY_REASON,
    TRANSPORT_CONTROL_ACCOUNTING,
    CounterIntakeSession,
    CounterJournalError,
    CounterListener,
    CounterRecord,
    CounterSourceError,
    CoverageGap,
    EnrollmentRecord,
    FixtureCollector,
    HostApproval,
    IntakeDenied,
    MeasuredCounts,
    ReceiptJournal,
    deliver,
    golden_transcript_bytes,
)
from app.local_runtime.endpoint_counter_contract import (
    MAX_ENDPOINT_COUNTER_REPORT_BYTES,
    EndpointCounterChallenge,
    InvalidEndpointCounterReport,
    verify_endpoint_counter_report,
)
from app.local_runtime.identity import LocalPrincipal

PRINCIPAL = LocalPrincipal(
    "10000000-0000-4000-8000-000000000011",
    "10000000-0000-4000-8000-000000000012",
    "10000000-0000-4000-8000-000000000013",
)
OTHER_WORKSPACE = "10000000-0000-4000-8000-000000000099"
ENDPOINT_A = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1"
ENDPOINT_B = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb2"
NOW = 1_710_000_010_000
ISSUED = NOW - 5_000
EXPIRES = NOW + 60_000
PIN = b"0123456789abcdef0123456789abcdef"
ADDRESS = "192.0.2.40"
SHARED_ADDRESS = "203.0.113.10"
GENERATION = 7
_V1_FIELDS = {
    "version", "evidence", "endpoint_id", "sequence", "interval_start_ms", "interval_end_ms",
    "rx_packets", "tx_packets", "rx_bytes", "tx_bytes", "signature",
}
_SIGNER_A = ec.derive_private_key(21, ec.SECP256R1())
_SIGNER_B = ec.derive_private_key(22, ec.SECP256R1())
PUBLIC_A = _SIGNER_A.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
PUBLIC_B = _SIGNER_B.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
FINGERPRINT_A = hashlib.sha256(PUBLIC_A).digest()
FINGERPRINT_B = hashlib.sha256(PUBLIC_B).digest()
_GOLDEN_SPKI = bytes.fromhex(
    "3059301306072a8648ce3d020106082a8648ce3d03010703420004"
    "7fe1fac7e027bfef15a72c7fa78dd53bb0df1c428c586fd77e97d4"
    "77ca592bcd021171f297f1a314afe6551445ae50c02682c5e444bf"
    "f10e5f266f7adeebdc82"
)
_GOLDEN_PRINCIPAL = LocalPrincipal(
    "00112233-4455-4677-8899-aabbccddeeff",
    "10213243-5465-4787-98a9-bacbdcedfe0f",
    "f0e1d2c3-b4a5-4697-a879-6a5b4c3d2e1f",
)
_GOLDEN_ENDPOINT = "76543210-fedc-4ba9-b654-3201fedcba98"
_GOLDEN_ISSUED = 1_700_000_000_123
_GOLDEN_EXPIRES = 1_700_000_030_456


def nonce_for(sequence: int, endpoint_id: str, salt: int = 0) -> bytes:
    return hashlib.sha256(f"{endpoint_id}:{sequence}:{salt}".encode()).digest()


def window(sequence: int) -> tuple[int, int]:
    start_ms = ISSUED + sequence * 1000
    return start_ms, start_ms + 1000


def signed_frame(
    signer,
    principal,
    endpoint_id,
    fingerprint,
    nonce,
    issued_at_ms,
    expires_at_ms,
    sequence,
    start_ms,
    end_ms,
    rx_packets,
    tx_packets,
    rx_bytes,
    tx_bytes,
) -> bytes:
    scope = b"".join(UUID(part).bytes for part in (
        principal.installation_id, principal.workspace_id, principal.organization_id, endpoint_id,
    ))
    message = (
        b"DrishtiNet/endpoint-counter-report/v1\x00" + scope + fingerprint + nonce
        + pack(
            "!9Q", issued_at_ms, expires_at_ms, sequence, start_ms, end_ms,
            rx_packets, tx_packets, rx_bytes, tx_bytes,
        )
    )
    body = {
        "version": 1,
        "evidence": "aggregate_counters",
        "endpoint_id": endpoint_id,
        "sequence": sequence,
        "interval_start_ms": start_ms,
        "interval_end_ms": end_ms,
        "rx_packets": rx_packets,
        "tx_packets": tx_packets,
        "rx_bytes": rx_bytes,
        "tx_bytes": tx_bytes,
        "signature": signer.sign(message, ec.ECDSA(hashes.SHA256())).hex(),
    }
    return json.dumps(body, separators=(",", ":")).encode()


def challenge_for(endpoint_id, fingerprint, nonce, *, issued=ISSUED, expires=EXPIRES, principal=PRINCIPAL):
    return EndpointCounterChallenge(
        principal=principal,
        endpoint_id=endpoint_id,
        key_fingerprint=fingerprint,
        nonce=nonce,
        issued_at_ms=issued,
        expires_at_ms=expires,
    )


def frame_for(
    *,
    endpoint_id=ENDPOINT_A,
    signer=_SIGNER_A,
    fingerprint=FINGERPRINT_A,
    sequence=1,
    counts=(4, 5, 100, 200),
    nonce=None,
    start_ms=None,
    end_ms=None,
    issued=ISSUED,
    expires=EXPIRES,
    principal=PRINCIPAL,
    salt=0,
):
    if nonce is None:
        nonce = nonce_for(sequence, endpoint_id, salt)
    if start_ms is None or end_ms is None:
        start_ms, end_ms = window(sequence)
    rx_packets, tx_packets, rx_bytes, tx_bytes = counts
    raw = signed_frame(
        signer, principal, endpoint_id, fingerprint, nonce, issued, expires, sequence,
        start_ms, end_ms, rx_packets, tx_packets, rx_bytes, tx_bytes,
    )
    return raw, nonce


def admission(**overrides):
    params = {
        "now_ms": NOW,
        "generation": GENERATION,
        "workspace_id": PRINCIPAL.workspace_id,
        "pin": PIN,
        "key_fingerprint": FINGERPRINT_A,
        "source_address": ADDRESS,
    }
    params.update(overrides)
    return params


def approval_for(
    *,
    endpoint_id=ENDPOINT_A,
    public_key=PUBLIC_A,
    fingerprint=FINGERPRINT_A,
    challenge=None,
    explicit_approval=True,
    pin_expires_at_ms=EXPIRES,
    deadline_ms=EXPIRES,
    approved_address=ADDRESS,
    principal=PRINCIPAL,
    generation=GENERATION,
):
    if challenge is None:
        challenge = challenge_for(endpoint_id, fingerprint, nonce_for(1, endpoint_id), principal=principal)
    return HostApproval(
        principal=principal,
        endpoint_id=endpoint_id,
        public_key_der=public_key,
        key_fingerprint=fingerprint,
        challenge=challenge,
        generation=generation,
        pin=PIN,
        pin_expires_at_ms=pin_expires_at_ms,
        deadline_ms=deadline_ms,
        approved_address=approved_address,
        explicit_approval=explicit_approval,
    )


class GoldenAndGateTests(unittest.TestCase):
    def test_golden_file_verifies_with_the_existing_contract(self):
        raw = golden_transcript_bytes()
        self.assertEqual(len(raw), 414)
        self.assertFalse(raw.endswith(b"\n"))
        self.assertEqual(hashlib.sha256(_GOLDEN_SPKI).hexdigest(), "fe5c096db2d5eba050d18f310a0aba70c3e066c2d34c4ccf5fee93cd2a146c2d")
        body = json.loads(raw)
        self.assertEqual(set(body), _V1_FIELDS)
        self.assertEqual(body["evidence"], "aggregate_counters")
        self.assertEqual(body["rx_packets"], 0)
        self.assertEqual(body["tx_packets"], 17)
        challenge = challenge_for(
            _GOLDEN_ENDPOINT, hashlib.sha256(_GOLDEN_SPKI).digest(), bytes(range(32)),
            issued=_GOLDEN_ISSUED, expires=_GOLDEN_EXPIRES, principal=_GOLDEN_PRINCIPAL,
        )
        report = verify_endpoint_counter_report(
            raw, principal=_GOLDEN_PRINCIPAL, endpoint_id=_GOLDEN_ENDPOINT, public_key_der=_GOLDEN_SPKI,
            challenge=challenge, now_ms=_GOLDEN_ISSUED, last_sequence=0,
        )
        self.assertEqual((report.rx_packets, report.tx_packets, report.rx_bytes, report.tx_bytes), (0, 17, 2048, 65537))

    def test_gate_returns_the_verifier_report_and_then_rejects_replay(self):
        raw = golden_transcript_bytes()
        fingerprint = hashlib.sha256(_GOLDEN_SPKI).digest()
        challenge = challenge_for(
            _GOLDEN_ENDPOINT, fingerprint, bytes(range(32)),
            issued=_GOLDEN_ISSUED, expires=_GOLDEN_EXPIRES, principal=_GOLDEN_PRINCIPAL,
        )
        session = CounterIntakeSession(approval_for(
            endpoint_id=_GOLDEN_ENDPOINT, public_key=_GOLDEN_SPKI, fingerprint=fingerprint, challenge=challenge,
            principal=_GOLDEN_PRINCIPAL, pin_expires_at_ms=_GOLDEN_EXPIRES, deadline_ms=_GOLDEN_EXPIRES,
        ))
        direct = verify_endpoint_counter_report(
            raw, principal=_GOLDEN_PRINCIPAL, endpoint_id=_GOLDEN_ENDPOINT, public_key_der=_GOLDEN_SPKI,
            challenge=challenge, now_ms=_GOLDEN_ISSUED, last_sequence=0,
        )
        admitted = session.submit(raw, **admission(
            now_ms=_GOLDEN_ISSUED, workspace_id=_GOLDEN_PRINCIPAL.workspace_id, key_fingerprint=fingerprint,
        ))
        self.assertEqual(admitted, direct)
        with self.assertRaisesRegex(IntakeDenied, "^stale_sequence$"):
            session.submit(raw, **admission(
                now_ms=_GOLDEN_ISSUED, workspace_id=_GOLDEN_PRINCIPAL.workspace_id, key_fingerprint=fingerprint,
            ))

    def test_retire_generation_closes_the_listener(self):
        raw, nonce = frame_for()
        challenge = challenge_for(ENDPOINT_A, FINGERPRINT_A, nonce)
        session = CounterIntakeSession(approval_for(challenge=challenge))
        listener = CounterListener(session)
        self.assertTrue(session.listener_open)
        self.assertEqual(listener.receive(raw, **admission(key_fingerprint=FINGERPRINT_A)).sequence, 1)
        listener.close()
        self.assertFalse(session.listener_open)
        with self.assertRaisesRegex(IntakeDenied, "^listener_closed$"):
            listener.receive(raw, **admission(key_fingerprint=FINGERPRINT_A))

    def test_enrollment_alone_cannot_submit(self):
        record = EnrollmentRecord(ENDPOINT_A, FINGERPRINT_A)
        self.assertFalse(hasattr(record, "submit"))
        self.assertNotIn("sidecar", json.dumps(record.lan_binding()))
        session = CounterIntakeSession(approval_for(explicit_approval=False))
        with self.assertRaisesRegex(IntakeDenied, "^unauthorized$"):
            session.submit(b"{", **admission())

    def test_policy_refusals_precede_a_malformed_frame(self):
        raw, nonce = frame_for()
        cases = []

        def refuse(code, *, approval_kwargs=None, submit_kwargs=None, mutate=None):
            cases.append((code, approval_kwargs or {}, submit_kwargs or {}, mutate))

        refuse("unauthorized", approval_kwargs={"explicit_approval": False})
        refuse("foreign_workspace", submit_kwargs={"workspace_id": OTHER_WORKSPACE})
        refuse("unapproved_address", submit_kwargs={"source_address": "192.0.2.41"})
        refuse("revoked", mutate="revoke")
        refuse("stale_generation", submit_kwargs={"generation": GENERATION + 1})
        refuse("expired_pin", approval_kwargs={"pin_expires_at_ms": NOW})
        refuse("pin_mismatch", submit_kwargs={"pin": b"0" * 32})
        refuse("wrong_key_fingerprint", submit_kwargs={"key_fingerprint": b"\x11" * 32})
        refuse("deadline_exceeded", approval_kwargs={"deadline_ms": NOW})
        expired = challenge_for(ENDPOINT_A, FINGERPRINT_A, nonce, expires=NOW)
        refuse("expired_challenge", approval_kwargs={"challenge": expired, "pin_expires_at_ms": EXPIRES, "deadline_ms": EXPIRES})

        for code, approval_kwargs, submit_kwargs, mutate in cases:
            with self.subTest(code=code):
                session = CounterIntakeSession(approval_for(**approval_kwargs))
                if mutate == "revoke":
                    session.revoke()
                with self.assertRaisesRegex(IntakeDenied, f"^{code}$"):
                    session.submit(b"{", **admission(**submit_kwargs))
        # The valid frame still verifies, so the refusals above are policy, not a bad signature.
        verify_endpoint_counter_report(
            raw, principal=PRINCIPAL, endpoint_id=ENDPOINT_A, public_key_der=PUBLIC_A,
            challenge=challenge_for(ENDPOINT_A, FINGERPRINT_A, nonce), now_ms=NOW, last_sequence=0,
        )

    def test_wrong_fingerprint_does_not_replace_the_enrolled_key(self):
        raw, nonce = frame_for()
        session = CounterIntakeSession(approval_for(challenge=challenge_for(ENDPOINT_A, FINGERPRINT_A, nonce)))
        with self.assertRaisesRegex(IntakeDenied, "^wrong_key_fingerprint$"):
            session.submit(raw, **admission(key_fingerprint=b"\x22" * 32))
        report = session.submit(raw, **admission())
        self.assertEqual(report.rx_packets, 4)

    def test_deadline_malformed_oversize_and_altered_signature(self):
        raw, nonce = frame_for()
        session = CounterIntakeSession(approval_for(
            challenge=challenge_for(ENDPOINT_A, FINGERPRINT_A, nonce), deadline_ms=NOW,
        ))
        with self.assertRaisesRegex(IntakeDenied, "^deadline_exceeded$"):
            session.submit(raw, **admission())

        session = CounterIntakeSession(approval_for(challenge=challenge_for(ENDPOINT_A, FINGERPRINT_A, nonce)))
        for bad, code in (
            (b"{", "invalid_report_json"),
            (b"\xff", "invalid_report_json"),
            (b"[]", "invalid_report_fields"),
            (b"", "invalid_report_size"),
        ):
            with self.subTest(code=code), self.assertRaisesRegex(IntakeDenied, f"^{code}$"):
                session.submit(bad, **admission())
        oversized = b"x" * (MAX_ENDPOINT_COUNTER_REPORT_BYTES + 1)
        with self.assertRaisesRegex(IntakeDenied, "^oversized_frame$"):
            session.submit(oversized, **admission())
        altered = bytearray(raw)
        altered[-3] = ord("c") if altered[-3] != ord("c") else ord("d")
        with self.assertRaisesRegex(IntakeDenied, "^signature_mismatch$"):
            session.submit(bytes(altered), **admission())
        self.assertEqual(session.submit(raw, **admission()).tx_bytes, 200)

    def test_lan_binding_omits_sidecar_material(self):
        session = CounterIntakeSession(approval_for())
        names = [field.name for field in fields(HostApproval)]
        self.assertFalse(any("sidecar" in name or "token" in name for name in names))
        rendered = json.dumps(session.lan_binding())
        self.assertNotIn("sidecar", rendered)
        self.assertNotIn("token", rendered)
        self.assertNotIn("broker", rendered)
        with self.assertRaisesRegex(IntakeDenied, "^sidecar_material$"):
            approval_for(approved_address="http://sidecar.invalid")


class CollectorTests(unittest.TestCase):
    def _deliver(self, session, collector, encode, **overrides):
        return deliver(session, collector, encode, **admission(**overrides))

    def test_measured_counts_are_signed_and_control_bytes_stay_excluded(self):
        measured = MeasuredCounts(*window(1), 4, 5, 100, 200)
        nonce = nonce_for(1, ENDPOINT_A)
        challenge = challenge_for(ENDPOINT_A, FINGERPRINT_A, nonce)
        session = CounterIntakeSession(approval_for(challenge=challenge))
        seen = []

        def encode(value):
            seen.append(value)
            raw, _ = frame_for(nonce=nonce, counts=value.four_counts(), start_ms=value.interval_start_ms, end_ms=value.interval_end_ms)
            return raw

        result = self._deliver(session, FixtureCollector(measured), encode)
        self.assertEqual(seen, [measured])
        self.assertEqual(result.error, None)
        self.assertEqual(result.transport_control_bytes, "excluded")
        self.assertEqual(TRANSPORT_CONTROL_ACCOUNTING, "excluded")
        body = json.loads(result.frame)
        self.assertEqual(set(body), _V1_FIELDS)
        self.assertEqual((body["rx_packets"], body["tx_packets"], body["rx_bytes"], body["tx_bytes"]), (4, 5, 100, 200))
        report = verify_endpoint_counter_report(
            result.frame, principal=PRINCIPAL, endpoint_id=ENDPOINT_A, public_key_der=PUBLIC_A,
            challenge=challenge, now_ms=NOW, last_sequence=0,
        )
        self.assertEqual(
            (report.rx_packets, report.tx_packets, report.rx_bytes, report.tx_bytes),
            measured.four_counts(),
        )

    def test_a_measured_zero_is_kept_and_a_denied_source_sends_nothing(self):
        measured = MeasuredCounts(*window(1), 0, 6, 10, 12)
        nonce = nonce_for(1, ENDPOINT_A)
        challenge = challenge_for(ENDPOINT_A, FINGERPRINT_A, nonce)
        session = CounterIntakeSession(approval_for(challenge=challenge))

        def encode(value):
            raw, _ = frame_for(nonce=nonce, counts=value.four_counts(), start_ms=value.interval_start_ms, end_ms=value.interval_end_ms)
            return raw

        result = self._deliver(session, FixtureCollector(measured), encode)
        self.assertEqual(json.loads(result.frame)["rx_packets"], 0)
        self.assertEqual(json.loads(result.frame)["tx_packets"], 6)

        def explode(_value):
            raise AssertionError("denied source encoded a frame")

        for denial, disclosure in (
            ("denied", "excluded"),
            ("revoked", "excluded"),
            ("missing", "excluded"),
            ("unavailable", "unavailable"),
        ):
            with self.subTest(denial=denial):
                collector = FixtureCollector(denial=denial)
                refused = self._deliver(session, collector, explode)
                self.assertIsNone(refused.frame)
                self.assertEqual(refused.error, denial)
                self.assertEqual(refused.transport_control_bytes, disclosure)
                with self.assertRaisesRegex(CounterSourceError, f"^{denial}$"):
                    collector.collect()

    def test_unauthorized_and_revoked_sessions_do_not_encode(self):
        measured = MeasuredCounts(*window(1), 4, 5, 100, 200)

        def explode(_value):
            raise AssertionError("encoder ran")

        unapproved = CounterIntakeSession(approval_for(explicit_approval=False))
        with self.assertRaisesRegex(IntakeDenied, "^unauthorized$"):
            self._deliver(unapproved, FixtureCollector(measured), explode)

        nonce = nonce_for(1, ENDPOINT_A)
        session = CounterIntakeSession(approval_for(challenge=challenge_for(ENDPOINT_A, FINGERPRINT_A, nonce)))

        class Revoking:
            def collect(self):
                session.revoke()
                return measured

        with self.assertRaisesRegex(IntakeDenied, "^revoked$"):
            self._deliver(session, Revoking(), explode)


class JournalCase(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(TemporaryDirectory(prefix="danie-counter-intake-"))
        self.database = Path(directory) / "intake.sqlite3"

    def open_journal(self, principal=PRINCIPAL):
        journal = ReceiptJournal(self.database, principal)
        self.addCleanup(journal.close)
        return journal

    def admit(self, journal, **kwargs):
        endpoint_id = kwargs.get("endpoint_id", ENDPOINT_A)
        signer = kwargs.get("signer", _SIGNER_A)
        public_key = kwargs.get("public_key", PUBLIC_A)
        fingerprint = kwargs.get("fingerprint", FINGERPRINT_A)
        sequence = kwargs.get("sequence", 1)
        counts = kwargs.get("counts", (4, 5, 100, 200))
        nonce = kwargs.get("nonce", nonce_for(sequence, endpoint_id, kwargs.get("salt", 0)))
        start_ms = kwargs.get("start_ms")
        end_ms = kwargs.get("end_ms")
        raw, nonce = frame_for(
            endpoint_id=endpoint_id, signer=signer, fingerprint=fingerprint, sequence=sequence,
            counts=counts, nonce=nonce, start_ms=start_ms, end_ms=end_ms, salt=kwargs.get("salt", 0),
        )
        challenge = challenge_for(endpoint_id, fingerprint, nonce, expires=kwargs.get("expires", EXPIRES))
        receipt = journal.accept(
            raw, endpoint_id=endpoint_id, public_key_der=public_key, challenge=challenge,
            now_ms=kwargs.get("now_ms", NOW), workspace_id=kwargs.get("workspace_id", PRINCIPAL.workspace_id),
            observed_address=kwargs.get("observed_address"),
        )
        return raw, challenge, public_key, receipt


class ReceiptJournalTests(JournalCase):
    def test_identical_bytes_return_the_same_receipt(self):
        journal = self.open_journal()
        raw, challenge, public_key, receipt = self.admit(journal, observed_address=SHARED_ADDRESS)
        again = journal.accept(
            raw, endpoint_id=ENDPOINT_A, public_key_der=public_key, challenge=challenge,
            now_ms=NOW + 1, workspace_id=PRINCIPAL.workspace_id, observed_address=SHARED_ADDRESS,
        )
        self.assertEqual(again, receipt)
        self.assertEqual(receipt.state, "committed")
        self.assertEqual(journal.evidence_count(workspace_id=PRINCIPAL.workspace_id), 1)
        stored = journal.records(ENDPOINT_A, workspace_id=PRINCIPAL.workspace_id)
        self.assertEqual(
            (stored[0].rx_packets, stored[0].tx_packets, stored[0].rx_bytes, stored[0].tx_bytes),
            (4, 5, 100, 200),
        )

    def test_conflicting_bytes_do_not_add_a_row(self):
        journal = self.open_journal()
        raw, challenge, public_key, receipt = self.admit(journal)
        padded = raw + b" "
        verify_endpoint_counter_report(
            padded, principal=PRINCIPAL, endpoint_id=ENDPOINT_A, public_key_der=public_key,
            challenge=challenge, now_ms=NOW, last_sequence=0,
        )
        with self.assertRaisesRegex(CounterJournalError, "^sequence_conflict$"):
            journal.accept(
                padded, endpoint_id=ENDPOINT_A, public_key_der=public_key, challenge=challenge,
                now_ms=NOW, workspace_id=PRINCIPAL.workspace_id,
            )
        other, other_nonce = frame_for(counts=(9, 5, 100, 200), salt=1)
        other_challenge = challenge_for(ENDPOINT_A, FINGERPRINT_A, other_nonce)
        with self.assertRaisesRegex(CounterJournalError, "^sequence_conflict$"):
            journal.accept(
                other, endpoint_id=ENDPOINT_A, public_key_der=public_key, challenge=other_challenge,
                now_ms=NOW, workspace_id=PRINCIPAL.workspace_id,
            )
        start_ms, _end_ms = window(2)
        overlap, overlap_nonce = frame_for(sequence=2, start_ms=start_ms - 500, end_ms=start_ms + 500)
        overlap_challenge = challenge_for(ENDPOINT_A, FINGERPRINT_A, overlap_nonce)
        with self.assertRaisesRegex(CounterJournalError, "^interval_conflict$"):
            journal.accept(
                overlap, endpoint_id=ENDPOINT_A, public_key_der=PUBLIC_A, challenge=overlap_challenge,
                now_ms=NOW, workspace_id=PRINCIPAL.workspace_id,
            )
        self.assertEqual(journal.evidence_count(workspace_id=PRINCIPAL.workspace_id), 1)
        retry = journal.accept(
            raw, endpoint_id=ENDPOINT_A, public_key_der=public_key, challenge=challenge,
            now_ms=NOW, workspace_id=PRINCIPAL.workspace_id,
        )
        self.assertEqual(retry, receipt)

    def test_replayed_nonce_is_rejected_and_a_fresh_nonce_continues(self):
        journal = self.open_journal()
        nonce = nonce_for(1, ENDPOINT_A)
        raw, challenge, _public_key, _receipt = self.admit(journal, nonce=nonce)
        replay, _ = frame_for(sequence=2, nonce=nonce)
        replay_challenge = challenge_for(ENDPOINT_A, FINGERPRINT_A, nonce)
        with self.assertRaisesRegex(CounterJournalError, "^replayed_nonce$"):
            journal.accept(
                replay, endpoint_id=ENDPOINT_A, public_key_der=PUBLIC_A, challenge=replay_challenge,
                now_ms=NOW, workspace_id=PRINCIPAL.workspace_id,
            )
        self.assertEqual(journal.evidence_count(workspace_id=PRINCIPAL.workspace_id), 1)
        _second, _challenge, _key, second = self.admit(journal, sequence=2, counts=(7, 1, 11, 13))
        self.assertEqual(second.sequence, 2)
        self.assertEqual(journal.evidence_count(workspace_id=PRINCIPAL.workspace_id), 2)
        self.assertEqual([row.sequence for row in journal.records(ENDPOINT_A, workspace_id=PRINCIPAL.workspace_id)], [1, 2])

    def test_retired_key_blocks_retry_and_keeps_the_row(self):
        journal = self.open_journal()
        raw, challenge, public_key, receipt = self.admit(journal)
        journal.retire_key(FINGERPRINT_A, workspace_id=PRINCIPAL.workspace_id)
        with self.assertRaisesRegex(CounterJournalError, "^retired_key$"):
            journal.accept(
                raw, endpoint_id=ENDPOINT_A, public_key_der=public_key, challenge=challenge,
                now_ms=NOW, workspace_id=PRINCIPAL.workspace_id,
            )
        with self.assertRaisesRegex(CounterJournalError, "^retired_key$"):
            self.admit(journal, sequence=2)
        self.assertEqual(journal.evidence_count(workspace_id=PRINCIPAL.workspace_id), 1)
        journal.close()
        reopened = self.open_journal()
        with self.assertRaisesRegex(CounterJournalError, "^retired_key$"):
            reopened.accept(
                raw, endpoint_id=ENDPOINT_A, public_key_der=public_key, challenge=challenge,
                now_ms=NOW, workspace_id=PRINCIPAL.workspace_id,
            )
        stored = reopened.records(ENDPOINT_A, workspace_id=PRINCIPAL.workspace_id)
        self.assertEqual(stored[0].evidence_digest, receipt.evidence_digest)
        self.assertEqual((stored[0].rx_packets, stored[0].tx_bytes), (4, 200))

    def test_unknown_and_disconnect_receipts_do_not_duplicate_rows(self):
        journal = self.open_journal()
        with self.assertRaises(InvalidEndpointCounterReport):
            journal.note_unknown(
                b"{", endpoint_id=ENDPOINT_A, public_key_der=PUBLIC_A,
                challenge=challenge_for(ENDPOINT_A, FINGERPRINT_A, nonce_for(1, ENDPOINT_A)),
                now_ms=NOW, workspace_id=PRINCIPAL.workspace_id,
            )
        self.assertEqual(journal.evidence_count(workspace_id=PRINCIPAL.workspace_id), 0)
        raw, nonce = frame_for()
        challenge = challenge_for(ENDPOINT_A, FINGERPRINT_A, nonce)
        unknown = journal.note_unknown(
            raw, endpoint_id=ENDPOINT_A, public_key_der=PUBLIC_A, challenge=challenge,
            now_ms=NOW, workspace_id=PRINCIPAL.workspace_id,
        )
        self.assertEqual(unknown.state, "unknown")
        self.assertEqual(journal.note_unknown(
            raw, endpoint_id=ENDPOINT_A, public_key_der=PUBLIC_A, challenge=challenge,
            now_ms=NOW, workspace_id=PRINCIPAL.workspace_id,
        ), unknown)
        self.assertEqual(journal.evidence_count(workspace_id=PRINCIPAL.workspace_id), 1)
        journal.close()
        reopened = self.open_journal()
        self.assertEqual(reopened.note_unknown(
            raw, endpoint_id=ENDPOINT_A, public_key_der=PUBLIC_A, challenge=challenge,
            now_ms=NOW, workspace_id=PRINCIPAL.workspace_id,
        ), unknown)
        promoted = reopened.accept(
            raw, endpoint_id=ENDPOINT_A, public_key_der=PUBLIC_A, challenge=challenge,
            now_ms=NOW, workspace_id=PRINCIPAL.workspace_id,
        )
        self.assertEqual(promoted.evidence_digest, unknown.evidence_digest)
        self.assertEqual(promoted.state, "committed")
        self.assertEqual(reopened.note_unknown(
            raw, endpoint_id=ENDPOINT_A, public_key_der=PUBLIC_A, challenge=challenge,
            now_ms=NOW, workspace_id=PRINCIPAL.workspace_id,
        ), promoted)
        self.assertEqual(reopened.evidence_count(workspace_id=PRINCIPAL.workspace_id), 1)
        first = reopened.note_disconnect(ENDPOINT_A, GENERATION, workspace_id=PRINCIPAL.workspace_id)
        second = reopened.note_disconnect(ENDPOINT_A, GENERATION, workspace_id=PRINCIPAL.workspace_id)
        self.assertEqual(first, second)
        self.assertEqual(reopened.disconnect_count(workspace_id=PRINCIPAL.workspace_id), 1)
        self.assertEqual(reopened.evidence_count(workspace_id=PRINCIPAL.workspace_id), 1)

    def test_verifier_rejection_and_expired_challenge_store_nothing_new(self):
        journal = self.open_journal()
        with self.assertRaisesRegex(InvalidEndpointCounterReport, "^invalid_report_json$"):
            journal.accept(
                b"{", endpoint_id=ENDPOINT_A, public_key_der=PUBLIC_A,
                challenge=challenge_for(ENDPOINT_A, FINGERPRINT_A, nonce_for(1, ENDPOINT_A)),
                now_ms=NOW, workspace_id=PRINCIPAL.workspace_id,
            )
        oversized = b"x" * (MAX_ENDPOINT_COUNTER_REPORT_BYTES + 1)
        with self.assertRaisesRegex(InvalidEndpointCounterReport, "^invalid_report_size$"):
            journal.accept(
                oversized, endpoint_id=ENDPOINT_A, public_key_der=PUBLIC_A,
                challenge=challenge_for(ENDPOINT_A, FINGERPRINT_A, nonce_for(1, ENDPOINT_A)),
                now_ms=NOW, workspace_id=PRINCIPAL.workspace_id,
            )
        self.assertEqual(journal.evidence_count(workspace_id=PRINCIPAL.workspace_id), 0)
        raw, challenge, public_key, receipt = self.admit(journal)
        with self.assertRaisesRegex(InvalidEndpointCounterReport, "^inactive_challenge$"):
            journal.accept(
                raw, endpoint_id=ENDPOINT_A, public_key_der=public_key, challenge=challenge,
                now_ms=EXPIRES, workspace_id=PRINCIPAL.workspace_id,
            )
        self.assertEqual(journal.evidence_count(workspace_id=PRINCIPAL.workspace_id), 1)
        self.assertEqual(journal.records(ENDPOINT_A, workspace_id=PRINCIPAL.workspace_id)[0].evidence_digest, receipt.evidence_digest)


class CoverageTests(JournalCase):
    def test_two_endpoints_sharing_an_address_stay_separate_across_reopen(self):
        journal = self.open_journal()
        raw_a, challenge_a, _key_a, receipt_a = self.admit(journal, observed_address=SHARED_ADDRESS, counts=(4, 5, 100, 200))
        _raw_b, _challenge_b, _key_b, receipt_b = self.admit(
            journal, endpoint_id=ENDPOINT_B, signer=_SIGNER_B, public_key=PUBLIC_B, fingerprint=FINGERPRINT_B,
            observed_address=SHARED_ADDRESS, counts=(8, 9, 300, 400),
        )
        self.assertEqual(
            journal.distinct_endpoints_at_address(SHARED_ADDRESS, workspace_id=PRINCIPAL.workspace_id),
            (ENDPOINT_A, ENDPOINT_B),
        )
        rows_a = journal.records(ENDPOINT_A, workspace_id=PRINCIPAL.workspace_id)
        rows_b = journal.records(ENDPOINT_B, workspace_id=PRINCIPAL.workspace_id)
        self.assertEqual((rows_a[0].rx_packets, rows_a[0].tx_bytes), (4, 200))
        self.assertEqual((rows_b[0].rx_packets, rows_b[0].tx_bytes), (8, 400))
        self.assertEqual(rows_a[0].observed_address, SHARED_ADDRESS)
        self.assertEqual(rows_b[0].observed_address, SHARED_ADDRESS)
        self.assertNotEqual(rows_a[0].endpoint_id, rows_b[0].endpoint_id)
        disconnect = journal.note_disconnect(ENDPOINT_A, GENERATION, workspace_id=PRINCIPAL.workspace_id)
        journal.close()
        reopened = self.open_journal()
        self.assertEqual(reopened.records(ENDPOINT_A, workspace_id=PRINCIPAL.workspace_id), rows_a)
        self.assertEqual(reopened.records(ENDPOINT_B, workspace_id=PRINCIPAL.workspace_id), rows_b)
        self.assertEqual(reopened.disconnects(ENDPOINT_A, workspace_id=PRINCIPAL.workspace_id), (disconnect,))
        retry = reopened.accept(
            raw_a, endpoint_id=ENDPOINT_A, public_key_der=PUBLIC_A, challenge=challenge_a,
            now_ms=NOW, workspace_id=PRINCIPAL.workspace_id, observed_address=SHARED_ADDRESS,
        )
        self.assertEqual(retry, receipt_a)
        self.assertNotEqual(retry.evidence_digest, receipt_b.evidence_digest)
        self.assertEqual(reopened.evidence_count(workspace_id=PRINCIPAL.workspace_id), 2)

    def test_missing_interval_is_a_gap_without_zero_counts(self):
        journal = self.open_journal()
        self.admit(journal, counts=(4, 5, 100, 200))
        skipped, skipped_nonce = frame_for(sequence=3, counts=(1, 1, 1, 1))
        skipped_challenge = challenge_for(ENDPOINT_A, FINGERPRINT_A, skipped_nonce)
        with self.assertRaisesRegex(CounterJournalError, "^sequence_gap$"):
            journal.accept(
                skipped, endpoint_id=ENDPOINT_A, public_key_der=PUBLIC_A, challenge=skipped_challenge,
                now_ms=NOW, workspace_id=PRINCIPAL.workspace_id,
            )
        self.assertEqual(journal.evidence_count(workspace_id=PRINCIPAL.workspace_id), 1)
        start_ms, end_ms = window(1)
        found = journal.project_interval(ENDPOINT_A, workspace_id=PRINCIPAL.workspace_id, start_ms=start_ms, end_ms=end_ms)
        self.assertIsInstance(found, CounterRecord)
        self.assertEqual((found.rx_packets, found.tx_packets, found.rx_bytes, found.tx_bytes), (4, 5, 100, 200))
        missing_start, missing_end = window(2)
        gap = journal.project_interval(
            ENDPOINT_A, workspace_id=PRINCIPAL.workspace_id, start_ms=missing_start, end_ms=missing_end,
        )
        self.assertIsInstance(gap, CoverageGap)
        self.assertEqual(gap.reason, "missing")
        self.assertFalse(any(name.endswith("packets") or name.endswith("bytes") for name in CoverageGap.__dataclass_fields__))
        empty = journal.project_interval(
            ENDPOINT_B, workspace_id=PRINCIPAL.workspace_id, start_ms=missing_start, end_ms=missing_end,
        )
        self.assertEqual(empty.reason, "no_data")
        self.assertEqual([row.sequence for row in journal.records(ENDPOINT_A, workspace_id=PRINCIPAL.workspace_id)], [1])

    def test_stale_workspace_is_rejected(self):
        journal = self.open_journal()
        raw, challenge, _public_key, _receipt = self.admit(journal)
        other = replace(PRINCIPAL, workspace_id=OTHER_WORKSPACE)
        with self.assertRaisesRegex(CounterJournalError, "^stale_workspace$"):
            ReceiptJournal(self.database, other)
        with self.assertRaisesRegex(CounterJournalError, "^stale_workspace$"):
            journal.accept(
                raw, endpoint_id=ENDPOINT_A, public_key_der=PUBLIC_A, challenge=challenge,
                now_ms=NOW, workspace_id=OTHER_WORKSPACE,
            )
        with self.assertRaisesRegex(CounterJournalError, "^stale_workspace$"):
            journal.records(ENDPOINT_A, workspace_id=OTHER_WORKSPACE)
        start_ms, end_ms = window(1)
        with self.assertRaisesRegex(CounterJournalError, "^stale_workspace$"):
            journal.project_interval(ENDPOINT_A, workspace_id=OTHER_WORKSPACE, start_ms=start_ms, end_ms=end_ms)
        self.assertEqual(journal.evidence_count(workspace_id=PRINCIPAL.workspace_id), 1)
        self.assertEqual(journal.records(ENDPOINT_A, workspace_id=PRINCIPAL.workspace_id)[0].rx_packets, 4)


class NativeJourneyTests(unittest.TestCase):
    def test_native_counter_journey_stays_blocked_without_a_second_device(self):
        self.assertEqual(NATIVE_COUNTER_JOURNEY, "BLOCKED")
        self.assertEqual(NATIVE_COUNTER_JOURNEY_REASON, "no second device")


if __name__ == "__main__":
    unittest.main()
