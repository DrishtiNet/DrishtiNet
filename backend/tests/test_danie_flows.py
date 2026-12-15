"""
[INPUT]: Uses the danie-flow-v1 codec, fixture source, disposable SQLite intake, and feature profile.
[OUTPUT]: Checks the shared golden frame and the DN-F01 through DN-F04 admission rules.
[POS]: Package tests for endpoint flow metadata. Native BPF qualification is not claimed.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import hashlib
import inspect
import sqlite3
import tempfile
import unittest
from dataclasses import fields, replace
from pathlib import Path

from app.local_runtime.danie_flows import (
    COVERAGE_COMPLETE,
    COVERAGE_PARTIAL,
    COVERAGE_UNAVAILABLE,
    DIRECTION_INBOUND,
    DIRECTION_OUTBOUND,
    ETHER_IPV4,
    ETHER_IPV6,
    FEATURE_ORDER,
    MAX_FRAME,
    PROTO_TCP,
    PROTO_UDP,
    REASON_KERNEL_LOSS,
    REASON_TRUNCATED,
    REASON_TUPLE_OVERFLOW,
    REASON_UNSUPPORTED,
    SOURCE_COUNTER,
    SOURCE_FLOW,
    AdmitContext,
    CounterInterval,
    FixtureFrame,
    FlowAddr,
    FlowEnvelope,
    FlowIntake,
    FlowRejection,
    FlowSourceAdapter,
    FlowTuple,
    address_from_text,
    bpf_qualification,
    contract_preimage,
    decode,
    encode,
    frame_sha256,
    isolate_sources,
    layout_frame,
    profile_window,
    replay,
)

GOLDEN = (
    "000000c0444e464c0101010010000000000040008000000000000001"
    "100000000000400080000000000000020c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c"
    "00000000000000010000000000000002000000000000000100000007010001"
    "00000000000003e8000000000000177004c000020104040206cf0801bb"
    "0000000000000001000000000000008000000000000005dc00000000000005dc"
    "c0000201c633640114991705911208676599397c4a04254c31f2e9fa45a268467da66acf88f099ce"
)
CONTRACT_HASH = "13efef5c3bdd7cfdadaeeb9ebd16b70f14bbf115870b835e21ff5844098f362a"


class DanieFlowTests(unittest.TestCase):
    def setUp(self):
        self.hmac_key = bytes(range(32))
        self.key_id = bytes.fromhex("0c" * 16)
        self.workspace = bytes.fromhex("10000000000040008000000000000001")
        self.endpoint = bytes.fromhex("10000000000040008000000000000002")
        self.context = AdmitContext(self.workspace, 2, ((self.key_id, self.hmac_key),))
        self.local = address_from_text("192.0.2.1")
        self.remote = address_from_text("198.51.100.1")

    def test_golden_tuple_matches_rust_vector(self):
        frame = encode(self.envelope(), self.hmac_key)
        self.assertEqual(frame.hex(), GOLDEN)
        decoded = decode(frame, self.context)
        item = decoded.envelope.tuples[0]
        self.assertEqual((item.direction, item.protocol, item.destination_port, item.packet_count, item.observed_bytes), (DIRECTION_OUTBOUND, PROTO_TCP, 443, 1, 128))
        names = [field.name for field in fields(FlowTuple)]
        self.assertIn("observed_bytes", names)
        self.assertFalse(any("payload" in name for name in names))
        self.assertEqual(hashlib.sha256(contract_preimage()).hexdigest(), CONTRACT_HASH)
        self.assertEqual(len(FEATURE_ORDER), 10)

    def test_rejects_malformed_and_oversized_frames(self):
        frame = encode(self.envelope(), self.hmac_key)
        self.assert_code(lambda: decode(b"", self.context), "malformed")
        self.assert_code(lambda: decode(b"DNFL", self.context), "malformed")
        self.assert_code(lambda: decode(frame + b"payload", self.context), "malformed")
        mutated = bytearray(frame)
        mutated[8] = 2
        self.assert_code(lambda: decode(bytes(mutated), self.context), "malformed")
        self.assert_code(lambda: decode(b"\x00" * (MAX_FRAME + 1), self.context), "oversized")
        patched = bytearray(frame)
        patched[89:91] = (257).to_bytes(2, "big")
        self.assert_code(lambda: decode(bytes(patched), self.context), "oversized")

    def test_rejects_duplicate_stale_coverage_family_workspace_time_and_key(self):
        frame = encode(self.envelope(), self.hmac_key)
        item = self.envelope().tuples[0]
        duplicated = self.envelope(tuples=(item, item))
        self.assert_code(lambda: encode(duplicated, self.hmac_key), "duplicate_tuple")
        signed = layout_frame(duplicated, self.hmac_key)
        self.assert_code(lambda: decode(signed, self.context), "duplicate_tuple")
        stale = AdmitContext(self.workspace, 9, self.context.keys)
        self.assert_code(lambda: decode(frame, stale), "stale_generation")
        self.assert_code(lambda: decode(layout_frame(self.envelope(coverage=9), self.hmac_key), self.context), "invalid_coverage")
        self.assert_code(
            lambda: decode(layout_frame(self.envelope(reasons=REASON_KERNEL_LOSS), self.hmac_key), self.context),
            "invalid_coverage",
        )
        mismatch = replace(item, destination=address_from_text("2001:db8::2"))
        signed = layout_frame(self.envelope(tuples=(mismatch,)), self.hmac_key)
        self.assert_code(lambda: decode(signed, self.context), "address_family_mismatch")
        foreign = AdmitContext(bytes.fromhex("100000000000400080000000000000ff"), 2, self.context.keys)
        self.assert_code(lambda: decode(frame, foreign), "foreign_workspace")
        self.assert_code(lambda: decode(layout_frame(self.envelope(end_ms=1000), self.hmac_key), self.context), "bad_time_order")
        outside = replace(item, first_ms=999, last_ms=999)
        self.assert_code(
            lambda: decode(layout_frame(self.envelope(tuples=(outside,)), self.hmac_key), self.context),
            "bad_time_order",
        )
        zero_key = self.envelope(key_id=bytes(16))
        self.assert_code(lambda: decode(layout_frame(zero_key, self.hmac_key), self.context), "bad_key_id")
        unknown = AdmitContext(self.workspace, 2, ((bytes.fromhex("11" * 16), self.hmac_key),))
        self.assert_code(lambda: decode(frame, unknown), "bad_key_id")
        tampered = bytearray(frame)
        tampered[-1] ^= 0xFF
        self.assert_code(lambda: decode(bytes(tampered), self.context), "bad_mac")

    def test_loss_and_truncation_are_partial_and_abstain_diversity(self):
        loss = self.adapter().ingest((self.tcp_frame(),), source_drops=True)
        self.assertEqual(loss.envelope.coverage, COVERAGE_PARTIAL)
        self.assertTrue(loss.envelope.reasons & REASON_KERNEL_LOSS)
        profile, _ = profile_window(loss.envelope, set())
        self.assertTrue(profile.diversity_abstained)
        self.assertEqual(profile.admitted_tuple_count, 1)
        self.assertIsNone(profile.unique_remote_endpoints)
        self.assertEqual(profile.status, "abstain_diversity")
        truncated = self.adapter().ingest((self.tcp_frame(truncated=True),), source_drops=False)
        self.assertEqual(truncated.envelope.coverage, COVERAGE_PARTIAL)
        self.assertTrue(truncated.envelope.reasons & REASON_TRUNCATED)
        profile, prior = profile_window(truncated.envelope, set())
        self.assertTrue(profile.diversity_abstained)
        self.assertEqual(prior, set())

    def test_source_directions_families_ignores_non_ip_and_stops(self):
        local = self.local
        remote = self.remote
        result = self.adapter().ingest(
            (
                self.tcp_frame(),
                self.packet(remote, 443, local, 53000, PROTO_UDP, ether_type=ETHER_IPV4),
            )
        )
        directions = {(item.direction, item.protocol) for item in result.envelope.tuples}
        self.assertEqual(directions, {(DIRECTION_OUTBOUND, PROTO_TCP), (DIRECTION_INBOUND, PROTO_UDP)})
        v6_local = address_from_text("2001:db8::1")
        v6_remote = address_from_text("2001:db8::2")
        v6 = self.adapter(local_addresses=(v6_local,))
        inbound = v6.ingest((self.packet(v6_remote, 443, v6_local, 40000, PROTO_TCP, ether_type=ETHER_IPV6),))
        self.assertEqual(inbound.envelope.tuples[0].direction, DIRECTION_INBOUND)
        bait = FlowAddr(4, bytes((10, 1, 1, 1)))
        other = FlowAddr(4, bytes((10, 2, 2, 2)))
        ignored = self.adapter().ingest(
            (
                FixtureFrame(1500, 0x0806, False, False, bait, 9, other, 9, PROTO_TCP, 64),
            )
        )
        self.assertEqual(ignored.envelope.tuples, ())
        self.assertEqual(ignored.ignored_unsupported, 1)
        self.assertTrue(ignored.envelope.reasons & REASON_UNSUPPORTED)
        incomplete = self.adapter().ingest(
            (FixtureFrame(1500, ETHER_IPV4, True, False, bait, 9, other, 9, PROTO_TCP, 64),)
        )
        self.assertEqual(incomplete.envelope.tuples, ())
        self.assertTrue(incomplete.envelope.reasons & REASON_TRUNCATED)
        self.assertEqual(incomplete.envelope.coverage, COVERAGE_PARTIAL)
        adapter = self.adapter()
        adapter.retire()
        stopped = adapter.ingest((self.tcp_frame(),))
        self.assertEqual(stopped.state, "retired")
        self.assertIsNone(stopped.frame)
        self.assertEqual(stopped.frames_examined, 0)
        denied = self.adapter(native_flow_permission=False, counter_permission=True)
        withheld = denied.ingest((self.tcp_frame(),))
        self.assertEqual((withheld.state, withheld.capture_mode, withheld.frames_examined, withheld.frame), ("counter_only", "none", 0, None))
        absent = self.adapter(native_flow_permission=False, counter_permission=False)
        unavailable = absent.ingest((self.tcp_frame(),))
        self.assertEqual(unavailable.state, "unavailable")
        self.assertEqual(bpf_qualification(), "BLOCKED")
        self.assertEqual(unavailable.bpf_qualification, "BLOCKED")
        self.assertNotIn("promiscuous", inspect.signature(FlowSourceAdapter.__init__).parameters)
        self.assertFalse(hasattr(FlowSourceAdapter, "install_bpf"))
        self.assertIn(unavailable.capture_mode, {"none", "narrow_metadata"})

    def test_sqlite_roundtrip_retry_conflict_ack_overflow_revocation_and_partial(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "flows.sqlite"
            store = self.store(path)
            first = self.stored_frame(sequence=1)
            second = self.stored_frame(sequence=1, observed_bytes=64)
            opened = store.submit(first)
            self.assertEqual(opened.status, "pending")
            retried = store.submit(first)
            self.assertEqual((retried.status, retried.frame_digest, store.pending_count()), (opened.status, opened.frame_digest, 1))
            self.assert_code(lambda: store.submit(second), "conflict")
            self.assertEqual(store.get(1).frame, first)
            self.assertEqual(store.get(1).status, "pending")
            self.assertIsNone(store.get(1).available_at_ms)
            self.assert_code(lambda: store.acknowledge(1, b"\x00" * 32, available_at_ms=50), "conflict")
            self.assertEqual(store.get(1).status, "pending")
            receipt = store.acknowledge(1, frame_sha256(first), available_at_ms=80)
            self.assertEqual(receipt.status, "committed")
            again = store.acknowledge(1, frame_sha256(first), available_at_ms=90)
            self.assertEqual((again.status, store.get(1).available_at_ms), ("committed", 80))
            store.close()
            reopened = self.store(path)
            stored = reopened.get(1)
            self.assertEqual((stored.status, stored.frame, stored.coverage), ("committed", first, COVERAGE_COMPLETE))
            self.assertEqual(decode(stored.frame, self.context).envelope.tuples[0].observed_bytes, 128)
            reopened.close()

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "queue.sqlite"
            store = self.store(path)
            for sequence in range(1, 5):
                store.submit(self.stored_frame(sequence=sequence, port=sequence))
            self.assert_code(lambda: store.submit(self.stored_frame(sequence=5, port=5)), "queue_overflow")
            try:
                store.submit(self.stored_frame(sequence=5, port=5))
            except FlowRejection as exc:
                self.assertEqual(exc.code, "queue_overflow")
                self.assertEqual(exc.loss, 2)
            self.assertEqual(store.overflow_count(), 2)
            self.assertIsNone(store.get(5))
            self.assertEqual(store.submit(self.stored_frame(sequence=1, port=1)).status, "pending")
            partial = self.stored_frame(sequence=9, reasons=REASON_TRUNCATED, port=9)
            store.acknowledge(1, frame_sha256(self.stored_frame(sequence=1, port=1)), available_at_ms=10)
            accepted = store.submit(partial)
            self.assertEqual(accepted.coverage, COVERAGE_PARTIAL)
            self.assertEqual(store.get(9).coverage, COVERAGE_PARTIAL)
            self.assertEqual(decode(store.get(9).frame, self.context).envelope.reasons & REASON_TRUNCATED, REASON_TRUNCATED)
            foreign = encode(self.envelope(workspace_id=bytes.fromhex("22" * 16), sequence=11), self.hmac_key)
            self.assert_code(lambda: store.submit(foreign), "foreign_workspace")
            store.revoke()
            self.assertEqual(store.get(1).status, "committed")
            self.assertEqual(store.get(2).status, "retired")
            self.assert_code(lambda: store.submit(self.stored_frame(sequence=10, port=10)), "revoked")
            self.assert_code(lambda: store.acknowledge(2, frame_sha256(self.stored_frame(sequence=2, port=2)), available_at_ms=11), "revoked")
            self.assertIsNone(store.get(10))
            store.close()
            columns = sqlite3.connect(path).execute("PRAGMA table_info(flow_frame)").fetchall()
            self.assertNotIn("payload", [column[1] for column in columns])
            tables = {row[0] for row in sqlite3.connect(path).execute("SELECT name FROM sqlite_master WHERE type='table'")}
            self.assertIn("flow_frame", tables)
            self.assertNotIn("flow_command", tables)

        public = {name for name in dir(FlowIntake) if not name.startswith("_")}
        self.assertTrue({"execute", "exec", "command", "upload_payload", "raw_sql"}.isdisjoint(public))
        with tempfile.TemporaryDirectory() as tmp:
            store = self.store(Path(tmp) / "reject.sqlite")
            self.assert_code(lambda: store.submit(bytes.fromhex(GOLDEN) + b"payload"), "malformed")
            self.assertEqual(store.pending_count(), 0)
            store.close()

    def test_profile_counts_admitted_tuples_and_keeps_sources_separate(self):
        mixed = self.adapter().ingest(
            (
                self.tcp_frame(),
                FixtureFrame(1500, 0x0806, False, False, FlowAddr(4, bytes((10, 1, 1, 1))), 9, FlowAddr(4, bytes((10, 2, 2, 2))), 9, PROTO_TCP, 40),
            )
        )
        profile, prior = profile_window(mixed.envelope, set())
        self.assertEqual(profile.admitted_tuple_count, 1)
        self.assertEqual(len(mixed.envelope.tuples), 1)
        self.assertIsNone(profile.tcp_tuples)
        self.assertEqual(prior, set())
        ports = tuple(
            self.packet(self.local, 40000, self.remote, port, PROTO_UDP, ETHER_IPV4) for port in range(1, 258)
        )
        capped = self.adapter().ingest(ports)
        self.assertEqual(len(capped.envelope.tuples), 256)
        self.assertTrue(capped.envelope.reasons & REASON_TUPLE_OVERFLOW)
        capped_profile, _ = profile_window(capped.envelope, set())
        self.assertTrue(capped_profile.diversity_abstained)
        self.assertEqual(capped_profile.admitted_tuple_count, 256)
        self.assertIsNone(capped_profile.unique_remote_endpoints)
        empty = self.adapter().ingest(())
        self.assertEqual(empty.envelope.coverage, COVERAGE_COMPLETE)
        zeros, _ = profile_window(empty.envelope, set())
        self.assertFalse(zeros.diversity_abstained)
        self.assertEqual((zeros.admitted_tuple_count, zeros.unique_remote_endpoints, zeros.new_remote_endpoints), (0, 0, 0))
        unavailable = encode(self.envelope(coverage=COVERAGE_UNAVAILABLE, tuples=(), reasons=0), self.hmac_key)
        hidden, _ = profile_window(decode(unavailable, self.context).envelope, set())
        self.assertEqual(hidden.status, "unavailable")
        self.assertIsNone(hidden.admitted_packets)
        first = decode(encode(self.envelope(sequence=1), self.hmac_key), self.context)
        second_remote = address_from_text("198.51.100.2")
        second_item = replace(self.envelope().tuples[0], destination=second_remote, destination_port=80)
        second = decode(encode(self.envelope(sequence=2, tuples=(second_item,)), self.hmac_key), self.context)
        forward = replay([first, second])
        backward = replay([second, first])
        duplicated = replay([first, second, first])
        self.assertEqual(forward, backward)
        self.assertEqual(forward, duplicated)
        self.assertEqual(forward[1].new_remote_endpoints, 1)
        counter = CounterInterval(SOURCE_COUNTER, 5, 50)
        records = isolate_sources(counter, forward[0])
        self.assertEqual(tuple(record.source_id for record in records), (SOURCE_COUNTER, SOURCE_FLOW))
        self.assertEqual(records[0].packet_count, 5)
        self.assertEqual(records[1].packet_count, 1)
        self.assertFalse(hasattr(records, "total"))
        self.assertNotEqual(records[0].packet_count, records[0].packet_count + records[1].packet_count)

    def envelope(self, **overrides):
        item = FlowTuple(self.local, 53000, self.remote, 443, PROTO_TCP, DIRECTION_OUTBOUND, 1, 128, 1500, 1500)
        base = FlowEnvelope(
            self.workspace,
            self.endpoint,
            self.key_id,
            1,
            2,
            1,
            7,
            (self.local,),
            1000,
            6000,
            COVERAGE_COMPLETE,
            0,
            (item,),
        )
        return replace(base, **overrides)

    def stored_frame(self, *, sequence, observed_bytes=128, port=443, reasons=0):
        coverage = COVERAGE_PARTIAL if reasons else COVERAGE_COMPLETE
        item = replace(self.envelope().tuples[0], observed_bytes=observed_bytes, destination_port=port)
        return encode(self.envelope(sequence=sequence, tuples=(item,), coverage=coverage, reasons=reasons), self.hmac_key)

    def store(self, path):
        return FlowIntake(
            path,
            workspace_id=self.workspace,
            endpoint_id=self.endpoint,
            engine_generation=2,
            keys=((self.key_id, self.hmac_key),),
        )

    def adapter(self, **overrides):
        values = {
            "native_flow_permission": True,
            "counter_permission": False,
            "workspace_id": self.workspace,
            "endpoint_id": self.endpoint,
            "key_id": self.key_id,
            "hmac_key": self.hmac_key,
            "policy_revision": 1,
            "engine_generation": 2,
            "sequence": 1,
            "interface_index": 7,
            "local_addresses": (self.local,),
            "start_ms": 1000,
            "end_ms": 6000,
        }
        values.update(overrides)
        return FlowSourceAdapter(**values)

    def tcp_frame(self, **overrides):
        return self.packet(self.local, 53000, self.remote, 443, PROTO_TCP, ether_type=ETHER_IPV4, **overrides)

    def packet(self, source, source_port, destination, destination_port, protocol, ether_type, truncated=False, headers_complete=True):
        return FixtureFrame(1500, ether_type, truncated, headers_complete, source, source_port, destination, destination_port, protocol, 64)

    def assert_code(self, func, code):
        with self.assertRaises(FlowRejection) as caught:
            func()
        self.assertEqual(caught.exception.code, code)


if __name__ == "__main__":
    unittest.main()
