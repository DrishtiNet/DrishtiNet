"""
[INPUT]: Reads the N01 contract, synthetic examples and schema-22 counter and flow codecs.
[OUTPUT]: Checks rule coverage, rejection effects, v1 frames and SQLite sequence limits.
[POS]: Links the proposed endpoint design to existing readers without starting a collector.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
import json
import re
import unittest
from copy import deepcopy
from pathlib import Path
from uuid import UUID

from app.local_runtime import danie_flows as flow
from app.local_runtime import endpoint_counter_contract as counter


DOCS = Path(__file__).resolve().parents[2] / "docs" / "danie"
FIXTURES = json.loads((DOCS / "DANIE_15_1_NANO_FIXTURES.json").read_text())


def frame_fields(name, given):
    fields = deepcopy(FIXTURES["inputs"][name])
    if "local_count" in given:
        fields["local_addresses"] = [f"192.0.2.{i + 1}" for i in range(given["local_count"])]
    if given.get("ipv6_max"):
        fields["local_addresses"] = [f"2001:db8::{i:x}" for i in range(1, 65)]
        fields["tuples"][0].update(source="2001:db8::1", destination="2001:db8:1::1")
    if "tuple_count" in given or given.get("ipv6_max"):
        fields["tuples"] = [
            dict(fields["tuples"][0], source_port=40000 + i)
            for i in range(given.get("tuple_count", 256))
        ]
    for path, value in given.items():
        if not path.startswith(name + "."):
            continue
        parent = fields
        *parts, key = path.split(".")[1:]
        for part in parts:
            parent = parent[int(part) if isinstance(parent, list) else part]
        if value is None:
            del parent[key]
        else:
            parent[key] = int(value["decimal"]) if isinstance(value, dict) and "decimal" in value else value
    return fields


def counter_bytes(given):
    fields = frame_fields("counter", given)
    signature = fields["signature"]
    pair = "AB" if signature["encoding"] == "uppercase_hex" else "ab"
    fields["signature"] = pair * signature["decoded_bytes"]
    raw = json.dumps(fields, separators=(",", ":"))
    if key := given.get("duplicate_field"):
        raw = raw[:-1] + f',"{key}":{fields[key]}}}'
    return raw.encode()


def flow_bytes(given):
    fields = frame_fields("flow", given)
    magic = fields.pop("magic").encode()
    version, source = fields.pop("version"), fields.pop("source_kind")
    fields.pop("tag")
    for key in ("workspace_id", "endpoint_id", "key_id"):
        fields[key] = UUID(fields[key]).bytes
    fields["local_addresses"] = tuple(map(flow.address_from_text, fields["local_addresses"]))
    for item in fields["tuples"]:
        for key in ("source", "destination"):
            item[key] = flow.address_from_text(item[key])
    fields["tuples"] = tuple(flow.FlowTuple(**item) for item in fields["tuples"])
    envelope = flow.FlowEnvelope(**fields)
    binding = FIXTURES["modes"]["enterprise"]["binding"]
    secret = bytes(range(32))
    context = flow.AdmitContext(
        UUID(binding["workspace_id"]).bytes, binding["generation"],
        ((UUID(binding["key_id"]).bytes, secret),),
    )
    # Preserve deliberately noncanonical ordering. The normal encoder sorts it.
    raw = flow.layout_frame(envelope, secret)
    raw = raw[:4] + magic + bytes([version, source]) + raw[10:]
    return raw, context


class NanoContractTests(unittest.TestCase):
    def test_contract_coverage_and_rejection_effects(self):
        contract = (DOCS / FIXTURES["contract"]).read_text()
        rules = set(re.findall(r"`(N01-[A-Z]+)`", contract))
        decisions = {rule: set() for rule in rules}
        seen = set()
        for case in FIXTURES["cases"]:
            with self.subTest(case=case["id"]):
                self.assertNotIn(case["id"], seen)
                seen.add(case["id"])
                scenario = FIXTURES["scenarios"][case["scenario"]]
                mode = FIXTURES["modes"][scenario["mode"]]
                grants = case["given"].get("state.grants", scenario.get("state.grants", []))
                self.assertLessEqual(set(grants), mode["grants"].keys())
                name = case["given"].get("input", scenario.get("input"))
                if name:
                    self.assertIn(name, FIXTURES["inputs"])
                expected = case["expected"]
                self.assertTrue(expected["reason"])
                decisions[case["rule"]].add(expected["decision"])
                if expected["decision"] == "reject":
                    effects = FIXTURES["decision_defaults"]["reject"] | expected.get("effects", {})
                    for field in ("unauthorized_reads", "publications", "new_records", "receipts",
                                  "event_advance", "control_advance", "control_applied"):
                        self.assertEqual(effects[field], 0)
        self.assertTrue(rules)
        for rule in rules:
            self.assertEqual(decisions[rule], {"accept", "reject"}, rule)

    def test_size_only_cases(self):
        caps = {"counter_size": counter.MAX_ENDPOINT_COUNTER_REPORT_BYTES,
                "flow_size": flow.MAX_FRAME, "control_size": 1024}
        for case in FIXTURES["cases"]:
            given = case["given"]
            if given.get("operation") in caps:
                size = given["actual_bytes"]
                fits = 0 < size <= caps[given["operation"]] and size == given["declared_bytes"]
                self.assertEqual(fits, case["expected"]["decision"] == "accept", case["id"])

    def test_v1_frame_shapes(self):
        endpoint = FIXTURES["modes"]["enterprise"]["binding"]["endpoint_id"]
        for case in FIXTURES["cases"]:
            given = case["given"]
            operation = given.get("operation", FIXTURES["scenarios"][case["scenario"]]["operation"])
            if operation not in ("counter_shape", "flow_shape"):
                continue
            with self.subTest(case=case["id"]):
                expected = case["expected"]
                try:
                    if operation == "counter_shape":
                        counter._parse_report(counter_bytes(given), endpoint)
                    else:
                        raw, context = flow_bytes(given)
                        flow.decode(raw, context)
                        if "frame_bytes" in expected.get("effects", {}):
                            self.assertEqual(len(raw), expected["effects"]["frame_bytes"])
                except (counter.InvalidEndpointCounterReport, flow.FlowRejection) as error:
                    self.assertEqual(expected["decision"], "reject", str(error))
                    self.assertNotEqual(str(error), "bad_mac")
                else:
                    self.assertEqual(expected["decision"], "accept")

    def test_flow_sequence_storage_boundary(self):
        cases = {case["id"]: case for case in FIXTURES["cases"]}
        for name, decision in (("last-flow-sequence", "accept"), ("flow-sequence-overflow", "reject")):
            with self.subTest(case=name):
                case = cases[name]
                self.assertEqual(case["expected"]["decision"], decision)
                raw, context = flow_bytes(case["given"])
                event = flow.decode(raw, context).envelope
                self.assertEqual(event.sequence, int(case["given"]["state.last_event"]["decimal"]) + 1)
                store = flow.FlowIntake(
                    ":memory:", workspace_id=context.workspace_id, endpoint_id=event.endpoint_id,
                    engine_generation=context.engine_generation, keys=context.keys,
                )
                self.addCleanup(store.close)
                if decision == "reject":
                    with self.assertRaisesRegex(flow.FlowRejection, "malformed"):
                        store.submit(raw)
                else:
                    receipt = store.submit(raw)
                    self.assertEqual(receipt.sequence, 2**63 - 1)
                    committed = store.acknowledge(
                        receipt.sequence, receipt.frame_digest, available_at_ms=FIXTURES["common"]["now_ms"],
                    )
                    self.assertEqual(committed.status, "committed")
