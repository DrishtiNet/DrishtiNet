"""
[INPUT]: Uses synthetic native v1 payloads and disposable SQLite workspaces.
[OUTPUT]: Exercises evidence bounds, canonical pairs, scope, retries and retention.
[POS]: Verifies the native payload contract and the store under a workspace lease.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

import sqlite3
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from app.local_runtime.device_observations import (
    DeviceObservationStoreError,
    list_device_observations,
    save_device_observation,
)
from app.local_runtime.workspace import open_workspace, read_workspace, write_workspace

from app.local_runtime.device_observation_contract import (
    InvalidDeviceObservation,
    validate_device_observation,
)


def _pair(ipv4="192.0.2.2", last_octet=1):
    return {"ipv4": ipv4, "link_address": [2, 0, 0, 0, 0, last_octet]}


def _payload(**fields):
    return {
        "version": 1,
        "source": "ipv4_neighbor_cache",
        "snapshot_id": "0123456789abcdef" * 2,
        "interface_index": 7,
        "acquired_at_ms": 1_700_000_000_000,
        "observed_at_ms": None,
        "truncated": False,
        "observations": [_pair()],
        **fields,
    }


class DeviceObservationContractTests(unittest.TestCase):
    def test_empty_cache_read_is_evidence_and_unavailable_is_rejected(self):
        empty = _payload(observations=[])
        self.assertEqual(validate_device_observation(empty), {
            **empty,
            "identity_confidence": "cache_only",
            "current_presence": "unknown",
            "coverage": "partial",
        })
        for unavailable in (None, {}, {"status": "unavailable"}, _payload(observations=None)):
            with self.subTest(unavailable=unavailable), self.assertRaises(InvalidDeviceObservation):
                validate_device_observation(unavailable)

    def test_pairs_are_sorted_and_only_exact_matches_are_deduplicated(self):
        first = _pair()
        same_ip = _pair(last_octet=2)
        same_link = _pair("192.0.2.10")
        payload = _payload(observations=[same_link, same_ip, first, _pair()])
        expected = validate_device_observation(payload)
        self.assertEqual(expected["observations"], [first, same_ip, same_link])
        self.assertEqual(len(payload["observations"]), 4)
        self.assertEqual(
            validate_device_observation(_payload(observations=[first, same_ip, same_link])), expected,
        )

    def test_truncation_preserves_partial_coverage_at_the_native_limit(self):
        pairs = [_pair(last_octet=octet) for octet in range(256)]
        complete_read = validate_device_observation(_payload(observations=pairs))
        truncated_read = validate_device_observation(_payload(observations=pairs, truncated=True))
        self.assertEqual(truncated_read, {**complete_read, "truncated": True, "coverage": "truncated"})
        self.assertEqual(truncated_read["observations"], pairs)
        self.assertEqual(truncated_read["current_presence"], "unknown")

    def test_size_limit_applies_before_deduplication(self):
        for observations in ([_pair()] * 257, (), "", {}):
            with self.subTest(array_type=type(observations)), self.assertRaises(InvalidDeviceObservation):
                validate_device_observation(_payload(observations=observations))

    def test_time_and_interface_bounds_are_inclusive(self):
        for interface_index, acquired_at_ms in ((1, 0), (65535, 2**53 - 1)):
            with self.subTest(interface_index=interface_index, acquired_at_ms=acquired_at_ms):
                evidence = validate_device_observation(_payload(
                    interface_index=interface_index, acquired_at_ms=acquired_at_ms,
                ))
                self.assertEqual(evidence["interface_index"], interface_index)
                self.assertEqual(evidence["acquired_at_ms"], acquired_at_ms)
                self.assertIsNone(evidence["observed_at_ms"])

    def test_metadata_requires_exact_types_and_bounds(self):
        invalid_values = {
            "version": (True, 1.0, "1", 2),
            "snapshot_id": ("a" * 31, "a" * 33, "A" * 32, "g" * 32, "a" * 32 + "\n", 1),
            "interface_index": (0, 65536, True, 1.0, "1"),
            "acquired_at_ms": (-1, 2**53, True, 1.0, "1700000000000", None),
            "observed_at_ms": (0, False, "unknown"),
            "truncated": (None, 0, 1, "true"),
        }
        for field, values in invalid_values.items():
            for value in values:
                with self.subTest(field=field, value=value), self.assertRaises(InvalidDeviceObservation):
                    validate_device_observation(_payload(**{field: value}))

    def test_rejects_noncanonical_and_excluded_ipv4_addresses(self):
        for address in (
            "0.0.0.0", "127.0.0.1", "127.255.255.254", "224.0.0.1", "239.255.255.255",
            "255.255.255.255", "192.000.2.2", "192.0.2.2\n", "192.0.2.256", "192.0.2",
            "::ffff:192.0.2.2", 3221225986,
        ):
            with self.subTest(address=address), self.assertRaises(InvalidDeviceObservation):
                validate_device_observation(_payload(observations=[_pair(address)]))

    def test_link_local_and_last_octet_255_pass_address_checks(self):
        pairs = [_pair("169.254.0.1"), _pair("192.0.2.255")]
        self.assertEqual(validate_device_observation(_payload(observations=pairs))["observations"], pairs)

    def test_rejects_invalid_link_addresses(self):
        for address in (
            [0] * 6, [255] * 6, [1, 0, 0, 0, 0, 1], [2] * 5, [2] * 7,
            [2, 0, 0, 0, 0, -1], [2, 0, 0, 0, 0, 256], [2, 0, 0, 0, 0, True],
            [2, 0, 0, 0, 0, 1.0], (2, 0, 0, 0, 0, 1), "02:00:00:00:00:01",
        ):
            with self.subTest(address=address), self.assertRaises(InvalidDeviceObservation):
                validate_device_observation(_payload(observations=[{**_pair(), "link_address": address}]))

    def test_rejects_other_sources(self):
        for source in ("ipv6_neighbor_cache", "direct_observation", "imported_asset", "enrolled_endpoint", None):
            with self.subTest(source=source), self.assertRaises(InvalidDeviceObservation):
                validate_device_observation(_payload(source=source))

    def test_requires_exact_snapshot_and_pair_fields(self):
        for field in _payload():
            incomplete = _payload()
            del incomplete[field]
            with self.subTest(missing=field), self.assertRaises(InvalidDeviceObservation):
                validate_device_observation(incomplete)
        for field in ("workspace_id", "organization_id", "saved_at_ms", "observation_count", "current_presence"):
            with self.subTest(extra=field), self.assertRaises(InvalidDeviceObservation):
                validate_device_observation(_payload(**{field: 1}))
        for pair in (None, {"ipv4": "192.0.2.2"}, {**_pair(), "interface_index": 8}):
            with self.subTest(pair=pair), self.assertRaises(InvalidDeviceObservation):
                validate_device_observation(_payload(observations=[pair]))


class DeviceObservationStorageTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(TemporaryDirectory(prefix="drishtinet-neighbors-"))
        root = Path(directory).resolve()
        root.chmod(0o700)
        self.root = root
        self.database = root / "workspace" / "state.sqlite3"
        self.organization = self.enterContext(open_workspace(root)).principal.organization_id

    def save(self, payload=None, *, when=100):
        with write_workspace(self.database) as connection:
            return save_device_observation(connection, self.organization, payload or _payload(), saved_at_ms=when)

    def history(self):
        with read_workspace(self.database) as connection:
            return list_device_observations(connection, self.organization)

    def test_retry_reopen_and_conflicting_link_identities(self):
        payload = _payload(observations=[_pair(last_octet=4), _pair(), _pair()], truncated=True)
        receipt = self.save(payload)
        self.assertEqual(self.save(_payload(observations=[_pair(), _pair(last_octet=4)], truncated=True), when=200), receipt)
        with self.assertRaisesRegex(DeviceObservationStoreError, "snapshot_conflict"):
            self.save()
        self.assertEqual(self.history(), [{**validate_device_observation(payload), "saved_at_ms": 100}])

    def test_mismatched_scope_does_not_read_or_write(self):
        with write_workspace(self.database) as connection:
            with self.assertRaisesRegex(DeviceObservationStoreError, "invalid_scope"):
                save_device_observation(connection, "other-workspace", _payload(), saved_at_ms=100)
            self.assertFalse(connection.in_transaction)
            with self.assertRaisesRegex(DeviceObservationStoreError, "invalid_scope"):
                list_device_observations(connection, "other-workspace")
        self.assertEqual(self.history(), [])

    def test_retention_uses_save_order_when_the_clock_moves_back(self):
        for index in range(33):
            self.save(_payload(snapshot_id=f"{index:032x}", observations=[]), when=100 - index)
        records = self.history()
        self.assertEqual([record["snapshot_id"] for record in records], [f"{index:032x}" for index in range(32, 0, -1)])
        self.assertEqual(records[0]["observations"], [])

    def test_corrupt_content_fails_with_no_partial_history(self):
        self.save()
        with write_workspace(self.database) as connection:
            connection.execute("UPDATE main.device_observations SET snapshot_json = '{}'")
        with self.assertRaisesRegex(DeviceObservationStoreError, "corrupt_snapshot"):
            self.history()

    def test_storage_pressure_does_not_commit_or_evict_evidence(self):
        receipt = self.save()
        payload = _payload(snapshot_id="2" * 32, observations=[_pair(last_octet=index) for index in range(256)])
        with write_workspace(self.database) as connection:
            pages, = connection.execute("PRAGMA page_count").fetchone()
            connection.execute(f"PRAGMA max_page_count = {pages}")
            with self.assertRaises(sqlite3.OperationalError) as blocked:
                save_device_observation(connection, self.organization, payload, saved_at_ms=200)
            self.assertEqual(blocked.exception.sqlite_errorcode, sqlite3.SQLITE_FULL)
        self.assertEqual([row["snapshot_id"] for row in self.history()], [receipt["snapshot_id"]])
