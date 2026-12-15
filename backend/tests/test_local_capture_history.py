"""
[INPUT]: Uses the capture history DDL and disposable SQLite workspace identity fixtures.
[OUTPUT]: Verifies aggregate persistence, workspace scope, keyset paging, validation, and rollback.
[POS]: Exercises the SQLite store before sidecar and native integration.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

import sqlite3
import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from uuid import UUID

from app.local_runtime import schema_v2
from app.local_runtime.capture_history import (
    CAPTURE_HISTORY_PAGE_SIZE,
    CAPTURE_HISTORY_SCHEMA_V5,
    InvalidCaptureHistoryPage,
    InvalidCaptureSummary,
    insert_capture_summary,
    read_capture_history_page,
)

_ORGANIZATION = "workspace-org"
_FOREIGN_ORGANIZATION = "foreign-org"
_IMPORTED_MS = 1_767_225_600_000
_MODULE = "app.local_runtime.capture_history"


def _summary(**changes):
    summary = {
        "source": "imported_pcap",
        "format": "pcap",
        "packet_count": 2,
        "captured_bytes": 80,
        "original_bytes": 100,
        "truncated_packets": 1,
        "first_timestamp_ms": 1000,
        "last_timestamp_ms": 2000,
        "protocols": [{"name": "TCP", "packet_count": 1}, {"name": "UDP", "packet_count": 1}],
    }
    return {**summary, **changes}


class CaptureHistoryTests(unittest.TestCase):
    def setUp(self):
        root = self.enterContext(TemporaryDirectory())
        self.database = Path(root) / "workspace.sqlite3"
        self.connection = self.enterContext(closing(sqlite3.connect(self.database, isolation_level=None)))
        self.connection.execute("PRAGMA foreign_keys = ON")
        self.connection.execute("PRAGMA trusted_schema = OFF")
        self.connection.execute("CREATE TABLE organizations (id TEXT PRIMARY KEY)")
        for statement in (*schema_v2.STATEMENTS, *CAPTURE_HISTORY_SCHEMA_V5):
            self.connection.execute(statement)
        self.connection.executemany(
            "INSERT INTO organizations VALUES (?)", [(_ORGANIZATION,), (_FOREIGN_ORGANIZATION,)]
        )
        self.connection.execute(
            "INSERT INTO workspace_meta VALUES (1, 'installation', 'workspace', ?)", (_ORGANIZATION,)
        )

    def test_retry_does_not_duplicate_or_replace_a_committed_preview(self):
        record_id = "a" * 32
        first = insert_capture_summary(self.connection, _ORGANIZATION, _summary(), record_id=record_id)
        self.assertEqual(first, insert_capture_summary(self.connection, _ORGANIZATION, _summary(), record_id=record_id))
        with self.assertRaises(InvalidCaptureSummary):
            insert_capture_summary(
                self.connection, _ORGANIZATION, _summary(original_bytes=101), record_id=record_id,
            )
        self.assertEqual(read_capture_history_page(self.connection, _ORGANIZATION)["records"], [first])

    def test_reopened_history_contains_only_aggregates(self):
        classic = _summary()
        pcapng = _summary(format="pcapng", first_timestamp_ms=1 << 63, last_timestamp_ms=(1 << 64) - 1)
        empty = _summary(
            format="pcapng", packet_count=0, captured_bytes=0, original_bytes=0,
            truncated_packets=0, first_timestamp_ms=None, last_timestamp_ms=None, protocols=[],
        )
        summaries = (classic, pcapng, empty)
        timestamps_ns = [(_IMPORTED_MS + offset) * 1_000_000 for offset in range(len(summaries))]
        with patch(f"{_MODULE}.time_ns", side_effect=timestamps_ns):
            records = [insert_capture_summary(self.connection, _ORGANIZATION, summary) for summary in summaries]

        for offset, (record, summary) in enumerate(zip(records, summaries)):
            aggregate = {key: value for key, value in summary.items() if key != "source"}
            self.assertRegex(record["record_id"], r"^[0-9a-f]{32}$")
            self.assertEqual(record, {
                **aggregate, "record_id": record["record_id"], "imported_at_ms": _IMPORTED_MS + offset,
            })

        with closing(sqlite3.connect(self.database.as_uri() + "?mode=ro", uri=True)) as reader:
            reader.row_factory = sqlite3.Row
            reader.execute("BEGIN")
            self.assertEqual(read_capture_history_page(reader, _ORGANIZATION), {
                "records": records[::-1], "next_cursor": None,
            })
            columns = {row["name"] for row in reader.execute("PRAGMA table_info(capture_history)")}
            self.assertEqual(columns, {*records[0], "organization_id"})

    def test_scope_filters_records_and_cursor_anchors(self):
        record = insert_capture_summary(self.connection, _ORGANIZATION, _summary())
        self.assertEqual(read_capture_history_page(self.connection, _FOREIGN_ORGANIZATION), {
            "records": [], "next_cursor": None,
        })
        with self.assertRaises(InvalidCaptureHistoryPage):
            read_capture_history_page(self.connection, _FOREIGN_ORGANIZATION, after=record["record_id"])

    def test_pages_are_bounded_and_ordered_by_import_time_then_id(self):
        count = CAPTURE_HISTORY_PAGE_SIZE + 2
        # The first import has the newest clock reading and the smallest record ID.
        times = [(_IMPORTED_MS + 1) * 1_000_000, *([_IMPORTED_MS * 1_000_000] * (count - 1))]
        ids = [UUID(int=index + 1) for index in range(count)]
        with patch(f"{_MODULE}.time_ns", side_effect=times), patch(f"{_MODULE}.uuid4", side_effect=ids):
            records = [insert_capture_summary(self.connection, _ORGANIZATION, _summary()) for _ in ids]
        ordered = [records[0], *reversed(records[1:])]

        page = read_capture_history_page(self.connection, _ORGANIZATION)
        self.assertEqual(page["records"], ordered[:CAPTURE_HISTORY_PAGE_SIZE])
        self.assertEqual(page["next_cursor"], page["records"][-1]["record_id"])
        page = read_capture_history_page(self.connection, _ORGANIZATION, after=page["next_cursor"], limit=1)
        self.assertEqual(page["records"], ordered[-2:-1])
        self.assertEqual(page["next_cursor"], ordered[-2]["record_id"])
        page = read_capture_history_page(self.connection, _ORGANIZATION, after=page["next_cursor"], limit=1)
        self.assertEqual(page, {"records": ordered[-1:], "next_cursor": None})

    def test_rejects_invalid_limits_and_cursors(self):
        for limit in (0, CAPTURE_HISTORY_PAGE_SIZE + 1, True, "1"):
            with self.subTest(limit=limit), self.assertRaises(InvalidCaptureHistoryPage):
                read_capture_history_page(self.connection, _ORGANIZATION, limit=limit)
        for cursor in ("", "invalid", "f" * 32, True):
            with self.subTest(cursor=cursor), self.assertRaises(InvalidCaptureHistoryPage):
                read_capture_history_page(self.connection, _ORGANIZATION, after=cursor)

    def test_rejects_malformed_or_inconsistent_summaries(self):
        missing_field = _summary()
        del missing_field["protocols"]
        invalid = (
            None,
            missing_field,
            _summary(format="csv"),
            _summary(source="unknown"),
            _summary(path="/private/capture.pcap"),
            _summary(packet_count=True),
            _summary(packet_count=250_001),
            _summary(captured_bytes=32 * 1024 * 1024 + 1),
            _summary(original_bytes=79),
            _summary(original_bytes=2 << 32),
            _summary(truncated_packets=0),
            _summary(truncated_packets=3),
            _summary(original_bytes=81, truncated_packets=2),
            _summary(last_timestamp_ms=None),
            _summary(last_timestamp_ms=999),
            _summary(first_timestamp_ms=-1),
            _summary(last_timestamp_ms=1 << 63),
            _summary(format="pcapng", last_timestamp_ms=1 << 64),
            _summary(packet_count=0, captured_bytes=0, original_bytes=0, truncated_packets=0, protocols=[]),
            _summary(protocols=[]),
            _summary(protocols=[{"name": "TCP", "packet_count": 2, "address": "192.0.2.1"}]),
            _summary(protocols=[{"name": "SCTP", "packet_count": 2}]),
            _summary(protocols=[{"name": "TCP", "packet_count": 1}] * 2),
            _summary(protocols=[{"name": "TCP", "packet_count": False}, {"name": "UDP", "packet_count": 2}]),
        )
        for summary in invalid:
            with self.subTest(summary=summary), self.assertRaises(InvalidCaptureSummary):
                insert_capture_summary(self.connection, _ORGANIZATION, summary)
        self.assertEqual(read_capture_history_page(self.connection, _ORGANIZATION), {"records": [], "next_cursor": None})

    def test_failed_insertion_rolls_back_the_workspace_writer(self):
        with self.assertRaises(sqlite3.IntegrityError):
            insert_capture_summary(self.connection, _FOREIGN_ORGANIZATION, _summary())
        self.assertFalse(self.connection.in_transaction)
        self.assertEqual(self.connection.execute("SELECT COUNT(*) FROM capture_history").fetchone(), (0,))

        record = insert_capture_summary(self.connection, _ORGANIZATION, _summary())
        self.assertEqual(read_capture_history_page(self.connection, _ORGANIZATION)["records"], [record])
