"""
[INPUT]: Uses staged flow CSV fixtures and the desktop import validation limits.
[OUTPUT]: Checks aggregate summaries, validation failures, and cancellation.
[POS]: Exercises flow CSV review directly through the desktop import module.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

import asyncio
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from starlette.requests import Request

from app.core.errors import DomainError
from app.local_runtime.desktop_import import preview_flow_csv
from app.local_runtime.desktop_import_routes import create_import_router
from ml_engine.forecast_contract import CSV_ROW_LIMIT_ERROR, MAX_FORECAST_CSV_ROWS

_HEADER = "src_ip,dst_ip,src_port,dst_port,protocol,total_bytes\n"
_ENDPOINTS = "192.0.2.10,198.51.100.2,52120,443"
_ROW = f"{_ENDPOINTS},6,120\n"


class FlowCsvReviewTest(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(TemporaryDirectory())
        self.staged_csv = Path(directory) / "capture.csv"

    def test_native_rows_produce_ordered_protocol_counts(self):
        rows = "".join(f"{_ENDPOINTS},{protocol},120\n" for protocol in ("", 47, 58, 1, 17, 6, "6.0"))
        self.staged_csv.write_text(_HEADER + rows, encoding="utf-8")

        self.assertEqual(preview_flow_csv(self.staged_csv, cancelled=lambda: False), {
            "format": "flow_csv",
            "row_count": 7,
            "protocols": [
                {"name": "TCP", "flow_count": 2},
                {"name": "UDP", "flow_count": 1},
                {"name": "ICMP", "flow_count": 1},
                {"name": "ICMPv6", "flow_count": 1},
                {"name": "Other", "flow_count": 1},
                {"name": "Unknown", "flow_count": 1},
            ],
        })

    def test_absent_protocol_column_counts_as_unknown(self):
        self.staged_csv.write_text("src_ip,dst_ip,total_bytes\n192.0.2.10,198.51.100.2,120\n", encoding="utf-8")

        self.assertEqual(preview_flow_csv(self.staged_csv, cancelled=lambda: False), {
            "format": "flow_csv",
            "row_count": 1,
            "protocols": [{"name": "Unknown", "flow_count": 1}],
        })

    def test_quoted_multiline_field_is_one_record(self):
        self.staged_csv.write_text(
            f'{_HEADER.rstrip()},note\n"192.0.2.10",198.51.100.2,52120,443,"17",120,"quoted,\nfield"\n\n'
            f'{_ENDPOINTS},17,80,"a ""quoted"" value"\n',
            encoding="utf-8",
        )

        self.assertEqual(preview_flow_csv(self.staged_csv, cancelled=lambda: False), {
            "format": "flow_csv",
            "row_count": 2,
            "protocols": [{"name": "UDP", "flow_count": 2}],
        })

    def test_malformed_and_oversized_records_raise_invalid_capture(self):
        note_line = "a" * (64 * 1024)
        cases = {
            "header only": _HEADER,
            "unterminated quote": _HEADER + _ROW + '"unterminated\n',
            "nonfinite protocol": _HEADER + f"{_ENDPOINTS},nan,120\n",
            "short row": _HEADER + f"{_ENDPOINTS},6\n",
            "oversized multiline record": f'{_HEADER.rstrip()},note\n{_ENDPOINTS},6,120,"{note_line}\n{note_line}"\n',
        }
        for label, content in cases.items():
            with self.subTest(label=label):
                self.staged_csv.write_text(content, encoding="utf-8")
                with self.assertRaises(DomainError) as failure:
                    preview_flow_csv(self.staged_csv, cancelled=lambda: False)
                self.assertEqual((failure.exception.code, failure.exception.status), ("invalid_capture", 400))

    def test_row_limit_uses_import_error(self):
        self.staged_csv.write_text(_HEADER + _ROW * (MAX_FORECAST_CSV_ROWS + 1), encoding="utf-8")

        with self.assertRaises(DomainError) as failure:
            preview_flow_csv(self.staged_csv, cancelled=lambda: False)
        self.assertEqual(failure.exception.message, CSV_ROW_LIMIT_ERROR)

    def test_cancellation_before_reading_skips_the_path(self):
        self.assertIsNone(preview_flow_csv(self.staged_csv, cancelled=lambda: True))

    def test_cancellation_between_records_discards_partial_summary(self):
        self.staged_csv.write_text(_HEADER + _ROW + '"unterminated\n', encoding="utf-8")
        cancellation = iter((False, False, True))

        self.assertIsNone(preview_flow_csv(self.staged_csv, cancelled=lambda: next(cancellation)))


class FlowCsvDisconnectTest(unittest.IsolatedAsyncioTestCase):
    async def test_disconnect_signals_worker_and_removes_stage(self):
        stage_root = Path(self.enterContext(TemporaryDirectory()))
        body = (_HEADER + _ROW).encode()
        started = asyncio.Event()
        loop = asyncio.get_running_loop()
        stage_paths = []

        def preview(path, *, cancelled):
            stage_paths.append(path)
            self.assertEqual(path.read_bytes(), body)
            loop.call_soon_threadsafe(started.set)
            deadline = time.monotonic() + 1
            while not cancelled() and time.monotonic() < deadline:
                time.sleep(0.001)
            self.assertTrue(cancelled())

        def forecast(*args):
            self.fail("preview dispatched forecasting")

        router = create_import_router(forecast, preview)
        endpoint = next(route.endpoint for route in router.routes if route.path.endswith("/preview-csv"))
        sent = False

        async def receive():
            nonlocal sent
            if not sent:
                sent = True
                return {"type": "http.request", "body": body, "more_body": False}
            await asyncio.wait_for(started.wait(), timeout=2)
            return {"type": "http.disconnect"}

        state = SimpleNamespace(workspace=object(), workspace_database=stage_root / "workspace.sqlite3")
        scope = {"type": "http", "app": SimpleNamespace(state=state), "headers": [
            (b"content-type", b"text/csv"), (b"content-length", str(len(body)).encode()),
        ]}
        result = await endpoint(Request(scope, receive))
        self.assertEqual(result.status_code, 408)
        self.assertEqual(len(stage_paths), 1)
        self.assertFalse(stage_paths[0].parent.exists())
