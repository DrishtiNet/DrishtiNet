"""
[INPUT]: Uses a broker-staged flow CSV, the leased workspace, and the bundled CPU checkpoint.
[OUTPUT]: Provides preview_flow_csv, import_forecast, and sanitized DomainError failures.
[POS]: Shares bounded flow CSV validation between read-only summaries and persisted forecasts.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
import csv
import json
import re
import sqlite3
from collections.abc import Callable, Iterator
from datetime import datetime, timezone
from ipaddress import ip_address
from math import isfinite
from pathlib import Path
from stat import S_ISREG
from typing import TextIO
from uuid import uuid4

from app.core.errors import DomainError
from app.schemas.forecast import ForecastPrediction, ForecastResponse
from ml_engine.forecast_contract import CSV_ROW_LIMIT_ERROR, FORECAST_INPUT_ERRORS, MAX_FORECAST_CSV_ROWS
from ml_engine.production_forecast import forecast_local

from .forecast_topology import has_workspace_topology
from .storage_quota import StorageQuotaError
from .workspace import read_workspace, write_workspace

_MAX_BYTES = 100 * 1024 * 1024
_MAX_RECORD_CHARS = 128 * 1024
_SOURCE_COLUMNS = ("src", "src_ip", "Source IP", "source_ip")
_DESTINATION_COLUMNS = ("dst", "dst_ip", "Destination IP", "destination_ip")
_FLOW_MEASUREMENTS = {
    "duration", "flow_duration", "Flow Duration", "bytes", "total_bytes",
    "total_fwd_bytes", "Total Fwd Bytes", "total_bwd_bytes", "Total Backward Bytes",
    "packets", "total_packets", "total_fwd_packets", "Total Fwd Packets",
    "total_bwd_packets", "Total Backward Packets", "syn_ratio", "ack_ratio",
    "flag_syn_count", "SYN Flag Count", "flag_ack_count", "ACK Flag Count",
    "flag_fin_count", "FIN Flag Count", "flag_rst_count", "RST Flag Count",
    "flag_psh_count", "PSH Flag Count", "port_scan_score", "mean_ttl",
    "mean_tcp_window", "tcp_window", "payload_entropy", "fwd_iat_std", "flow_iat_std",
}
_OTHER_NUMERIC_COLUMNS = {"src_port", "dst_port", "protocol", "flow_bytes_per_sec", "flow_packets_per_sec"}
_HOSTNAME_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII | re.IGNORECASE)
_PROTOCOL_NAMES: dict[float, str] = {6: "TCP", 17: "UDP", 1: "ICMP", 58: "ICMPv6"}


class _CaptureCancelled(Exception):
    pass


def _invalid_capture(message: str = "Capture must contain valid UTF-8 flow CSV data") -> DomainError:
    return DomainError(message, code="invalid_capture", status=400)


def _forecast_unavailable() -> DomainError:
    return DomainError("Local forecast is unavailable", code="forecast_unavailable", status=503)


def _csv_rows(capture: TextIO) -> Iterator[list[str]]:
    remaining = _MAX_RECORD_CHARS

    def lines() -> Iterator[str]:
        nonlocal remaining
        while line := capture.readline(remaining + 1):
            remaining -= len(line)
            if remaining < 0:
                raise csv.Error("Flow CSV record is too long")
            yield line

    for row in csv.reader(lines(), strict=True):
        remaining = _MAX_RECORD_CHARS
        yield row


def _valid_host(value: str) -> bool:
    value = value.strip()
    if len(value) > 253 or value.lower() in ("", "none", "null"):
        return False
    try:
        ip_address(value)
    except ValueError:
        hostname = value.removesuffix(".")
        return not hostname.replace(".", "").isdecimal() and all(
            _HOSTNAME_LABEL.fullmatch(label) for label in hostname.split(".")
        )
    return True


def _validated_rows(
    staged_csv: Path, *, cancelled: Callable[[], bool] | None = None
) -> Iterator[float | None]:
    if cancelled is not None and cancelled():
        raise _CaptureCancelled

    try:
        info = staged_csv.stat()
        if not S_ISREG(info.st_mode) or not info.st_size:
            raise _invalid_capture()
        if info.st_size > _MAX_BYTES:
            raise DomainError("Capture exceeds 100 MiB", code="capture_too_large", status=413)

        with staged_csv.open(encoding="utf-8", newline="") as capture:
            rows = _csv_rows(capture)
            header = next(rows, [])
            if not all(header) or len(header) != len(set(header)) or any("\0" in value for value in header):
                raise _invalid_capture()

            columns = {name: index for index, name in enumerate(header)}
            source = [columns[name] for name in _SOURCE_COLUMNS if name in columns]
            destination = [columns[name] for name in _DESTINATION_COLUMNS if name in columns]
            measurements = [columns[name] for name in _FLOW_MEASUREMENTS if name in columns]
            other_numeric = [columns[name] for name in _OTHER_NUMERIC_COLUMNS if name in columns]
            protocol_column = columns.get("protocol")
            if not (source and destination and measurements):
                raise _invalid_capture()

            numeric = measurements + other_numeric
            count = 0
            while True:
                if cancelled is not None and cancelled():
                    raise _CaptureCancelled
                row = next(rows, None)
                if row is None:
                    break
                if not row:
                    continue
                count += 1
                if count > MAX_FORECAST_CSV_ROWS:
                    raise _invalid_capture(CSV_ROW_LIMIT_ERROR)
                if len(row) != len(header) or any("\0" in value for value in row):
                    raise _invalid_capture()
                if not all(_valid_host(next((row[index] for index in positions if row[index]), ""))
                           for positions in (source, destination)):
                    raise _invalid_capture()
                if not any(row[index] for index in measurements):
                    raise _invalid_capture()
                protocol = None
                for index in numeric:
                    if row[index]:
                        value = float(row[index])
                        if not isfinite(value) or value < 0:
                            raise _invalid_capture()
                        if index == protocol_column:
                            protocol = value
                yield protocol

            if not count:
                raise _invalid_capture()
    except (OSError, ValueError, csv.Error):
        raise _invalid_capture() from None


def _validate_capture(staged_csv: Path) -> None:
    for _ in _validated_rows(staged_csv):
        pass


def preview_flow_csv(staged_csv: Path, *, cancelled: Callable[[], bool]) -> dict | None:
    """Summarize a private broker-staged capture in one pass."""
    counts = dict.fromkeys((*_PROTOCOL_NAMES.values(), "Other", "Unknown"), 0)
    row_count = 0
    try:
        for protocol in _validated_rows(staged_csv, cancelled=cancelled):
            name = "Unknown" if protocol is None else _PROTOCOL_NAMES.get(protocol, "Other")
            counts[name] += 1
            row_count += 1
    except _CaptureCancelled:
        return None

    return {
        "format": "flow_csv",
        "row_count": row_count,
        "protocols": [
            {"name": name, "flow_count": count} for name, count in counts.items() if count
        ],
    }


def _predict(staged_csv: Path, database: Path, org_id: str) -> ForecastPrediction:
    try:
        with read_workspace(database) as connection:
            topology_available = has_workspace_topology(connection, org_id)
        result = forecast_local(csv_path=staged_csv, topology_available=topology_available)
    except Exception:
        raise _forecast_unavailable() from None

    if isinstance(result, dict) and result.get("error") in FORECAST_INPUT_ERRORS:
        raise _invalid_capture()
    try:
        return ForecastPrediction.model_validate(result, strict=True)
    except ValueError:
        raise _forecast_unavailable() from None


def _save_forecast(database: Path, org_id: str, forecast: dict) -> None:
    created_at = datetime.now(timezone.utc).replace(tzinfo=None).isoformat(sep=" ", timespec="microseconds")
    try:
        with write_workspace(database) as connection, connection:
            connection.execute("BEGIN IMMEDIATE")
            inserted = connection.execute(
                """
                INSERT INTO main.forecast_jobs (
                    id, org_id, scenario, status, risk_score, risk_level, predicted_tactic,
                    recommended_action, result_json, created_at
                )
                SELECT ?, organization_id, ?, ?, ?, ?, ?, ?, ?, ?
                FROM main.workspace_meta
                WHERE singleton = 1 AND organization_id = ?
                """,
                (
                    forecast["job_id"], "imported_capture", forecast["status"], forecast["risk_score"],
                    forecast["risk_level"], forecast["predicted_tactic"], forecast["recommended_action"],
                    json.dumps(forecast, allow_nan=False), created_at, org_id,
                ),
            )
            if inserted.rowcount != 1:
                raise sqlite3.IntegrityError("Workspace organization does not match")
    except (sqlite3.Error, OSError, ValueError, StorageQuotaError):
        raise DomainError("Local forecast could not be saved", code="forecast_storage_failed", status=500) from None


def import_forecast(staged_csv: Path, database: Path, org_id: str) -> dict:
    """Forecast a private staged capture and return the persisted result."""
    _validate_capture(staged_csv)
    prediction = _predict(staged_csv, database, org_id)

    forecast = ForecastResponse(**prediction.model_dump(), job_id=uuid4().hex).model_dump(mode="json")
    _save_forecast(database, org_id, forecast)
    return {"source": "imported_capture", "forecast": forecast}
