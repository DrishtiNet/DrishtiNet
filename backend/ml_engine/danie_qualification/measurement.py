"""Check the shape of a measurement record without publishing a benchmark.

[INPUT]: A caller-supplied mapping with hardware, duration, counts, coverage, and limitations.
[OUTPUT]: Acceptance of the schema, or MeasurementError. No throughput number is stored.
[POS]: DN-Q03 fixture schema. A throughput claim without a measured count is rejected.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import math
from collections.abc import Mapping

_REQUIRED = ("hardware", "duration", "counts", "coverage", "limitations")
_OPTIONAL = frozenset({"throughput_per_second"})
_MAX_TEXT = 400
_MAX_LIMITATIONS = 32


class MeasurementError(ValueError):
    """A measurement-record contract failure. The message is a stable code."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


def _text(value: object, code: str) -> None:
    if type(value) is not str or not value.strip() or len(value) > _MAX_TEXT:
        raise MeasurementError(code)


def _finite_number(value: object, code: str) -> None:
    if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
        raise MeasurementError(code)


def _hardware(value: object) -> None:
    if type(value) is not dict or set(value) != {"description"}:
        raise MeasurementError("invalid_hardware")
    _text(value["description"], "invalid_hardware")


def _duration(value: object) -> None:
    if type(value) is not dict or set(value) != {"seconds", "measured"}:
        raise MeasurementError("invalid_duration")
    measured = value["measured"]
    seconds = value["seconds"]
    if type(measured) is not bool:
        raise MeasurementError("invalid_duration")
    if not measured:
        if seconds is not None:
            raise MeasurementError("invalid_duration")
        return
    _finite_number(seconds, "invalid_duration")


def _counts(value: object) -> int | None:
    if type(value) is not dict or set(value) != {"measured"}:
        raise MeasurementError("invalid_counts")
    measured = value["measured"]
    if measured is None:
        return None
    if type(measured) is not int or measured < 0:
        raise MeasurementError("invalid_counts")
    return measured


def _coverage(value: object) -> None:
    if type(value) is not dict or set(value) != {"note"}:
        raise MeasurementError("invalid_coverage")
    _text(value["note"], "invalid_coverage")


def _limitations(value: object) -> None:
    if type(value) is not list or not 1 <= len(value) <= _MAX_LIMITATIONS:
        raise MeasurementError("invalid_limitations")
    for item in value:
        _text(item, "invalid_limitations")


def validate_measurement_record(record: Mapping[str, object]) -> dict[str, object]:
    """Accept a schema-shaped record. Reject throughput claimed without a measured count.

    The returned mapping does not copy hardware figures, durations, or throughput.
    """
    if type(record) is not dict:
        raise MeasurementError("invalid_measurement")
    keys = set(record)
    if not set(_REQUIRED) <= keys:
        missing = next(field for field in _REQUIRED if field not in record)
        raise MeasurementError("missing_" + missing)
    if keys - set(_REQUIRED) - _OPTIONAL:
        raise MeasurementError("unexpected_field")
    _hardware(record["hardware"])
    _duration(record["duration"])
    measured = _counts(record["counts"])
    _coverage(record["coverage"])
    _limitations(record["limitations"])
    if "throughput_per_second" in record and record["throughput_per_second"] is not None:
        _finite_number(record["throughput_per_second"], "invalid_throughput")
        if type(measured) is not int:
            raise MeasurementError("throughput_without_measured_count")
    return {"accepted": True, "benchmark_published": False}
