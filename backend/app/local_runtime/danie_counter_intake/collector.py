"""
[INPUT]: Takes a counter collector, an encoder, and an already constructed intake session.
[OUTPUT]: Returns one signed frame, or a typed source error and no frame.
[POS]: Reads four measured counts only after the session gate allows collection.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol

from .authorization import CounterIntakeSession

_MAX_I64 = (1 << 63) - 1
_MAX_TIMESTAMP_MS = (1 << 53) - 1
_SOURCE_DENIALS = frozenset({"denied", "revoked", "missing", "unavailable"})

# Control-channel bytes are excluded from the four measured counts.
# When the source cannot separate them, disclosure is "unavailable" and no frame is sent.
TRANSPORT_CONTROL_ACCOUNTING = "excluded"


class CounterSourceError(Exception):
    """The counter source refused to measure. Callers must not invent zeros."""

    def __init__(self, code: str) -> None:
        if code not in _SOURCE_DENIALS:
            raise ValueError("unknown source denial")
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class MeasuredCounts:
    """Four interface counters for one half-open interval. Control bytes are not here."""

    interval_start_ms: int
    interval_end_ms: int
    rx_packets: int
    tx_packets: int
    rx_bytes: int
    tx_bytes: int

    def __post_init__(self) -> None:
        values = (
            (self.interval_start_ms, _MAX_TIMESTAMP_MS),
            (self.interval_end_ms, _MAX_TIMESTAMP_MS),
            (self.rx_packets, _MAX_I64),
            (self.tx_packets, _MAX_I64),
            (self.rx_bytes, _MAX_I64),
            (self.tx_bytes, _MAX_I64),
        )
        for value, upper in values:
            if type(value) is not int or not 0 <= value <= upper:
                raise ValueError("invalid measured counter")
        if self.interval_start_ms >= self.interval_end_ms:
            raise ValueError("invalid measured interval")

    def four_counts(self) -> tuple[int, int, int, int]:
        return (self.rx_packets, self.tx_packets, self.rx_bytes, self.tx_bytes)


class CounterCollector(Protocol):
    def collect(self) -> MeasuredCounts:
        """Return one measured interval, or raise CounterSourceError."""


class FixtureCollector:
    """Fixture source. A denial raises; it does not return a zero interval."""

    def __init__(self, measurement: MeasuredCounts | None = None, *, denial: str | None = None) -> None:
        if (measurement is None) == (denial is None):
            raise ValueError("provide either a measurement or a denial")
        if denial is not None and denial not in _SOURCE_DENIALS:
            raise ValueError("unknown source denial")
        if measurement is not None and type(measurement) is not MeasuredCounts:
            raise ValueError("invalid measured counter")
        self._measurement = measurement
        self._denial = denial

    def collect(self) -> MeasuredCounts:
        if self._denial is not None:
            raise CounterSourceError(self._denial)
        if self._measurement is None:
            raise CounterSourceError("missing")
        return self._measurement


@dataclass(frozen=True, slots=True)
class SendResult:
    frame: bytes | None
    error: str | None
    transport_control_bytes: str

    def __post_init__(self) -> None:
        if self.transport_control_bytes not in {"excluded", "unavailable"}:
            raise ValueError("transport control bytes must be disclosed as excluded or unavailable")
        if self.error is None:
            if type(self.frame) is not bytes or not self.frame:
                raise ValueError("measured send requires a frame")
        elif self.frame is not None:
            raise ValueError("a refused source has no frame")


def deliver(
    session: CounterIntakeSession,
    collector: CounterCollector,
    encode: Callable[[MeasuredCounts], bytes],
    *,
    now_ms: int,
    generation: int,
    workspace_id: str,
    pin: bytes,
    key_fingerprint: bytes,
    source_address: str,
) -> SendResult:
    """Collect only after admission, and encode only if the source returned counts.

    Admission is checked again after collection so a revoke during the read sends nothing.
    """
    admission = {
        "now_ms": now_ms,
        "generation": generation,
        "workspace_id": workspace_id,
        "pin": pin,
        "key_fingerprint": key_fingerprint,
        "source_address": source_address,
    }
    session.check_admission(**admission)
    try:
        measured = collector.collect()
    except CounterSourceError as exc:
        disclosure = "unavailable" if exc.code == "unavailable" else TRANSPORT_CONTROL_ACCOUNTING
        return SendResult(frame=None, error=exc.code, transport_control_bytes=disclosure)
    session.check_admission(**admission)
    frame = encode(measured)
    session.submit(frame, **admission)
    return SendResult(frame=frame, error=None, transport_control_bytes=TRANSPORT_CONTROL_ACCOUNTING)
