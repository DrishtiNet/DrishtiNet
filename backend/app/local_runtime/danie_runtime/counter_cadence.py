"""
[INPUT]: Broker UTC/monotonic readings, a measured endpoint-to-broker clock bound and signed counter intervals.
[OUTPUT]: Versioned prospective target selection and conservative interval matching.
[POS]: Defines the prospective counter timing contract independently of the legacy temporal model.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from dataclasses import dataclass
from time import monotonic_ns, time_ns

from ..danie_evidence.schema import MAX_TIMESTAMP_MS

CADENCE_VERSION = "danie-counter-cadence-v1"
CADENCE_MS = 2_000
BOUNDARY_TOLERANCE_MS = 250
MAX_OFFSET_WIDTH_MS = 100
MAX_CLOCK_DIVERGENCE_MS = 50
TARGET_ARRIVAL_GRACE_MS = 4_000


@dataclass(frozen=True, slots=True)
class BrokerClock:
    utc_ms: int
    monotonic_ns: int

    @classmethod
    def read(cls) -> "BrokerClock":
        return cls(time_ns() // 1_000_000, monotonic_ns())

    def consistent_with(self, later: "BrokerClock") -> bool:
        elapsed_ns = later.monotonic_ns - self.monotonic_ns
        elapsed_utc_ms = later.utc_ms - self.utc_ms
        return (
            0 <= self.utc_ms <= later.utc_ms <= MAX_TIMESTAMP_MS
            and elapsed_ns >= 0
            and abs(elapsed_utc_ms * 1_000_000 - elapsed_ns) <= MAX_CLOCK_DIVERGENCE_MS * 1_000_000
        )


@dataclass(frozen=True, slots=True)
class EndpointClockBound:
    """Offset interval in milliseconds, added to endpoint UTC to obtain broker UTC.

    The caller derives the bound and its validity from authenticated clock
    observations in the same source session, with drift and rounding included.
    """

    lower_ms: int
    upper_ms: int
    valid_from_ms: int
    valid_through_ms: int

    def __post_init__(self) -> None:
        values = (self.lower_ms, self.upper_ms, self.valid_from_ms, self.valid_through_ms)
        if (
            any(type(value) is not int for value in values)
            or not 0 <= self.upper_ms - self.lower_ms <= MAX_OFFSET_WIDTH_MS
            or not 0 <= self.valid_from_ms <= self.valid_through_ms <= MAX_TIMESTAMP_MS
        ):
            raise ValueError("invalid_counter_clock_bound")

    def covers(self, start_ms: int, end_ms: int) -> bool:
        return (
            0 <= start_ms < end_ms <= MAX_TIMESTAMP_MS
            and self.valid_from_ms <= start_ms + self.lower_ms
            and end_ms + self.upper_ms <= self.valid_through_ms
        )


@dataclass(frozen=True, slots=True)
class CounterTarget:
    start_ms: int
    end_ms: int
    expires_at_ms: int

    def matches(self, start_ms: int, end_ms: int, clock: EndpointClockBound) -> bool:
        if not clock.covers(start_ms, end_ms):
            return False
        return all(
            nominal - BOUNDARY_TOLERANCE_MS <= observed + clock.lower_ms
            and observed + clock.upper_ms <= nominal + BOUNDARY_TOLERANCE_MS
            for nominal, observed in ((self.start_ms, start_ms), (self.end_ms, end_ms))
        )


def next_counter_target(issue_cutoff_ms: int) -> CounterTarget:
    """Skip the issuance slot and its immediate successor on the broker's UTC grid."""
    if type(issue_cutoff_ms) is not int or not 0 <= issue_cutoff_ms <= MAX_TIMESTAMP_MS:
        raise ValueError("invalid_counter_cutoff")
    start_ms = (issue_cutoff_ms // CADENCE_MS + 2) * CADENCE_MS
    end_ms = start_ms + CADENCE_MS
    expires_at_ms = end_ms + TARGET_ARRIVAL_GRACE_MS
    if expires_at_ms > MAX_TIMESTAMP_MS:
        raise ValueError("invalid_counter_cutoff")
    return CounterTarget(start_ms, end_ms, expires_at_ms)
