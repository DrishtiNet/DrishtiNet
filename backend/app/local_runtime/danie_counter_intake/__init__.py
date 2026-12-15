"""
[INPUT]: Imports the counter intake gate, collector, receipt journal, and in-process loopback.
[OUTPUT]: Exports those APIs, the golden v1 transcript, and the blocked native-journey status.
[POS]: Package entry for post-enrollment counter intake.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

from pathlib import Path

from .authorization import (
    CounterIntakeSession,
    CounterListener,
    EnrollmentRecord,
    HostApproval,
    IntakeDenied,
)
from .collector import (
    TRANSPORT_CONTROL_ACCOUNTING,
    CounterSourceError,
    FixtureCollector,
    MeasuredCounts,
    SendResult,
    deliver,
)
from .journal import (
    CounterJournalError,
    CounterRecord,
    CoverageGap,
    DisconnectReceipt,
    EvidenceReceipt,
    ReceiptJournal,
)
from .loopback import CounterLoopback, LoopbackEndpoint

NATIVE_COUNTER_JOURNEY = "BLOCKED"
NATIVE_COUNTER_JOURNEY_REASON = "no second device"


def golden_transcript_bytes() -> bytes:
    """Return the published v1 frame, including its original signature bytes."""
    return (Path(__file__).resolve().parent / "golden_counter_transcript.json").read_bytes()


__all__ = [
    "NATIVE_COUNTER_JOURNEY",
    "NATIVE_COUNTER_JOURNEY_REASON",
    "TRANSPORT_CONTROL_ACCOUNTING",
    "CounterIntakeSession",
    "CounterJournalError",
    "CounterListener",
    "CounterLoopback",
    "CounterRecord",
    "CounterSourceError",
    "CoverageGap",
    "DisconnectReceipt",
    "EnrollmentRecord",
    "EvidenceReceipt",
    "FixtureCollector",
    "HostApproval",
    "IntakeDenied",
    "LoopbackEndpoint",
    "MeasuredCounts",
    "ReceiptJournal",
    "SendResult",
    "deliver",
    "golden_transcript_bytes",
]
