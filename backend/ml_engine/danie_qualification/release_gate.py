"""Summarize release inputs that this fixture cannot grant.

[INPUT]: Three caller-declared booleans. They are flags, not evidence files.
[OUTPUT]: A blocked summary. The state is never released.
[POS]: DN-Q05 fixture gate for native journey, notarization, and independent labels.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

_FLAGS = ("native_journey", "notarization", "independent_labels")


class ReleaseGateError(ValueError):
    """A gate-input failure. The message is a stable code."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


def gate_summary(
    *, native_journey: bool, notarization: bool, independent_labels: bool,
) -> dict[str, object]:
    """Return blocked when any required input is absent.

    Caller flags are not a native journey, a notarization ticket, or a label
    audit. The summary does not return released even when every flag is true.
    """
    flags = {
        "native_journey": native_journey,
        "notarization": notarization,
        "independent_labels": independent_labels,
    }
    if any(type(flags[name]) is not bool for name in _FLAGS):
        raise ReleaseGateError("invalid_gate_flag")
    absent = [name for name in _FLAGS if not flags[name]]
    if absent:
        reason = "required qualification input is absent"
    else:
        reason = "caller flags are not native release evidence"
    return {
        "state": "blocked",
        "released": False,
        "absent": absent,
        "reason": reason,
    }
