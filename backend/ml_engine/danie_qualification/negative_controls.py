"""Local negative controls for qualification fixtures.

[INPUT]: Manifest bytes, workspace ids, and in-memory rows supplied by the caller.
[OUTPUT]: Rejects tampered manifests and foreign workspace ids. Revoked consent yields zero training rows.
[POS]: Fixture checks only. Full-system native permission qualification is separate and not claimed.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

from collections.abc import Sequence

NATIVE_PERMISSION_QUALIFICATION = (
    "Full-system native permission qualification is separate and not claimed."
)


class NegativeControlError(ValueError):
    """A fixture negative-control failure. The message is a stable code."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


def reject_tampered_manifest(expected: bytes, presented: bytes) -> None:
    """Reject any byte change to a manifest the caller already accepted."""
    if type(expected) is not bytes or type(presented) is not bytes:
        raise NegativeControlError("invalid_manifest_bytes")
    if not expected:
        raise NegativeControlError("invalid_manifest_bytes")
    if expected != presented:
        raise NegativeControlError("tampered_manifest")


def reject_foreign_workspace(expected_workspace_id: str, presented_workspace_id: str) -> None:
    """Reject a workspace id that is not the caller's expected id."""
    if (
        type(expected_workspace_id) is not str
        or type(presented_workspace_id) is not str
        or not expected_workspace_id.strip()
        or not presented_workspace_id.strip()
    ):
        raise NegativeControlError("invalid_workspace_id")
    if presented_workspace_id != expected_workspace_id:
        raise NegativeControlError("foreign_workspace")


def training_rows(rows: Sequence[object], *, consent: str) -> tuple[object, ...]:
    """Return rows a local fixture may treat as training input.

    Revoked consent yields zero training rows. This function does not read
    the desktop consent store or the peer registry. Full-system native
    permission qualification is separate and not claimed.
    """
    if type(consent) is not str:
        raise NegativeControlError("consent_unrecognized")
    if consent == "revoked":
        return ()
    if consent != "granted":
        raise NegativeControlError("consent_unrecognized")
    if isinstance(rows, (str, bytes)) or not isinstance(rows, Sequence):
        raise NegativeControlError("invalid_rows")
    return tuple(rows)
