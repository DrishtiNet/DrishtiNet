"""
[INPUT]: Imports the rollback capture and preflight APIs from .preflight.
[OUTPUT]: Exports the capture sealer, verified snapshot opener, and their shared records and error.
[POS]: Provides the package entry point for the native rollback coordinator.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from .preflight import (
    PairedRollbackError,
    StoredSpoolRecord,
    VerifiedRollbackSnapshot,
    open_verified_rollback_snapshot,
    seal_captured_rollback_manifest,
)

__all__ = [
    "PairedRollbackError",
    "StoredSpoolRecord",
    "VerifiedRollbackSnapshot",
    "open_verified_rollback_snapshot",
    "seal_captured_rollback_manifest",
]
