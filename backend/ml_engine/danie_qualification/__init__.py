"""DANIE research qualification fixtures.

[INPUT]: Local manifest documents, measurement records, and caller-declared flags.
[OUTPUT]: Validation, blocked empirical results, and a blocked release summary.
[POS]: Fixture mechanics for DN-Q01 through DN-Q05. Empirical and native claims stay blocked.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

from .comparative import BLOCKED_EMPIRICAL, EMPIRICAL_RESULT_BLOCKED, run_comparison
from .manifest import ManifestError, QualificationManifest, decode_manifest, validate_manifest
from .measurement import MeasurementError, validate_measurement_record
from .negative_controls import (
    NATIVE_PERMISSION_QUALIFICATION,
    NegativeControlError,
    reject_foreign_workspace,
    reject_tampered_manifest,
    training_rows,
)
from .release_gate import ReleaseGateError, gate_summary

__all__ = (
    "BLOCKED_EMPIRICAL",
    "EMPIRICAL_RESULT_BLOCKED",
    "NATIVE_PERMISSION_QUALIFICATION",
    "ManifestError",
    "MeasurementError",
    "NegativeControlError",
    "QualificationManifest",
    "ReleaseGateError",
    "decode_manifest",
    "gate_summary",
    "reject_foreign_workspace",
    "reject_tampered_manifest",
    "run_comparison",
    "training_rows",
    "validate_manifest",
    "validate_measurement_record",
)
