"""Refuse an empirical comparison when inputs or measurements are absent.

[INPUT]: A decoded manifest and an optional local directory. Nothing is downloaded.
[OUTPUT]: A blocked_empirical result with accuracy left unset and promoted false.
[POS]: DN-Q02 fixture runner. It does not score events and does not promote a model.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

from .manifest import validate_manifest

BLOCKED_EMPIRICAL = "blocked_empirical"
EMPIRICAL_RESULT_BLOCKED = "empirical result is blocked"


def _has_independent_inputs(path: Path | None) -> bool:
    if path is None:
        return False
    try:
        if path.is_symlink() or not path.is_dir():
            return False
        for child in path.iterdir():
            if not child.is_symlink() and child.is_file():
                return True
    except OSError:
        return False
    return False


def run_comparison(document: Mapping[str, object], *, inputs_dir: Path | None = None) -> dict[str, object]:
    """Validate the manifest, then withhold accuracy.

    An accuracy number is not emitted. A valid manifest is not enough, and an
    independent directory is not enough: this package has no measured outcomes
    to score. Files in the directory are not read as metrics.
    """
    manifest = validate_manifest(document)
    independent = _has_independent_inputs(inputs_dir)
    if manifest.source_kind != "external":
        reason = "synthetic fixture has no external dataset"
    elif not independent:
        reason = "independent input directory is absent"
    else:
        reason = "no measured outcomes; accuracy not emitted"
    return {
        "state": BLOCKED_EMPIRICAL,
        "promoted": False,
        "accuracy": None,
        "message": EMPIRICAL_RESULT_BLOCKED,
        "reason": reason,
    }
