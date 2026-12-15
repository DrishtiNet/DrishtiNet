"""Approved-reference admission for evaluation-gated adaptation.

[INPUT]: A consent flag and caller-supplied observation records.
[OUTPUT]: An admitted training set, exclusion reasons, a redacted manifest, and tombstones.
[POS]: DN-R01. Denied consent admits nothing. This module does not change the active model.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

from dataclasses import dataclass

from .canonical import canonical_bytes, sha256_hex

SOURCE_CAP = 100


@dataclass(frozen=True, slots=True)
class Observation:
    """One window offered for training. Flags are caller-declared, not inferred detections."""

    evidence_id: str
    endpoint_id: str
    value: float
    authorized: bool = False
    poisoned: bool = False
    revoked: bool = False
    partial: bool = False
    stale: bool = False


class Governance:
    """In-memory admission list. Deletion leaves a tombstone that cannot be trained."""

    def __init__(self, *, consent: bool) -> None:
        if type(consent) is not bool:
            raise TypeError("consent")
        self.consent = consent
        self._rows: dict[str, Observation] = {}
        self._tombstones: set[str] = set()

    def admit(self, observation: Observation) -> str:
        """Return a stable reason. Only 'admitted' stores the row."""
        if not self.consent:
            return "consent_denied"
        if observation.evidence_id in self._tombstones:
            return "deleted"
        if observation.poisoned:
            return "poisoned"
        if observation.revoked:
            return "revoked"
        if not observation.authorized:
            return "unauthorized"
        if observation.partial:
            return "partial"
        if observation.stale:
            return "stale"
        if observation.evidence_id in self._rows:
            return "duplicate"
        held = sum(1 for row in self._rows.values() if row.endpoint_id == observation.endpoint_id)
        if held >= SOURCE_CAP:
            return "source_cap"
        self._rows[observation.evidence_id] = observation
        return "admitted"

    def training_rows(self) -> tuple[Observation, ...]:
        if not self.consent:
            return ()
        return tuple(self._rows[key] for key in sorted(self._rows))

    def delete(self, evidence_id: str) -> None:
        self._rows.pop(evidence_id, None)
        self._tombstones.add(evidence_id)

    def manifest(self) -> dict[str, object]:
        """Redacted summary. Observation values are not included."""
        identifiers = [row.evidence_id for row in self.training_rows()]
        digest = sha256_hex(canonical_bytes({"consent": self.consent, "evidence_ids": identifiers}))
        return {
            "consent": self.consent,
            "admitted_count": len(identifiers),
            "digest": digest,
            "values_included": False,
        }
