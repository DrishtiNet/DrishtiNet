"""
[INPUT]: Local consent events and supplied component scores.
[OUTPUT]: Advisory monitoring state, incident rows, and explanations.
[POS]: DN-A01 through DN-A05 fixture package. DN-A06 native click-through stays blocked.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

from .orchestration import DN_A06_REASON, DN_A06_STATUS, NATIVE_C05_EVIDENCE_AVAILABLE

__all__ = ["DN_A06_REASON", "DN_A06_STATUS", "NATIVE_C05_EVIDENCE_AVAILABLE"]
