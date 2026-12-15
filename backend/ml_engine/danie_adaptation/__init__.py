"""Evaluation-gated local adaptation. Nothing in this package promotes itself.

[INPUT]: Imported by tests and by a future explicit operator action.
[OUTPUT]: Re-exports the admission, drift, gate, and promotion types.
[POS]: DN-R01 through DN-R05 package root. Native workflow qualification is not included.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from .drift import build_candidate, flag_drift
from .gate import Seal, evaluate
from .governance import Governance, Observation
from .promotion import PromotionStore

__all__ = [
    "Governance",
    "Observation",
    "PromotionStore",
    "Seal",
    "build_candidate",
    "evaluate",
    "flag_drift",
]
