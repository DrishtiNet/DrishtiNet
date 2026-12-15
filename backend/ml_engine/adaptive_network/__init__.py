"""
[INPUT]: None. Importers use the submodules for scoring, bundles, and replay.
[OUTPUT]: Exposes the counter contract identity and its digest.
[POS]: Package marker for the offline danie-counter-v1 D profile.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

from ml_engine.adaptive_network.contract import CONTRACT_ID, FEATURE_ORDER, contract_sha256

__all__ = ["CONTRACT_ID", "FEATURE_ORDER", "contract_sha256"]
