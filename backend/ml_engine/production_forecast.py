"""
[INPUT]: Uses local capture data, verified checkpoint bytes, and the CPU inference budget.
[OUTPUT]: Provides bounded CPU forecast execution and the verified baseline loader.
[POS]: Shares the experimental temporal baseline across the desktop and developer routes.
[PROTOCOL]: Update this header on change, then check GEMINI.md
"""
from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path
from threading import Lock
from typing import TYPE_CHECKING

from .artifact_integrity import BASELINE_PATH, BASELINE_SHA256, read_verified_baseline
from .forecast_contract import TEMPORAL_FEATURE_ORDER, make_model_contract
from .inference_budget import configure_torch_threads

if TYPE_CHECKING:
    from .engine import WorldModelEngine

_model_lock = Lock()
_engine: WorldModelEngine | None = None


class ProductionForecastUnavailable(RuntimeError):
    """The verified CPU model is unavailable or busy."""

    def __init__(self):
        super().__init__("Local forecast model is unavailable")


@contextmanager
def _admit_forecast():
    if not _model_lock.acquire(blocking=False):
        raise ProductionForecastUnavailable()
    try:
        yield
    finally:
        _model_lock.release()


def _get_engine() -> WorldModelEngine:
    """Verify the current installed artifact before returning the cached model."""
    global _engine
    try:
        with read_verified_baseline(BASELINE_PATH) as checkpoint:
            if _engine is None:
                import torch

                from .engine import WorldModelEngine
                from .utils.config import ForecastConfig

                config = ForecastConfig()
                if config.state_dims != len(TEMPORAL_FEATURE_ORDER) or config.k_steps != 5:
                    raise ProductionForecastUnavailable()
                configure_torch_threads(torch)
                with torch.device("cpu"):
                    _engine = WorldModelEngine(config, checkpoint=checkpoint)
    except Exception:
        raise ProductionForecastUnavailable() from None
    return _engine


@contextmanager
def verified_baseline():
    """Expose the verified model to explicit packaging and offline evaluation commands."""
    with _admit_forecast():
        yield _get_engine()


def run_production_forecast(
    engine: WorldModelEngine,
    csv_path: Path | None,
    *,
    model_contract: dict,
    pcap_path: Path | None = None,
) -> dict:
    """Run local temporal CSV or PCAP inference without supplying graph tensors."""
    import torch

    with torch.device("cpu"):
        result = engine.forecast(
            csv_path=str(csv_path) if csv_path is not None else None,
            pcap_path=str(pcap_path) if pcap_path is not None else None,
        )
    if "error" in result:
        return result
    return {**result, "model_contract": model_contract, "evidence_status": "insufficient_evidence"}


def forecast_local(
    *,
    csv_path: Path | None = None,
    pcap_path: Path | None = None,
    topology_available: bool = False,
) -> dict:
    """Forecast one explicitly selected capture with the single admitted CPU adapter."""
    if (csv_path is None) == (pcap_path is None):
        raise ValueError("Exactly one local forecast input is required")
    with _admit_forecast():
        return run_production_forecast(
            _get_engine(),
            csv_path,
            pcap_path=pcap_path,
            model_contract=make_model_contract(BASELINE_SHA256, topology_available=topology_available),
        )
