"""
[INPUT]: Uses the bundled benign CSV and the single verified production forecast adapter.
[OUTPUT]: Provides a read-only bundled preview and a sanitized unavailable error.
[POS]: Runs experimental temporal inference without changing the workspace.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from pathlib import Path

from app.schemas.forecast import ForecastResponse
from ml_engine.production_forecast import forecast_local

_SAMPLE = Path(__file__).resolve().parents[2] / "test_data" / "benign_traffic.csv"


class ForecastUnavailableError(Exception):
    code = "forecast_unavailable"

    def __init__(self) -> None:
        super().__init__("Bundled forecast preview is unavailable")


def preview_forecast(*, topology_available: bool = False) -> dict:
    """Score the bundled synthetic sample and attach its model provenance."""
    try:
        result = forecast_local(csv_path=_SAMPLE, topology_available=topology_available)
        if "error" in result:
            raise ForecastUnavailableError()
        preview = ForecastResponse.model_validate(result, strict=True)
    except Exception:
        raise ForecastUnavailableError() from None
    return {"source": "bundled_sample", "forecast": preview.model_dump(mode="json")}
