"""Persisted ML forecast runs."""
from datetime import datetime

from sqlalchemy import DateTime, Float, JSON, String
from sqlalchemy.orm import Mapped, mapped_column

from app.db import Base
from app.models.base import utcnow, uuid_fk, uuid_pk


class ForecastJob(Base):
    """Persisted forecast run from the ML engine."""
    __tablename__ = "forecast_jobs"
    id: Mapped[str] = uuid_pk()
    org_id: Mapped[str] = uuid_fk("organizations.id", index=True)
    scenario: Mapped[str] = mapped_column(String(50), default="upload")
    filename: Mapped[str | None] = mapped_column(String(255), nullable=True)
    status: Mapped[str] = mapped_column(String(20), default="completed")
    risk_score: Mapped[float] = mapped_column(Float, default=0.0)
    risk_level: Mapped[str] = mapped_column(String(20), default="LOW")
    predicted_tactic: Mapped[str | None] = mapped_column(String(100), nullable=True)
    recommended_action: Mapped[str] = mapped_column(String(255), default="NONE")
    result_json: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
