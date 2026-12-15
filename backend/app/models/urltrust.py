"""URL trust analysis rows."""
from datetime import datetime

from sqlalchemy import Boolean, DateTime, Float, Integer, JSON, String
from sqlalchemy.orm import Mapped, mapped_column

from app.db import Base
from app.models.base import utcnow, uuid_fk, uuid_pk


class UrlAnalysis(Base):
    __tablename__ = "url_analyses"
    id: Mapped[str] = uuid_pk()
    org_id: Mapped[str] = uuid_fk("organizations.id", index=True)
    url: Mapped[str] = mapped_column(String(2048))
    domain: Mapped[str] = mapped_column(String(255), index=True)
    score: Mapped[float] = mapped_column(Float, default=0.0)
    band: Mapped[str] = mapped_column(String(20), default="unknown")
    is_threat: Mapped[bool] = mapped_column(Boolean, default=False)
    reasons_json: Mapped[dict] = mapped_column(JSON, default=list)
    ssl_valid: Mapped[bool] = mapped_column(Boolean, default=True)
    domain_age_days: Mapped[int | None] = mapped_column(Integer, nullable=True)
    result_json: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
