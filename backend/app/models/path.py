"""Attack paths and the legacy path table."""
from datetime import datetime

from sqlalchemy import DateTime, Float, ForeignKey, Integer, JSON, String
from sqlalchemy.orm import Mapped, mapped_column

from app.db import Base
from app.models.base import utcnow, uuid_fk, uuid_pk


class AttackPath(Base):
    __tablename__ = "attack_paths"
    id: Mapped[str] = uuid_pk()
    org_id: Mapped[str] = uuid_fk("organizations.id", index=True)
    entry_label: Mapped[str | None] = mapped_column(String(255), nullable=True)
    target_asset_id: Mapped[str] = mapped_column(String, ForeignKey("assets.id"), index=True)
    hop_count: Mapped[int] = mapped_column(Integer, default=0)
    path_risk: Mapped[float] = mapped_column(Float, default=0.0)
    likelihood: Mapped[float] = mapped_column(Float, default=0.0)
    impact_usd: Mapped[float] = mapped_column(Float, default=0.0)
    steps_json: Mapped[dict] = mapped_column(JSON, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class AttackPathStep(Base):
    __tablename__ = "attack_path_steps"
    id: Mapped[str] = uuid_pk()
    path_id: Mapped[str] = mapped_column(String, ForeignKey("attack_paths.id"), index=True)
    step_index: Mapped[int] = mapped_column(Integer, default=0)
    asset_id: Mapped[str | None] = mapped_column(String, nullable=True)
    via_vulnerability_id: Mapped[str | None] = mapped_column(String, nullable=True)
    edge_weight: Mapped[float | None] = mapped_column(Float, nullable=True)


class Path(Base):
    __tablename__ = "legacy_paths"
    id: Mapped[str] = uuid_pk()
    org_id: Mapped[str] = uuid_fk("organizations.id", index=True)
    target_asset_id: Mapped[str] = mapped_column(String, index=True)
    target_hostname: Mapped[str | None] = mapped_column(String(255), nullable=True)
    steps_json: Mapped[dict] = mapped_column(JSON, default=list)
    hop_count: Mapped[int] = mapped_column(Integer, default=0)
    path_risk: Mapped[float] = mapped_column(Float, default=0.0)
    impact_usd: Mapped[float] = mapped_column(Float, default=0.0)
