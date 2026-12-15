"""Remediation records and actions."""
from datetime import datetime
from decimal import Decimal

from sqlalchemy import Boolean, DateTime, JSON, Numeric, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db import Base
from app.models.base import utcnow, uuid_fk, uuid_pk


class Remediation(Base):
    __tablename__ = "remediations"
    id: Mapped[str] = uuid_pk()
    org_id: Mapped[str] = uuid_fk("organizations.id", index=True)
    finding_id: Mapped[str | None] = mapped_column(String, nullable=True)
    asset_vulnerability_id: Mapped[str | None] = mapped_column(String, nullable=True, index=True)
    title: Mapped[str] = mapped_column(String(255))
    description: Mapped[str] = mapped_column(Text, default="")
    summary: Mapped[str] = mapped_column(Text, default="")
    script: Mapped[str] = mapped_column(Text, default="")
    playbook: Mapped[str | None] = mapped_column(Text, nullable=True)
    kind: Mapped[str] = mapped_column(String(50), default="ansible")
    status: Mapped[str] = mapped_column(String(20), default="ready")
    risk_reduction: Mapped[Decimal | None] = mapped_column(Numeric(5, 2), nullable=True)
    generated_by: Mapped[str] = mapped_column(String(20), default="ai")
    model: Mapped[str | None] = mapped_column(String(60), nullable=True)
    reviewed: Mapped[bool] = mapped_column(Boolean, default=False)
    details_json: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class RemediationAction(Base):
    __tablename__ = "remediation_actions"
    id: Mapped[str] = uuid_pk()
    org_id: Mapped[str] = uuid_fk("organizations.id", index=True)
    finding_id: Mapped[str | None] = mapped_column(String, nullable=True)
    kind: Mapped[str] = mapped_column(String(50), default="ansible")
    title: Mapped[str] = mapped_column(String(255))
    description: Mapped[str] = mapped_column(Text, default="")
    playbook_yaml: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[str] = mapped_column(String(20), default="ready")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
