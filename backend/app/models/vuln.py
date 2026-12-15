"""Findings and the vulnerability catalog."""
from datetime import datetime

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Numeric,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db import Base
from app.models.base import ts_col, utcnow, uuid_fk, uuid_pk


class Finding(Base):
    __tablename__ = "findings"
    id: Mapped[str] = uuid_pk()
    org_id: Mapped[str] = uuid_fk("organizations.id", index=True)
    asset_id: Mapped[str] = mapped_column(String, ForeignKey("assets.id"), index=True)
    title: Mapped[str] = mapped_column(String(255))
    cve_id: Mapped[str | None] = mapped_column(String(20), nullable=True)
    cvss: Mapped[float] = mapped_column(Float, default=5.0)
    severity: Mapped[str] = mapped_column(String(20), default="medium")
    status: Mapped[str] = mapped_column(String(20), default="open")
    description: Mapped[str] = mapped_column(Text, default="")
    mitre_technique: Mapped[str | None] = mapped_column(String(50), nullable=True)
    mitre_tactic: Mapped[str | None] = mapped_column(String(100), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    org: Mapped["Organization"] = relationship(back_populates="findings")
    asset: Mapped["Asset"] = relationship(back_populates="findings")


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"
    __table_args__ = (CheckConstraint("severity IN ('low','medium','high','critical')"),)

    id: Mapped[str] = uuid_pk()
    cve_id: Mapped[str | None] = mapped_column(String(30), nullable=True, unique=True)
    title: Mapped[str] = mapped_column(String(255))
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    cvss: Mapped[float] = mapped_column(Numeric(3, 1), default=5.0)
    severity: Mapped[str] = mapped_column(String(20), default="medium")
    exploitability: Mapped[float] = mapped_column(Numeric(3, 2), default=0.30)
    cwe: Mapped[str | None] = mapped_column(String(30), nullable=True)

    findings: Mapped[list["AssetVulnerability"]] = relationship(back_populates="vulnerability")


class AssetVulnerability(Base):
    """A finding: this asset is affected by this vulnerability."""

    __tablename__ = "asset_vulnerabilities"
    __table_args__ = (
        UniqueConstraint("asset_id", "vulnerability_id"),
        CheckConstraint("status IN ('open','remediating','resolved','accepted')"),
        Index("ix_findings_org_status", "org_id", "status"),
    )

    id: Mapped[str] = uuid_pk()
    org_id: Mapped[str] = uuid_fk("organizations.id", index=True)
    asset_id: Mapped[str] = mapped_column(String, ForeignKey("assets.id"), index=True)
    vulnerability_id: Mapped[str] = mapped_column(String, ForeignKey("vulnerabilities.id"), index=True)
    service_id: Mapped[str | None] = mapped_column(String, ForeignKey("services.id"), nullable=True)
    status: Mapped[str] = mapped_column(String(20), default="open")
    detected_at: Mapped[datetime] = ts_col()
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    asset: Mapped["Asset"] = relationship()
    vulnerability: Mapped["Vulnerability"] = relationship(back_populates="findings")
