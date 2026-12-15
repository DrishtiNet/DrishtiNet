"""Assets, services, connections, and risk zones."""
from datetime import datetime

from sqlalchemy import Boolean, CheckConstraint, DateTime, Float, ForeignKey, Integer, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db import Base
from app.models.base import utcnow, uuid_fk, uuid_pk


class Asset(Base):
    __tablename__ = "assets"
    id: Mapped[str] = uuid_pk()
    org_id: Mapped[str] = uuid_fk("organizations.id", index=True)
    hostname: Mapped[str | None] = mapped_column(String(255), nullable=True)
    ip: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    kind: Mapped[str] = mapped_column(String(50), default="server")
    zone: Mapped[str | None] = mapped_column(String(50), nullable=True)
    zone_id: Mapped[str | None] = uuid_fk("risk_zones.id", nullable=True)
    cvss: Mapped[float] = mapped_column(Float, default=5.0)
    criticality: Mapped[int] = mapped_column(Integer, default=3)
    dollar_value: Mapped[float] = mapped_column(Float, default=0.0)
    business_value: Mapped[float] = mapped_column(Float, default=0.0)
    status: Mapped[str] = mapped_column(String(20), default="online")
    is_crown_jewel: Mapped[bool] = mapped_column(Boolean, default=False)
    is_internet_exposed: Mapped[bool] = mapped_column(Boolean, default=False)
    internet_facing: Mapped[bool] = mapped_column(Boolean, default=False)
    asset_type: Mapped[str] = mapped_column(String(20), default="server")
    os: Mapped[str | None] = mapped_column(String(120), nullable=True)
    subnet: Mapped[str | None] = mapped_column(String(64), nullable=True)
    risk_score: Mapped[float] = mapped_column(Float, default=0.0)
    blast_radius_count: Mapped[int] = mapped_column(Integer, default=0)
    meta: Mapped[dict | None] = mapped_column("metadata_json", JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    org: Mapped["Organization"] = relationship(back_populates="assets")
    findings: Mapped[list["Finding"]] = relationship(back_populates="asset")
    services: Mapped[list["Service"]] = relationship(back_populates="asset")


class Service(Base):
    __tablename__ = "services"
    id: Mapped[str] = uuid_pk()
    org_id: Mapped[str] = uuid_fk("organizations.id", index=True)
    asset_id: Mapped[str] = mapped_column(String, ForeignKey("assets.id"), index=True)
    name: Mapped[str] = mapped_column(String(100))
    port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    protocol: Mapped[str] = mapped_column(String(10), default="tcp")
    version: Mapped[str | None] = mapped_column(String(50), nullable=True)
    asset: Mapped["Asset"] = relationship(back_populates="services")


class Connection(Base):
    __tablename__ = "connections"
    id: Mapped[str] = uuid_pk()
    org_id: Mapped[str] = uuid_fk("organizations.id", index=True)
    from_asset_id: Mapped[str] = mapped_column(String, ForeignKey("assets.id"), index=True)
    to_asset_id: Mapped[str] = mapped_column(String, ForeignKey("assets.id"), index=True)
    relation: Mapped[str | None] = mapped_column(String(20), nullable=True)
    port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    weight: Mapped[float] = mapped_column(Float, default=1.0)
    note: Mapped[str | None] = mapped_column(String(255), nullable=True)
    source: Mapped["Asset"] = relationship(foreign_keys=[from_asset_id])
    target: Mapped["Asset"] = relationship(foreign_keys=[to_asset_id])


class RiskZone(Base):
    __tablename__ = "risk_zones"
    __table_args__ = (CheckConstraint("kind IN ('dmz','internal','crown_jewel','cloud')"),)

    id: Mapped[str] = uuid_pk()
    org_id: Mapped[str] = uuid_fk("organizations.id", index=True)
    name: Mapped[str] = mapped_column(String(100))
    kind: Mapped[str] = mapped_column(String(20))
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    color: Mapped[str] = mapped_column(String(20), default="#ff0000")
