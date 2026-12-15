"""Network-configuration analysis snapshots."""
from datetime import datetime

from sqlalchemy import DateTime, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db import Base
from app.models.base import utcnow, uuid_fk, uuid_pk


class NetconfigAnalysis(Base):
    __tablename__ = "netconfig_analyses"
    id: Mapped[str] = uuid_pk()
    org_id: Mapped[str] = uuid_fk("organizations.id", index=True)
    config_text: Mapped[str] = mapped_column(Text)
    issues_json: Mapped[dict] = mapped_column(JSON, default=list)
    recommendations_json: Mapped[dict] = mapped_column(JSON, default=list)
    result_json: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
