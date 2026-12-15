"""DrishtiNet v1.0 — base model mixins."""
import uuid
from datetime import datetime, timezone

from sqlalchemy import ForeignKey, String, DateTime
from sqlalchemy.orm import Mapped, mapped_column


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def uuid_pk() -> Mapped[str]:
    return mapped_column(String, primary_key=True, default=lambda: str(uuid.uuid4()))


def uuid_fk(table: str, index: bool = False, nullable: bool = False) -> Mapped[str]:
    return mapped_column(ForeignKey(table), index=index, nullable=nullable)  # type: ignore[return-value]


def ts_col(onupdate: bool = False) -> Mapped[datetime]:
    return mapped_column(DateTime, default=utcnow)  # type: ignore[return-value]
