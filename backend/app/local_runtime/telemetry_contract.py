"""
[INPUT]: Uses Pydantic to validate L10 consented interface-counter batches.
[OUTPUT]: Defines TelemetryRecord, TelemetryBatch, and TelemetryAck for L11 ingestion.
[POS]: Keeps sensor identity and workspace scope at the server boundary.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

from typing import Annotated, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SerializerFunctionWrapHandler,
    field_validator,
    model_serializer,
    model_validator,
)

_MAX_I64 = (1 << 63) - 1
_PositiveI64 = Annotated[int, Field(gt=0, le=_MAX_I64)]
_NonnegativeI64 = Annotated[int, Field(ge=0, le=_MAX_I64)]
_SessionId = Annotated[
    str,
    Field(
        min_length=36,
        max_length=36,
        pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    ),
]
_COUNTER_FIELDS = ("rx_bytes", "tx_bytes", "rx_packets", "tx_packets")


class TelemetryRecord(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")

    seq: _PositiveI64
    kind: Literal["start", "sample", "pause", "revoke", "unavailable", "quit"]
    observed_at_ms: _NonnegativeI64
    rx_bytes: _NonnegativeI64 | None = None
    tx_bytes: _NonnegativeI64 | None = None
    rx_packets: _NonnegativeI64 | None = None
    tx_packets: _NonnegativeI64 | None = None

    @model_validator(mode="after")
    def _validate_record(self) -> TelemetryRecord:
        if self.kind == "start" and self.seq != 1:
            raise ValueError("Start must have sequence 1.")
        if self.kind == "sample":
            if any(getattr(self, field) is None for field in _COUNTER_FIELDS):
                raise ValueError("Sample must include all four interval counters.")
        elif not self.model_fields_set.isdisjoint(_COUNTER_FIELDS):
            raise ValueError("Only samples may include interval counters.")
        return self

    @model_serializer(mode="wrap")
    def _serialize_record(self, handler: SerializerFunctionWrapHandler):
        data = handler(self)
        if self.kind != "sample":
            for field in _COUNTER_FIELDS:
                data.pop(field, None)
        return data


class TelemetryBatch(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")

    version: Literal[1]
    session_id: _SessionId
    records: Annotated[list[TelemetryRecord], Field(min_length=1, max_length=60)]

    @field_validator("version", mode="before")
    @classmethod
    def _validate_version_type(cls, value: object) -> object:
        if type(value) is not int:
            raise ValueError("Version must be an integer.")
        return value

    @field_validator("records", mode="before")
    @classmethod
    def _validate_records_type(cls, value: object) -> object:
        if not isinstance(value, list):
            raise ValueError("Records must be a list.")
        return value

    @field_validator("records")
    @classmethod
    def _validate_sequences(cls, records: list[TelemetryRecord]) -> list[TelemetryRecord]:
        first_seq = records[0].seq
        if any(record.seq != seq for seq, record in enumerate(records, start=first_seq)):
            raise ValueError("Record sequences must be consecutive.")
        return records


class TelemetryAck(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")

    session_id: _SessionId
    committed_through_seq: _PositiveI64
