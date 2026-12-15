"""
[INPUT]: Uses Pydantic and the JSON decoder to validate bounded UTF-8 advisory payloads.
[OUTPUT]: Defines IntelPack and its source, advisory, and affected-product records. Provides decode_intel_pack and redacted IntelPackError codes.
[POS]: Defines the v1 payload at the offline intelligence import boundary for consumers of advisory metadata.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import json
from datetime import datetime
from typing import Annotated, Literal, NoReturn

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
    model_validator,
)

MAX_INTEL_PACK_BYTES = 12 * 1024 * 1024
_SCHEMA_VERSION = 1

_IntelPackErrorCode = Literal[
    "intel_pack_too_large",
    "intel_pack_invalid_json",
    "intel_pack_duplicate_key",
    "intel_pack_unsupported_schema_version",
    "intel_pack_invalid_payload",
]


class IntelPackError(ValueError):
    """Report a pack rejection with a fixed code safe for release errors."""

    def __init__(self, code: _IntelPackErrorCode):
        self.code = code
        super().__init__(code)


def _validate_text(value: str) -> str:
    value.encode("utf-8")
    if "\x00" in value:
        raise ValueError("Text must be free of NUL characters.")
    return value


def _validate_utc_timestamp(value: str) -> str:
    try:
        datetime.fromisoformat(value[:19])
    except ValueError:
        raise ValueError("Timestamp has an invalid date or time.") from None
    return value


_Identifier = Annotated[str, Field(min_length=1, max_length=128), AfterValidator(_validate_text)]
_Summary = Annotated[str, Field(min_length=1, max_length=4096), AfterValidator(_validate_text)]
_ExactVersion = Annotated[str, Field(min_length=1, max_length=128), AfterValidator(_validate_text)]
_UtcTimestamp = Annotated[
    str,
    Field(
        min_length=20,
        max_length=30,
        pattern=r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{0,8}[1-9])?Z$",
    ),
    AfterValidator(_validate_utc_timestamp),
]


class _PackRecord(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", hide_input_in_errors=True)


class IntelPackSource(_PackRecord):
    source_id: _Identifier
    sha256: Annotated[str, Field(min_length=64, max_length=64, pattern=r"^[0-9a-f]{64}$")]


class IntelPackAffectedProduct(_PackRecord):
    product_id: Annotated[
        str,
        Field(max_length=128, pattern=r"^[a-z0-9][a-z0-9._+\-]*:[a-z0-9][a-z0-9._+\-]*$"),
    ]
    exact_versions: Annotated[list[_ExactVersion], Field(max_length=256)]

    @field_validator("exact_versions")
    @classmethod
    def _unique_versions(cls, versions: list[str]) -> list[str]:
        if len(set(versions)) != len(versions):
            raise ValueError("Exact versions must be unique within each product.")
        return versions


class IntelPackAdvisory(_PackRecord):
    cve_id: Annotated[str, Field(max_length=32, pattern=r"^CVE-[0-9]{4}-[0-9]{4,}$")]
    summary: _Summary
    known_exploited: Literal[True] | None
    affected_products: Annotated[list[IntelPackAffectedProduct], Field(max_length=64)]

    @field_validator("known_exploited", mode="before")
    @classmethod
    def _true_or_null(cls, value: object) -> object:
        if value is not True and value is not None:
            raise ValueError("Known exploited must be true or null.")
        return value

    @field_validator("affected_products")
    @classmethod
    def _unique_products(cls, products: list[IntelPackAffectedProduct]) -> list[IntelPackAffectedProduct]:
        if len({product.product_id for product in products}) != len(products):
            raise ValueError("Product IDs must be unique within each advisory.")
        return products


class IntelPack(_PackRecord):
    schema_version: Literal[1]
    pack_id: _Identifier
    revision: Annotated[int, Field(gt=0, le=(1 << 63) - 1)]
    created_at: _UtcTimestamp
    expires_at: _UtcTimestamp
    sources: Annotated[list[IntelPackSource], Field(min_length=1, max_length=32)]
    advisories: Annotated[list[IntelPackAdvisory], Field(max_length=50_000)]

    @field_validator("schema_version", mode="before")
    @classmethod
    def _integer_version(cls, value: object) -> object:
        if type(value) is not int:
            raise ValueError("Schema version must be an integer.")
        return value

    @model_validator(mode="after")
    def _validate_pack(self) -> IntelPack:
        if len({source.source_id for source in self.sources}) != len(self.sources):
            raise ValueError("Source IDs must be unique within the pack.")
        if len({advisory.cve_id for advisory in self.advisories}) != len(self.advisories):
            raise ValueError("CVE IDs must be unique within the pack.")
        # Canonical UTC timestamps sort chronologically after the Z suffix is removed.
        if self.expires_at[:-1] <= self.created_at[:-1]:
            raise ValueError("Expiry must follow creation.")
        return self


class _DuplicateKeyError(ValueError):
    pass


def _unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields: dict[str, object] = {}
    for key, value in pairs:
        if key in fields:
            raise _DuplicateKeyError()
        fields[key] = value
    return fields


def _reject_constant(_: str) -> NoReturn:
    raise ValueError("JSON constants must be standard JSON values.")


def decode_intel_pack(payload: bytes) -> IntelPack:
    """Decode one v1 pack payload into validated advisory metadata."""
    if not isinstance(payload, bytes):
        raise IntelPackError("intel_pack_invalid_payload")
    if len(payload) > MAX_INTEL_PACK_BYTES:
        raise IntelPackError("intel_pack_too_large")

    try:
        data = json.loads(
            payload.decode("utf-8"), object_pairs_hook=_unique_fields, parse_constant=_reject_constant
        )
    except _DuplicateKeyError:
        code: _IntelPackErrorCode = "intel_pack_duplicate_key"
    except (ValueError, RecursionError):
        code = "intel_pack_invalid_json"
    else:
        if isinstance(data, dict):
            version = data.get("schema_version")
            if type(version) is int and version != _SCHEMA_VERSION:
                raise IntelPackError("intel_pack_unsupported_schema_version")
        try:
            return IntelPack.model_validate(data)
        except (ValidationError, UnicodeError):
            code = "intel_pack_invalid_payload"

    # Raise outside the handlers because parser and validator errors retain input.
    raise IntelPackError(code)
