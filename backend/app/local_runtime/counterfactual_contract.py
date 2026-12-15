"""
[INPUT]: Receives bounded UTF-8 request frames from the authenticated broker.
[OUTPUT]: Defines immutable v1 start and cancel requests, including manual asset segmentation previews.
[POS]: Validates selectors for in-memory simulation. Callers use the broker generation and leased workspace to resolve stored IDs.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import json
from typing import Annotated, Literal, NoReturn, TypeVar

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

MAX_COUNTERFACTUAL_REQUEST_BYTES = 2048

CounterfactualOperation = Literal["remove_recorded_exposure", "block_recorded_connection"]
CounterfactualPreviewOperation = Literal[CounterfactualOperation, "isolate_recorded_asset"]
_RunId = Annotated[str, Field(min_length=32, max_length=32, pattern=r"^[0-9a-f]{32}$")]
_SnapshotId = Annotated[str, Field(min_length=64, max_length=64, pattern=r"^[0-9a-f]{64}$")]
_TargetId = Annotated[str, Field(min_length=1, max_length=128)]
_ErrorCode = Literal[
    "counterfactual_too_large",
    "counterfactual_invalid_json",
    "counterfactual_duplicate_key",
    "counterfactual_invalid_request",
]
_Request = TypeVar("_Request", bound=BaseModel)


class CounterfactualError(ValueError):
    """Report a fixed code without including submitted values."""

    def __init__(self, code: _ErrorCode) -> None:
        self.code = code
        super().__init__(code)


class CounterfactualRequest(BaseModel):
    """Select one stored asset or connection by ID within the baseline snapshot."""

    model_config = ConfigDict(strict=True, extra="forbid", frozen=True)

    schema_version: Literal[1]
    run_id: _RunId
    snapshot_id: _SnapshotId
    operation: CounterfactualPreviewOperation
    target_id: _TargetId

    @field_validator("schema_version", mode="before")
    @classmethod
    def _validate_version_type(cls, value: object) -> object:
        if type(value) is not int:
            raise ValueError("Schema version must be an integer.")
        return value

    @field_validator("target_id")
    @classmethod
    def _validate_target_encoding(cls, value: str) -> str:
        value.encode("utf-8")
        return value


class CounterfactualCancelRequest(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", frozen=True)

    run_id: _RunId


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


def _parse_request(frame: bytes, request_type: type[_Request]) -> _Request:
    if type(frame) is not bytes:
        raise CounterfactualError("counterfactual_invalid_request")
    if len(frame) > MAX_COUNTERFACTUAL_REQUEST_BYTES:
        raise CounterfactualError("counterfactual_too_large")

    try:
        data = json.loads(
            frame.decode("utf-8"), object_pairs_hook=_unique_fields, parse_constant=_reject_constant
        )
    except _DuplicateKeyError:
        code: _ErrorCode = "counterfactual_duplicate_key"
    except (ValueError, RecursionError):
        code = "counterfactual_invalid_json"
    else:
        try:
            return request_type.model_validate(data)
        except (ValidationError, UnicodeError):
            code = "counterfactual_invalid_request"

    # Raise outside the handlers because decoder and validator errors retain input.
    raise CounterfactualError(code)


def parse_counterfactual_request(frame: bytes) -> CounterfactualRequest:
    return _parse_request(frame, CounterfactualRequest)


def parse_counterfactual_cancel_request(frame: bytes) -> CounterfactualCancelRequest:
    return _parse_request(frame, CounterfactualCancelRequest)
