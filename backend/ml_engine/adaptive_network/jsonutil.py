"""
[INPUT]: Accepts UTF-8 JSON bytes or plain JSON values.
[OUTPUT]: Provides strict parsing, duplicate-key rejection, and canonical JSON bytes.
[POS]: Shared deterministic codec for the adaptive_network feature and bundle contracts.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import json


class StrictJSONError(ValueError):
    """JSON bytes violated the deterministic codec."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _no_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields: dict[str, object] = {}
    for key, value in pairs:
        if key in fields:
            raise StrictJSONError("duplicate_field")
        fields[key] = value
    return fields


def _parse_int(token: str) -> int:
    if len(token) > 20:
        raise StrictJSONError("overflow")
    return int(token)


def _reject_float(_token: str) -> float:
    raise StrictJSONError("nonfinite")


def _reject_constant(_token: str) -> float:
    raise StrictJSONError("nonfinite")


def loads_strict(raw: bytes) -> object:
    """Parse one UTF-8 JSON document. Floats, NaN, Infinity, and duplicate keys fail."""
    if type(raw) is not bytes:
        raise StrictJSONError("invalid_json")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise StrictJSONError("invalid_json") from None
    try:
        return json.loads(
            text,
            object_pairs_hook=_no_duplicate_keys,
            parse_int=_parse_int,
            parse_float=_reject_float,
            parse_constant=_reject_constant,
        )
    except StrictJSONError:
        raise
    except (json.JSONDecodeError, RecursionError, ValueError):
        raise StrictJSONError("invalid_json") from None


def canonical_json(value: object) -> bytes:
    """Serialize with sorted keys and no insignificant whitespace. NaN is rejected."""
    try:
        text = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    except (TypeError, ValueError):
        raise StrictJSONError("invalid_json") from None
    return text.encode("utf-8")


def parse_positive_decimal(token: object) -> float:
    """Parse a finite positive decimal string such as ``1e-6`` or ``1.4826``."""
    if type(token) is not str or len(token) > 64:
        raise StrictJSONError("nonfinite_parameter")
    allowed = set("0123456789eE+-.")
    if any(character not in allowed for character in token) or token in {"", ".", "+", "-", "e", "E"}:
        raise StrictJSONError("nonfinite_parameter")
    try:
        value = float(token)
    except ValueError:
        raise StrictJSONError("nonfinite_parameter") from None
    if value != value or value in {float("inf"), float("-inf")} or value <= 0.0:
        raise StrictJSONError("nonfinite_parameter")
    return value
