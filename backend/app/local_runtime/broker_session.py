"""
[INPUT]: Uses the supervisor's inherited binary pipe and the request's raw header values.
[OUTPUT]: Provides BrokerSession, read_bootstrap, and the redacted BootstrapError.
[POS]: Validates the per-launch credential and generation at the desktop broker boundary.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from hmac import compare_digest
from typing import BinaryIO, Literal

_BOOTSTRAP_TYPE = "drishtinet-bootstrap-v1"
_MAX_BOOTSTRAP_BYTES = 1024
_MAX_GENERATION = (1 << 64) - 1
_GENERATION_PATTERN = re.compile(r"[1-9][0-9]{0,19}")
_TOKEN_PATTERN = re.compile(r"[0-9a-f]{64}")


class BootstrapError(ValueError):
    """Report an invalid bootstrap without including the frame."""

    def __init__(self) -> None:
        super().__init__("Invalid broker bootstrap.")


@dataclass(frozen=True)
class BrokerSession:
    generation: int
    token: str = field(repr=False)

    def __post_init__(self) -> None:
        if type(self.generation) is not int or not 1 <= self.generation <= _MAX_GENERATION:
            raise BootstrapError()
        if not isinstance(self.token, str) or not _TOKEN_PATTERN.fullmatch(self.token):
            raise BootstrapError()

    def authorize(
        self, authorization: list[str], generations: list[str]
    ) -> Literal["authorized", "unauthorized", "stale"]:
        if len(authorization) != 1 or len(generations) != 1:
            return "unauthorized"

        prefix = "Bearer "
        header = authorization[0]
        if not header.startswith(prefix):
            return "unauthorized"
        token = header[len(prefix):]
        if not _TOKEN_PATTERN.fullmatch(token) or not compare_digest(token, self.token):
            return "unauthorized"

        generation_header = generations[0]
        if not _GENERATION_PATTERN.fullmatch(generation_header):
            return "unauthorized"
        generation = int(generation_header)
        if generation > _MAX_GENERATION:
            return "unauthorized"
        return "authorized" if generation == self.generation else "stale"


def _unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields = {}
    for key, value in pairs:
        if key in fields:
            raise BootstrapError()
        fields[key] = value
    return fields


def read_bootstrap(stream: BinaryIO) -> BrokerSession:
    """Read one bounded UTF-8 JSON frame followed by EOF."""
    try:
        frame = stream.readline(_MAX_BOOTSTRAP_BYTES + 1)
        if len(frame) > _MAX_BOOTSTRAP_BYTES or not frame.endswith(b"\n"):
            raise BootstrapError()
        if stream.read(1) != b"":
            raise BootstrapError()
        payload = json.loads(frame.decode("utf-8"), object_pairs_hook=_unique_fields)
    except (OSError, ValueError, RecursionError):
        # Decoder exceptions retain input. Raise the public error outside this block.
        pass
    else:
        if (
            isinstance(payload, dict)
            and payload.keys() == {"type", "generation", "token"}
            and payload["type"] == _BOOTSTRAP_TYPE
        ):
            return BrokerSession(generation=payload["generation"], token=payload["token"])
    raise BootstrapError()
