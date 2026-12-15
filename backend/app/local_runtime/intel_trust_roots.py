"""
[INPUT]: Uses exact UTF-8 advisory trust-root JSON bytes.
[OUTPUT]: Provides MAX_TRUST_ROOT_BYTES and parse_intel_trust_roots.
[POS]: Shares the public-root schema between the engine build and runtime.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

import json
import re

MAX_TRUST_ROOT_BYTES = 4096
_MAX_TRUST_ROOTS = 16
_KEY_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,127}")
_KEY = re.compile(r"[0-9a-f]{64}")


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError
    return fields


def parse_intel_trust_roots(raw: bytes) -> dict[str, bytes]:
    try:
        if len(raw) <= MAX_TRUST_ROOT_BYTES:
            roots = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
            if isinstance(roots, dict) and 1 <= len(roots) <= _MAX_TRUST_ROOTS and all(
                _KEY_ID.fullmatch(key_id) and isinstance(key, str) and _KEY.fullmatch(key)
                for key_id, key in roots.items()
            ):
                return {key_id: bytes.fromhex(key) for key_id, key in roots.items()}
    except (ValueError, RecursionError):
        pass
    raise ValueError("Invalid advisory trust-root JSON.")
