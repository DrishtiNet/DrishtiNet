"""Read and evaluate one L21 pilot record locally.

[INPUT]: A UTF-8 JSON value from stdin, bounded to 64 KiB. The CLI takes no arguments.
[OUTPUT]: The gate decision and reason codes on stdout, or a fixed error on stderr.
[POS]: CLI input boundary for pilot_gate.evaluate_pilot_gate.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

import json
import sys
from typing import NoReturn

if __package__:
    from .pilot_gate import evaluate_pilot_gate
else:
    from pilot_gate import evaluate_pilot_gate


_MAX_INPUT_BYTES = 64 * 1024


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError
        result[key] = value
    return result


def _reject_constant(_constant: str) -> NoReturn:
    raise ValueError


def main() -> int:
    if len(sys.argv) != 1:
        print("invalid_invocation", file=sys.stderr)
        return 2

    try:
        raw = sys.stdin.buffer.read(_MAX_INPUT_BYTES + 1)
        if len(raw) > _MAX_INPUT_BYTES:
            raise ValueError
        record = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
        )
    except (OSError, RecursionError, ValueError):
        print("invalid_input", file=sys.stderr)
        return 2

    result = evaluate_pilot_gate(record)
    print(json.dumps(result))
    return 0 if result["decision"] == "eligible_for_private_beta_review" else 1


if __name__ == "__main__":
    sys.exit(main())
