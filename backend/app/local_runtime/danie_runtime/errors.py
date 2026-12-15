"""
[INPUT]: Stable failure codes from the leased DANIE runtime.
[OUTPUT]: A runtime exception with a public code and no telemetry fields.
[POS]: Shared by coordinator, scoring, and model governance.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""


class DanieRuntimeError(Exception):
    """Stable runtime failure. The code contains no telemetry."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)
