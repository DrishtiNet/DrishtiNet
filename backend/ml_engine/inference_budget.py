"""
[INPUT]: Uses process CPU availability, process clocks, peak RSS, and the caller's Torch module.
[OUTPUT]: Provides explicit Torch thread configuration and measurements for a callable.
[POS]: Serves desktop inference startup and offline evaluation of the shared checkpoint path.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import os
import sys
from collections.abc import Callable
from dataclasses import dataclass
from time import perf_counter, process_time
from types import ModuleType
from typing import TypeVar

_MAX_TORCH_THREADS = 4
_Result = TypeVar("_Result")


class InferenceBudgetError(RuntimeError):
    """A redacted failure to configure or measure CPU inference."""


def configure_torch_threads(torch: ModuleType) -> int:
    """Set and return the intra-op thread count before the caller starts Torch work."""
    try:
        available = len(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else os.cpu_count()
        threads = min(_MAX_TORCH_THREADS, available or 1)
        torch.set_num_threads(threads)
    except Exception:
        raise InferenceBudgetError("CPU inference thread configuration failed") from None
    return threads


@dataclass(frozen=True)
class InferenceMeasurement:
    wall_seconds: float
    cpu_seconds: float
    peak_rss_bytes: int


def measure_inference(run: Callable[[], _Result]) -> tuple[_Result, InferenceMeasurement]:
    """Run once and return the result with process measurements. Enforces no limits.

    Wall and process CPU time are elapsed seconds. Peak RSS is the process
    lifetime high-water mark, returned in bytes. Darwin reports ru_maxrss
    in bytes and Linux reports it in KiB.
    """
    if sys.platform not in ("darwin", "linux"):
        raise InferenceBudgetError("CPU inference measurement requires macOS or Linux")

    try:
        import resource

        wall_start = perf_counter()
        cpu_start = process_time()
        result = run()
        cpu_seconds = process_time() - cpu_start
        wall_seconds = perf_counter() - wall_start
        rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    except Exception:
        raise InferenceBudgetError("CPU inference measurement failed") from None

    peak_rss_bytes = rss if sys.platform == "darwin" else rss * 1024
    return result, InferenceMeasurement(wall_seconds, cpu_seconds, peak_rss_bytes)
