"""
[INPUT]: Uses a validated opaque run ID and a monotonic clock.
[OUTPUT]: Provides simulation admission, cancellation, and deadline checkpoints.
[POS]: Holds one simulation lease in the local runtime process until its owner exits.
[PROTOCOL]: Update this header on change, then check AGENTS.md

Cancellation is cooperative. The route calls checkpoint before and after graph
reads, between bounded comparison steps, and before returning the result. A
cancelled or expired run holds the slot until its admission context exits.
"""
from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from threading import Event, Lock
from time import monotonic

_BUDGET_SECONDS = 3
_EARLY_CANCEL_SECONDS = 6
_MAX_EARLY_CANCELS = 32


class SimulationBudgetError(RuntimeError):
    """An admission or checkpoint failure with a fixed error code."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class SimulationLease:
    """The cancellation signal and deadline for one admitted run."""

    def __init__(self, run_id: str, deadline: float, clock: Callable[[], float]) -> None:
        self._run_id = run_id
        self._deadline = deadline
        self._clock = clock
        self._cancelled = Event()

    def checkpoint(self) -> None:
        if self._cancelled.is_set():
            raise SimulationBudgetError("simulation_cancelled")
        if self._clock() >= self._deadline:
            raise SimulationBudgetError("simulation_budget_exceeded")


class SimulationRegistry:
    """Admit one simulation at a time and retain bounded early cancellations."""

    def __init__(self, clock: Callable[[], float] = monotonic) -> None:
        self._clock = clock
        self._lock = Lock()
        self._active: SimulationLease | None = None
        self._early_cancels: dict[str, float] = {}

    def _expire_cancels(self, now: float) -> None:
        for run_id, expiry in tuple(self._early_cancels.items()):
            if expiry <= now:
                del self._early_cancels[run_id]

    @contextmanager
    def admit(self, run_id: str) -> Iterator[SimulationLease]:
        """Reserve the slot on entry for a fresh, validated run ID."""
        with self._lock:
            now = self._clock()
            self._expire_cancels(now)
            if self._early_cancels.pop(run_id, None) is not None:
                raise SimulationBudgetError("simulation_cancelled")
            if self._active is not None:
                raise SimulationBudgetError("simulation_busy")
            lease = SimulationLease(run_id, now + _BUDGET_SECONDS, self._clock)
            self._active = lease

        try:
            yield lease
        finally:
            with self._lock:
                if self._active is lease:
                    self._active = None

    def cancel(self, run_id: str) -> bool:
        """Return True whenever the ID matches the active lease."""
        with self._lock:
            lease = self._active
            if lease is None or lease._run_id != run_id:
                # The native cancel request can arrive ahead of preview admission.
                now = self._clock()
                self._expire_cancels(now)
                if run_id not in self._early_cancels and len(self._early_cancels) >= _MAX_EARLY_CANCELS:
                    del self._early_cancels[next(iter(self._early_cancels))]
                self._early_cancels[run_id] = now + _EARLY_CANCEL_SECONDS
                return False
            lease._cancelled.set()
            return True


simulation_registry = SimulationRegistry()
