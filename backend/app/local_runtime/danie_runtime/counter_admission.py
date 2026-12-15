"""
[INPUT]: A broker-authenticated counter request with a resolved server-owned endpoint.
[OUTPUT]: Bounded FIFO dispatch and one active counter commit at a time.
[POS]: Applies backpressure before worker or workspace admission. Active jobs keep their slot through SQLite completion.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import asyncio
from collections.abc import Callable
from typing import TypeVar

from anyio import CapacityLimiter, to_thread

from .errors import DanieRuntimeError

_MAX_ENDPOINTS = 4
_QUEUE_WAIT_SECONDS = 0.250
_Result = TypeVar("_Result")


class CounterAdmission:
    """Serialize signed counter jobs by arrival order for one desktop runtime."""

    def __init__(self) -> None:
        self._endpoints: set[str] = set()
        self._dispatch = asyncio.Lock()
        self._thread_slot = CapacityLimiter(1)

    async def run(self, endpoint_id: str, work: Callable[[], _Result]) -> _Result:
        if endpoint_id in self._endpoints or len(self._endpoints) >= _MAX_ENDPOINTS:
            raise DanieRuntimeError("counter_admission_busy")
        self._endpoints.add(endpoint_id)
        try:
            async with asyncio.timeout(_QUEUE_WAIT_SECONDS):
                await self._dispatch.acquire()
        except BaseException as error:
            self._endpoints.remove(endpoint_id)
            if isinstance(error, TimeoutError):
                raise DanieRuntimeError("counter_admission_timeout") from None
            raise

        job = asyncio.create_task(self._commit(endpoint_id, work))
        job.add_done_callback(_observe_result)
        # A disconnected request cannot release a running writer or run the same job again.
        return await asyncio.shield(job)

    async def _commit(self, endpoint_id: str, work: Callable[[], _Result]) -> _Result:
        try:
            return await to_thread.run_sync(work, limiter=self._thread_slot)
        finally:
            self._endpoints.remove(endpoint_id)
            self._dispatch.release()


def _observe_result(job: asyncio.Task) -> None:
    if not job.cancelled():
        job.exception()
