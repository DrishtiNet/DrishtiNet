"""
[INPUT]: The attached desktop runtime, workspace path, and durable deferred counter queue.
[OUTPUT]: One bounded background D scoring lane with an explicit shutdown drain.
[POS]: Wakes after evidence admission. A paused D job does not own the capture admission slot.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
import asyncio
import logging
import sqlite3
from pathlib import Path
from time import time_ns

from starlette.concurrency import run_in_threadpool

from ..danie_evidence.schema import DanieEvidenceError
from ..endpoint_peer_registry import EndpointPeerStoreError
from ..workspace import read_workspace, write_workspace
from .deferred_counter_queue import pending_deferred_counter_heads
from .deferred_counter_scoring import score_deferred_counter
from .errors import DanieRuntimeError
from .prospective import advance

_LOGGER = logging.getLogger(__name__)
_RETRY_SECONDS = 1.0
_WORK_FAILURES = (OSError, sqlite3.Error, DanieEvidenceError, DanieRuntimeError, EndpointPeerStoreError, ValueError)


class DeferredCounterWorker:
    def __init__(self, database: Path, runtime):
        self._database = database
        self._runtime = runtime
        self._ready = asyncio.Event()
        self._stopping = asyncio.Event()
        self._loop = asyncio.get_running_loop()
        self._task = asyncio.create_task(self._run())
        self.wake()

    def wake(self) -> None:
        self._ready.set()

    def notify_committed(self) -> None:
        self._loop.call_soon_threadsafe(self.wake)

    async def close(self) -> None:
        self._stopping.set()
        self.wake()
        await self._task

    def _heads(self):
        with read_workspace(self._database) as connection:
            return pending_deferred_counter_heads(connection, self._runtime.principal, self._runtime.lease)

    def _score(self, job) -> None:
        with write_workspace(self._database) as connection:
            receipt = score_deferred_counter(connection, self._runtime, job, clock_ms=lambda: time_ns() // 1_000_000)
            if receipt is not None and receipt.outcome == "decided" and not self._stopping.is_set():
                try:
                    advance(connection, self._runtime, receipt.binding.evidence_id)
                except _WORK_FAILURES:
                    _LOGGER.warning("Deferred counter shadow publication failed")

    async def _round(self) -> tuple[bool, bool]:
        try:
            heads = await run_in_threadpool(self._heads)
        except _WORK_FAILURES:
            return False, True
        retry = False
        for job in heads:
            if self._stopping.is_set():
                break
            try:
                await run_in_threadpool(self._score, job)
            except _WORK_FAILURES:
                retry = True
        return bool(heads), retry

    async def _run(self) -> None:
        while True:
            await self._ready.wait()
            self._ready.clear()
            if self._stopping.is_set():
                return
            pending, retry = await self._round()
            if retry:
                try:
                    await asyncio.wait_for(self._stopping.wait(), timeout=_RETRY_SECONDS)
                except TimeoutError:
                    pass
            if pending or retry:
                self.wake()
