"""
[INPUT]: The current leased runtime, workspace path and an explicitly provisioned laboratory pool.
[OUTPUT]: Runs one opted-in candidate evaluation at a time and drains it on engine shutdown.
[POS]: Wakes only after an admitted native schedule. It acquires no collection or promotion authority.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
import asyncio
import logging
import sqlite3
from pathlib import Path
from time import time_ns

from starlette.concurrency import run_in_threadpool

from ..danie_evidence.schema import DanieEvidenceError
from ..workspace import write_workspace
from .errors import DanieRuntimeError

_LOGGER = logging.getLogger(__name__)
_SCOPE_CHECK_SECONDS = 1.0


class EvaluationScheduleWorker:
    def __init__(self, database: Path, runtime):
        self._database = database
        self._runtime = runtime
        self._wake = asyncio.Event()
        self._closed = False
        self._task = asyncio.create_task(self._run())

    def notify(self) -> None:
        self._wake.set()

    async def close(self) -> None:
        self._closed = True
        self._runtime.evaluation_schedule.stop()
        self.notify()
        await self._task

    def _tick(self) -> None:
        with write_workspace(self._database) as connection:
            self._runtime.evaluation_schedule.tick(connection, self._runtime)

    async def _run(self) -> None:
        while not self._closed:
            await self._wake.wait()
            self._wake.clear()
            if self._closed:
                break
            try:
                status = self._runtime.evaluation_schedule.status()
                if status["state"] != "scheduled":
                    continue
                seconds = (status["next_at_ms"] - time_ns() // 1_000_000) / 1000
                if seconds > 0:
                    try:
                        await asyncio.wait_for(self._wake.wait(), timeout=min(seconds, _SCOPE_CHECK_SECONDS))
                    except TimeoutError:
                        self.notify()
                    continue
                await run_in_threadpool(self._tick)
            except (OSError, sqlite3.Error, DanieEvidenceError, DanieRuntimeError):
                self._runtime.evaluation_schedule.stop()
                _LOGGER.warning("Scheduled model evaluation stopped after a local workspace failure")
            self.notify()
