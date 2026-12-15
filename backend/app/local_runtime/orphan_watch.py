"""
[INPUT]: Uses the launcher's expected parent PID and the process's current parent PID.
[OUTPUT]: Exports watch_parent for bounded shutdown of an orphaned packaged worker.
[POS]: Guards the packaged sidecar's serve and backup lifetimes.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import os
import signal
from collections.abc import Iterator
from contextlib import contextmanager
from threading import Event, Thread

_POLL_INTERVAL_SECONDS = 0.25
_SHUTDOWN_GRACE_SECONDS = 8
_INTERRUPTED_EXIT_STATUS = 130


@contextmanager
def watch_parent(expected_pid: int | None) -> Iterator[None]:
    if expected_pid is None:
        yield
        return
    if type(expected_pid) is not int or expected_pid <= 0:
        raise ValueError("Expected parent PID must be a positive integer.")
    if os.getppid() != expected_pid:
        raise RuntimeError("Packaged worker parent PID does not match the expected native parent.")

    stopped = Event()

    def watch() -> None:
        while not stopped.wait(_POLL_INTERVAL_SECONDS):
            if os.getppid() == expected_pid:
                continue
            if stopped.is_set():
                return
            # SIGINT lets both Uvicorn and backup operations run their cleanup.
            os.kill(os.getpid(), signal.SIGINT)
            if not stopped.wait(_SHUTDOWN_GRACE_SECONDS):
                os._exit(_INTERRUPTED_EXIT_STATUS)
            return

    watcher = Thread(target=watch, name="drishti-parent-watch", daemon=True)
    watcher.start()
    try:
        yield
    finally:
        stopped.set()
        watcher.join()
