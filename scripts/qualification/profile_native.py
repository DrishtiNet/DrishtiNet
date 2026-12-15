"""Sample the running native app and its direct engine child on macOS.

[INPUT]: Reads two operator-supplied PIDs through the macOS /bin/ps interface.
[OUTPUT]: Writes redacted per-role resource samples as JSONL to stdout.
[POS]: Supplies process-level resource observations for L19 release evidence.
[PROTOCOL]: Update this header on change, then check AGENTS.md

ps reports a decaying CPU average over up to a minute. It does not measure
CPU use over the sampling interval. RSS is the resident set at each sample.
It can count shared pages in both processes and miss peaks and descendants.
PID and second-resolution start time detect reuse across different start seconds.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import subprocess
import sys
import time
from typing import NamedTuple


APP_BASENAMES = {"drishtinet-desktop", "DrishtiNet"}
ENGINE_BASENAME = "drishtinet-engine"
PS_FIELDS = "pid=,ppid=,state=,rss=,pcpu=,lstart=,comm="
START_TIME = re.compile(r"[A-Za-z]{3} [A-Za-z]{3} [0-9]{1,2} [0-9]{2}:[0-9]{2}:[0-9]{2} [0-9]{4}")


class ProcessSample(NamedTuple):
    parent_pid: int
    identity: tuple[str, str]
    rss_bytes: int
    cpu_percent: float


class ArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        self.exit(2, "Invalid arguments. See profile_native.py --help.\n")


def positive_pid(value: str) -> int:
    if re.fullmatch(r"[0-9]{1,10}", value):
        pid = int(value)
        if 0 < pid <= 2**31 - 1:
            return pid
    raise argparse.ArgumentTypeError("expected a positive numeric PID")


def read_processes(app_pid: int, engine_pid: int, timeout: float) -> dict[int, ProcessSample]:
    try:
        result = subprocess.run(
            ["/bin/ps", "-x", "-p", f"{app_pid},{engine_pid}", "-o", PS_FIELDS],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env={"LC_ALL": "C", "TZ": "UTC0"},
            encoding="ascii",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return {}
    if result.returncode:
        return {}

    samples = {}
    for line in result.stdout.splitlines():
        fields = line.split(None, 10)
        if len(fields) != 11:
            continue
        pid_text, parent_text, state, rss_text, cpu_text = fields[:5]
        started = " ".join(fields[5:10])
        basename = os.path.basename(fields[10])
        if state.startswith("Z") or "E" in state or not START_TIME.fullmatch(started):
            continue
        try:
            pid = int(pid_text)
            parent_pid = int(parent_text)
            rss_kib = int(rss_text)
            cpu_percent = float(cpu_text)
        except ValueError:
            continue
        if pid not in (app_pid, engine_pid) or parent_pid < 0 or rss_kib < 0:
            continue
        if not math.isfinite(cpu_percent) or cpu_percent < 0:
            continue
        if pid in samples:
            return {}
        samples[pid] = ProcessSample(parent_pid, (basename, started), rss_kib * 1024, cpu_percent)
    return samples


def sample(app_pid: int, engine_pid: int, duration: int, interval: float) -> None:
    started = time.monotonic()
    deadline = started + duration
    next_sample = started
    sample_index = 0
    app_identity = engine_identity = None

    while (now := time.monotonic()) < deadline:
        if now < next_sample:
            time.sleep(min(next_sample, deadline) - now)
            continue
        processes = read_processes(app_pid, engine_pid, min(1.0, deadline - now))
        app = processes.get(app_pid)
        engine = processes.get(engine_pid)
        if app is None or app.identity[0] not in APP_BASENAMES:
            app = None
        if app is None or engine is None or engine.parent_pid != app_pid or engine.identity[0] != ENGINE_BASENAME:
            engine = None

        # Pin the initial snapshot so a later PID reuse cannot establish a new identity.
        if sample_index == 0:
            app_identity = app.identity if app else None
            engine_identity = engine.identity if engine else None
        if app and app.identity != app_identity:
            app = None
        if engine and (app is None or engine.identity != engine_identity):
            engine = None

        elapsed_ms = int((now - started) * 1000)
        for role, process in (("app", app), ("engine", engine)):
            print(json.dumps({
                "schema_version": 1,
                "sample_index": sample_index,
                "elapsed_ms": elapsed_ms,
                "process": role,
                "status": "observed" if process else "unavailable",
                "rss_bytes": process.rss_bytes if process else None,
                "cpu_percent": process.cpu_percent if process else None,
            }, allow_nan=False), flush=True)
        sample_index += 1
        next_sample = now + interval


def main() -> int:
    parser = ArgumentParser(
        prog="profile_native.py",
        description="Sample two already-running macOS processes. A valid initial snapshot pins each role's identity.",
        epilog="ps CPU is a decaying average. Sampled RSS can count shared pages and miss peaks and descendants.",
        allow_abbrev=False,
    )
    parser.add_argument("--app-pid", type=positive_pid, required=True)
    parser.add_argument("--engine-pid", type=positive_pid, required=True)
    parser.add_argument("--duration-seconds", type=int, default=60, help="1 to 1800 seconds (default 60)")
    parser.add_argument("--hz", type=float, default=1.0, help="0.1 to 5 samples per second (default 1)")
    args = parser.parse_args()
    if args.app_pid == args.engine_pid or not 1 <= args.duration_seconds <= 1800 or not 0.1 <= args.hz <= 5:
        parser.error("expected distinct PIDs and bounded sampling settings")
    if sys.platform != "darwin":
        parser.exit(2, "This sampler requires macOS.\n")

    try:
        sample(args.app_pid, args.engine_pid, args.duration_seconds, 1 / args.hz)
    except KeyboardInterrupt:
        return 130
    except BrokenPipeError:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
