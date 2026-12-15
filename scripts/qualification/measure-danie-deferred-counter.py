#!/usr/bin/env python3
# [INPUT]: Uses a disposable workspace, synthetic signed counter reports, and a local source tree identity.
# [OUTPUT]: Measures authenticated v2 acknowledgments, queue capacity, D drain, and exact retry.
# [POS]: Exercises the existing desktop runtime on numeric loopback without a capture source.
# [PROTOCOL]: Update this header on change, then check AGENTS.md

from __future__ import annotations

import argparse
import asyncio
from base64 import b64encode
from contextlib import redirect_stdout
from hashlib import sha256
import json
import logging
from pathlib import Path
import os
import platform
import re
import resource
from secrets import token_hex
import socket
import sys
from tempfile import TemporaryDirectory
from threading import Event
from time import perf_counter_ns, process_time_ns, time_ns
from types import SimpleNamespace
from unittest.mock import patch

import httpx
import uvicorn
from cryptography.hazmat.primitives.asymmetric import ec

root = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(root / "backend"))
with redirect_stdout(sys.stderr):
    from app.local_runtime.broker_session import BrokerSession
    from app.local_runtime.danie_runtime import deferred_counter_scoring
    from app.local_runtime.workspace import read_workspace, write_workspace
    from app.main import _create_desktop_app
    from tests.test_danie_counter_intake import frame_for
    from tests.test_danie_endpoint_flow import _register

ROUTE = "/desktop/v1/danie/counters-deferred"
PEERS, PER_PEER = 4, 8
CAPACITY = PEERS * PER_PEER


def latency(samples):
    ordered = sorted(samples)
    return {
        "samples": len(ordered),
        **{f"p{percent}_ms": ordered[(len(ordered) * percent + 99) // 100 - 1] / 1e6
           for percent in (50, 95, 99)},
        "max_ms": ordered[-1] / 1e6,
    }

async def workload(client, app):
    runtime, database = app.state.danie_runtime, app.state.workspace_database
    base = time_ns() // 1_000_000 - 24_000
    identities = []
    with write_workspace(database) as connection:
        for _ in range(PEERS):
            signer = ec.generate_private_key(ec.SECP256R1())
            peer = _register(connection, runtime.principal, signer, base)
            for action in ("authorize_host", "authorize_endpoint"):
                runtime.authorize(connection, peer.endpoint_id, action,
                                  os_permission="granted", source_state="counter_only", now_ms=base)
            identities.append((peer, signer))

    expires = base + 120_000
    challenges = await asyncio.gather(*(client.post(ROUTE, json={
        "operation": "clock_challenge", "endpoint_id": peer.endpoint_id, "consent_expires_at_ms": expires,
    }) for peer, _ in identities))
    for response in challenges:
        assert response.status_code == 200
    challenges = [response.json() for response in challenges]

    def report(index, sequence):
        peer, signer = identities[index]
        challenge = challenges[index]
        start = base + (sequence - 1) * 2_000
        frame, _ = frame_for(endpoint_id=peer.endpoint_id, signer=signer, fingerprint=peer.fingerprint,
                             sequence=sequence, counts=(19, 24, 2400, 3600), start_ms=start, end_ms=start + 2_000,
                             nonce=bytes.fromhex(challenge["nonce"]), issued=challenge["issued_at_ms"],
                             expires=challenge["expires_at_ms"], principal=runtime.principal)
        payload = {"operation": "submit", "session_id": challenge["session_id"], "frame": b64encode(frame).decode()}
        return payload, sha256(frame).hexdigest()

    async def send(item, expected):
        payload, digest = item
        started = perf_counter_ns()
        answer = await client.post(ROUTE, json=payload)
        elapsed = perf_counter_ns() - started
        assert answer.status_code == expected, (answer.status_code, answer.json().get("error"))
        body = answer.json()
        if expected == 200:
            assert body["selector"]["frame_sha256"] == digest and not body["duplicated"]
        else:
            assert body["error"]["code"] == "counter_admission_timeout"
        return body, elapsed

    entered, release = Event(), Event()
    evaluate = deferred_counter_scoring._score
    def slow(*args, **kwargs):
        entered.set()
        assert release.wait(8), "fixture never released scorer"
        return evaluate(*args, **kwargs)

    samples, failures, accepted = [], [], []
    with patch.object(deferred_counter_scoring, "_score", new=slow):
        try:
            for sequence in range(1, PER_PEER + 1):
                results = await asyncio.gather(*(send(report(index, sequence), 200) for index in range(PEERS)))
                for reply, elapsed in results:
                    accepted.append(reply["evidence_id"])
                    samples.append(elapsed)
                if sequence == 1:
                    assert await asyncio.to_thread(entered.wait, 2)
            rejected = [report(index, PER_PEER + 1) for index in range(PEERS)]
            failures.extend(await asyncio.gather(*(send(item, 429) for item in rejected)))
            assert len(set(accepted)) == CAPACITY
            with read_workspace(database) as connection:
                assert connection.execute("SELECT COUNT(*) FROM danie_ecrnd_decision").fetchone()[0] == 0
                pending = connection.execute(
                    "SELECT COUNT(*) FROM danie_deferred_counter_job WHERE outcome = 'pending'",
                ).fetchone()[0]
                checkpoints = connection.execute("SELECT committed_through_seq FROM endpoint_counter_checkpoint")
                assert pending == CAPACITY
                assert [row[0] for row in checkpoints] == [PER_PEER] * PEERS
        finally:
            release.set()

        released_at = perf_counter_ns()
        async with asyncio.timeout(8):
            while True:
                with read_workspace(database) as connection:
                    count = connection.execute(
                        "SELECT COUNT(*) FROM danie_deferred_counter_job WHERE outcome = 'decided'",
                    ).fetchone()[0]
                if count == CAPACITY:
                    break
                await asyncio.sleep(.01)
        release_to_terminal = (perf_counter_ns() - released_at) / 1e6
        replay = await asyncio.gather(*(send(item, 200) for item in rejected))
        total = CAPACITY + PEERS
        assert len({reply["evidence_id"] for reply, _ in replay} | set(accepted)) == total
        async with asyncio.timeout(8):
            while True:
                with read_workspace(database) as connection:
                    states = dict(connection.execute(
                        "SELECT outcome, COUNT(*) FROM danie_deferred_counter_job GROUP BY outcome",
                    ))
                    if states == {"decided": total}:
                        assert connection.execute("PRAGMA quick_check").fetchone()[0] == "ok"
                        break
                await asyncio.sleep(.01)
    return {"parked_d_accepted": len(accepted), "parked_d_decided": 0, "ack_latency": latency(samples),
            "saturated_rejections": latency([elapsed for _, elapsed in failures]),
            "release_to_parked_jobs_terminal_ms": release_to_terminal,
            "exact_previously_rejected_reports_committed": len(replay), "last_terminal_decisions": states["decided"],
            "sqlite_quick_check": "ok"}

async def measure(source_tree):
    broker = BrokerSession(generation=5, token=token_hex(32))
    app = _create_desktop_app(broker)
    with TemporaryDirectory(prefix="drishti-deferred-perf-") as disposable, socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(16)
        root = Path(disposable).resolve()
        server = uvicorn.Server(uvicorn.Config(app, log_level="critical", access_log=False, interface="asgi3"))
        started, cpu_start = perf_counter_ns(), process_time_ns()
        with patch("app.main.get_settings", return_value=SimpleNamespace(desktop_data_root=root)):
            active = asyncio.create_task(server.serve(sockets=[listener]))
            try:
                async with asyncio.timeout(8):
                    while not server.started:
                        if active.done():
                            active.result()
                        await asyncio.sleep(.01)
                address = f"http://127.0.0.1:{listener.getsockname()[1]}"
                headers = {"Authorization": f"Bearer {broker.token}", "X-Drishti-Generation": str(broker.generation)}
                async with httpx.AsyncClient(base_url=address, trust_env=False, timeout=3, headers=headers) as client:
                    result = await workload(client, app)
            finally:
                server.should_exit = True
                await asyncio.wait_for(active, 8)
    return {
        "schema_version": 1, "source_tree": source_tree, "engine": "source_desktop",
        "scope": "same-host synthetic signed HTTP loopback with a parked D scorer",
        "platform": platform.machine(), "os": platform.mac_ver()[0], "python": platform.python_version(),
        "logical_cpu_count": os.cpu_count(), "peer_count": PEERS, "pending_per_peer": PER_PEER,
        "wall_ms": (perf_counter_ns() - started) / 1e6, "process_cpu_ms": (process_time_ns() - cpu_start) / 1e6,
        "process_peak_rss_bytes": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
        **result,
    }


def main():
    parser = argparse.ArgumentParser(description="Measure deferred counter receipts in disposable macOS workspaces.")
    parser.add_argument("--source-tree", required=True)
    args = parser.parse_args()
    if sys.platform != "darwin":
        parser.error("The deferred counter production broker is available on macOS.")
    if not __debug__:
        parser.error("Run with fixture assertions enabled.")
    if re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", args.source_tree) is None:
        parser.error("Supply the exact source tree digest.")
    logging.getLogger("httpx").setLevel(logging.WARNING)
    print(json.dumps(asyncio.run(measure(args.source_tree)), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
