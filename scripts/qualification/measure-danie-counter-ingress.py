#!/usr/bin/env python3
# [INPUT]: An isolated source tree identity and a one- or four-peer signed counter fixture.
# [OUTPUT]: Aggregate loopback receipt, backpressure and recovery measurements.
# [POS]: Exercises the private counter route on a disposable workspace with synthetic keys and no capture.
# [PROTOCOL]: Update this header on change, then check AGENTS.md

from __future__ import annotations

import argparse
import asyncio
from base64 import b64encode
from contextlib import redirect_stdout
import json
import logging
import math
from pathlib import Path
import platform
import re
import resource
from secrets import token_hex
import socket
import sys
from tempfile import TemporaryDirectory
from time import perf_counter_ns, process_time_ns, time_ns
from types import SimpleNamespace
from unittest.mock import patch

import httpx
import uvicorn
from cryptography.hazmat.primitives.asymmetric import ec

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

with redirect_stdout(sys.stderr):
    from app.local_runtime.broker_session import BrokerSession
    from app.local_runtime.workspace import read_workspace, write_workspace
    from app.main import _create_desktop_app
    from tests.test_danie_counter_intake import frame_for
    from tests.test_danie_endpoint_flow import _register


ROUTE = "/desktop/v1/danie/counters"
INTERVAL_MS = 2000


def distribution(samples):
    ordered = sorted(samples)
    return {"count": len(samples), **{
        f"{name}_ms": round(ordered[math.ceil(fraction * len(ordered)) - 1] / 1_000_000, 3)
        for name, fraction in (("p50", .5), ("p95", .95), ("max", 1))
    }}


async def send(client, payload, *, status=200):
    began = perf_counter_ns()
    response = await client.post(ROUTE, json=payload)
    elapsed = perf_counter_ns() - began
    if response.status_code != status:
        code = response.json().get("error", {}).get("code", "no_error_code")
        raise RuntimeError(f"Counter route returned {response.status_code}, expected {status} ({code}).")
    return response.json(), elapsed


async def signed_batch(client, runtime, peers, sequence, first_start):
    start = first_start + (sequence - 1) * INTERVAL_MS
    challenges = await asyncio.gather(*(send(client, {
        "operation": "challenge", "endpoint_id": peer.endpoint_id,
    }) for peer, _ in peers))
    reports = []
    for (peer, key), (challenge, _) in zip(peers, challenges, strict=True):
        raw, _ = frame_for(
            endpoint_id=peer.endpoint_id, signer=key, fingerprint=peer.fingerprint, sequence=sequence,
            counts=(100, 200, 6000, 12000), start_ms=start, end_ms=start + INTERVAL_MS,
            nonce=bytes.fromhex(challenge["nonce"]), issued=challenge["issued_at_ms"],
            expires=challenge["expires_at_ms"], principal=runtime.principal,
        )
        reports.append({"operation": "submit", "session_id": challenge["session_id"],
                        "frame": b64encode(raw).decode("ascii")})
    return reports


def verify_receipt(receipt, report, sequence):
    if (receipt["sequence"] != sequence or receipt["session_id"] != report["session_id"]
        or receipt["duplicated"] is not False):
        raise RuntimeError("Counter route changed the signed receipt scope or replay state.")


async def saturation(client, app, peers, reports, sequence, expected_rows, closed_response):
    database = app.state.workspace_database
    occupied = app.state.danie_runtime.counter_admission
    with write_workspace(database) as connection:
        connection.execute("BEGIN IMMEDIATE")
        leader = asyncio.create_task(send(client, reports[0]))
        cancelled_while_waiting = None
        try:
            async with asyncio.timeout(2):
                while peers[0][0].endpoint_id not in occupied._endpoints:
                    if leader.done():
                        leader.result()
                        raise RuntimeError("The held writer unexpectedly committed.")
                    await asyncio.sleep(.001)
            if len(reports) > 1:
                endpoint = peers[1][0].endpoint_id
                waiting_client = asyncio.create_task(send(client, reports[1]))
                try:
                    async with asyncio.timeout(2):
                        while endpoint not in occupied._endpoints:
                            if waiting_client.done():
                                waiting_client.result()
                                raise RuntimeError("The waiting client did not hold a queue slot.")
                            await asyncio.sleep(.001)
                finally:
                    waiting_client.cancel()
                    await asyncio.gather(waiting_client, return_exceptions=True)
                async with asyncio.timeout(2):
                    await closed_response.wait()
                cancelled_while_waiting = waiting_client.cancelled()
                if not cancelled_while_waiting or endpoint in occupied._endpoints:
                    raise RuntimeError("The waiting TCP client did not close before committing or timing out.")
            (busy, busy_ns), *waiting = await asyncio.gather(*(send(client, report, status=429) for report in reports))
            if busy["error"]["code"] != "counter_admission_busy":
                raise RuntimeError("The active endpoint did not receive backpressure.")
            if any(reply["error"]["code"] != "counter_admission_timeout" for reply, _ in waiting):
                raise RuntimeError("A queued peer did not receive the wait-cap outcome.")
            if connection.execute("SELECT count(*) FROM endpoint_counter_intervals").fetchone()[0] != expected_rows:
                raise RuntimeError("A rejected submission wrote a counter during saturation.")
        finally:
            connection.rollback()
            first, _ = await leader

    verify_receipt(first, reports[0], sequence)
    replay, _ = await send(client, reports[0])
    if replay != {**first, "duplicated": True}:
        raise RuntimeError("The exact retry did not recover the original durable receipt.")
    recovered = await asyncio.gather(*(send(client, report) for report in reports[1:]))
    for (receipt, _), report in zip(recovered, reports[1:], strict=True):
        verify_receipt(receipt, report, sequence)
    return {
        "busy": distribution([busy_ns]),
        "queue_timeout": distribution([ns for _, ns in waiting]) if waiting else None,
        "during_lock_commits": 0,
        "cancelled_while_waiting": cancelled_while_waiting,
        "unique_commits_after_release": len(reports),
        "same_receipt_on_exact_replay": True,
    }


async def workload(client, app, peer_count, samples, closed_response):
    runtime = app.state.danie_runtime
    database = app.state.workspace_database
    first_start = time_ns() // 1_000_000 - (samples + 2) * INTERVAL_MS
    peers = []
    with write_workspace(database) as connection:
        for _ in range(peer_count):
            key = ec.generate_private_key(ec.SECP256R1())
            peer = _register(connection, runtime.principal, key, first_start)
            for action in ("authorize_host", "authorize_endpoint"):
                runtime.authorize(connection, peer.endpoint_id, action, os_permission="granted",
                                  source_state="counter_only", now_ms=first_start)
            peers.append((peer, key))

    latencies = [[] for _ in peers]
    unique_ids = set()
    for sequence in range(1, samples + 1):
        reports = await signed_batch(client, runtime, peers, sequence, first_start)
        results = await asyncio.gather(*(send(client, report) for report in reports))
        for (receipt, elapsed), report, values in zip(results, reports, latencies, strict=True):
            verify_receipt(receipt, report, sequence)
            unique_ids.add(receipt["evidence_id"])
            values.append(elapsed)
    if len(unique_ids) != samples * peer_count:
        raise RuntimeError("Normal admission omitted or reused evidence IDs.")

    reports = await signed_batch(client, runtime, peers, samples + 1, first_start)
    report = await saturation(client, app, peers, reports, samples + 1, samples * peer_count, closed_response)
    with read_workspace(database) as connection:
        counts = [row[0] for row in connection.execute(
            "SELECT count(*) FROM endpoint_counter_intervals GROUP BY endpoint_id"
        )]
        quick_check = connection.execute("PRAGMA quick_check").fetchone()[0]
    if quick_check != "ok" or counts != [samples + 1] * peer_count:
        raise RuntimeError("Recovery changed persistence, exact counts or peer fairness.")
    return {
        "offered_normal": peer_count * samples,
        "committed_normal": len(unique_ids),
        "ack_latency": distribution([elapsed for values in latencies for elapsed in values]),
        "per_peer_ack_latency": [distribution(values) for values in latencies],
        "saturation": report,
        "sqlite_quick_check": quick_check,
        "committed_final": sum(counts),
    }


async def measure(peer_count, samples):
    with TemporaryDirectory(prefix="drishti-counter-ingress-") as scratch, socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(16)
        broker = BrokerSession(generation=1, token=token_hex(32))
        app = _create_desktop_app(broker)
        closed_response = asyncio.Event()

        async def observe_response(scope, receive, send_message):
            async def forward(message):
                if message["type"] == "http.response.start" and message["status"] == 499:
                    closed_response.set()
                await send_message(message)

            await app(scope, receive, forward)

        server = uvicorn.Server(uvicorn.Config(
            observe_response, log_level="critical", access_log=False, timeout_keep_alive=1, interface="asgi3",
        ))
        with patch("app.main.get_settings", return_value=SimpleNamespace(desktop_data_root=Path(scratch).resolve())):
            task = asyncio.create_task(server.serve(sockets=[listener]))
            started, cpu = perf_counter_ns(), process_time_ns()
            try:
                async with asyncio.timeout(10):
                    while not server.started:
                        if task.done():
                            task.result()
                            raise RuntimeError("The local broker failed to start.")
                        await asyncio.sleep(.01)
                address = f"http://127.0.0.1:{listener.getsockname()[1]}"
                async with httpx.AsyncClient(base_url=address, trust_env=False, timeout=5, headers={
                    "Authorization": f"Bearer {broker.token}", "X-Drishti-Generation": str(broker.generation),
                }) as client:
                    results = await workload(client, app, peer_count, samples, closed_response)
            finally:
                server.should_exit = True
                await asyncio.wait_for(task, 10)
        return {**results, "wall_ms": (perf_counter_ns() - started) / 1_000_000,
                "process_cpu_ms": (process_time_ns() - cpu) / 1_000_000,
                "process_peak_rss_bytes": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
                * (1 if sys.platform == "darwin" else 1024)}


def main():
    parser = argparse.ArgumentParser(description=__doc__ or "Measure synthetic signed counter loopback admission.")
    parser.add_argument("--source-tree", required=True)
    parser.add_argument("--peers", type=int, choices=(1, 4), required=True)
    parser.add_argument("--samples", type=int, default=64)
    args = parser.parse_args()
    if not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", args.source_tree) or not 1 <= args.samples <= 64:
        parser.error("Supply a full source tree digest and 1 through 64 samples per peer.")
    logging.getLogger("httpx").setLevel(logging.WARNING)
    return {"schema": "danie-counter-ingress-measurement-v1", "source_tree": args.source_tree,
            "platform": {"system": platform.system(), "release": platform.release(), "architecture": platform.machine()},
            "scope": "synthetic private loopback HTTP and SQLite", "peers": args.peers,
            "samples_per_peer": args.samples, **asyncio.run(measure(args.peers, args.samples))}


if __name__ == "__main__":
    print(json.dumps(main(), indent=2, sort_keys=True))
