#!/usr/bin/env python3
# [INPUT]: The DANIE renewal fixtures and an explicit isolated source tree identity.
# [OUTPUT]: Redacted elapsed time, process CPU and peak memory for local signed lease admission and fleet reads.
# [POS]: Measures disposable SQLite workspaces under synthetic broker clocks. Uses no live devices or providers.
# [PROTOCOL]: Update this header on change, then check AGENTS.md

from __future__ import annotations

import argparse
import json
import math
from pathlib import Path
import platform
import resource
import sys
from time import perf_counter_ns, process_time_ns

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from app.local_runtime.danie_runtime.fleet import read_fleet_coverage
from app.local_runtime.danie_runtime.monitoring_renewal import run
from tests.test_danie_monitoring_renewal import MonitoringRenewalTests, _NOW


def _scaled(values):
    samples = sorted(values)
    def at(ratio):
        return round(samples[math.ceil(len(samples) * ratio) - 1] / 1_000_000, 3)
    return {"count": len(samples), "p50_ms": at(.5), "p95_ms": at(.95), "p99_ms": at(.99),
            "max_ms": at(1)}


def measure(samples):
    stages = {name: [] for name in (
        "workspace_create_and_migrate", "counter_offer_and_commit", "flow_offer_and_commit",
        "counter_renewal_and_ack_replay", "flow_renewal_and_ack_replay", "fleet_read",
    )}
    started_cpu = process_time_ns()

    def elapsed(name, callback):
        started = perf_counter_ns()
        result = callback()
        stages[name].append(perf_counter_ns() - started)
        return result

    for _ in range(samples):
        fixture = MonitoringRenewalTests()
        try:
            elapsed("workspace_create_and_migrate", fixture.setUp)
            selectors = {name: fixture.selector(name, getattr(fixture, name)()) for name in ("counter", "flow")}
            for name, selector in selectors.items():
                lease = elapsed(f"{name}_offer_and_commit", lambda: fixture.start(selector))
                def renew():
                    offer = fixture.offer(selector, 31_000, prior_lease_id=lease["lease_id"])
                    proof = fixture.proof(offer)
                    accepted = run(fixture.db, fixture.runtime, proof, _NOW + 31_001)
                    replay = run(fixture.db, fixture.runtime, proof, _NOW + 31_002)
                    if accepted != replay or replay["renewal_generation"] != 1:
                        raise RuntimeError("renewal receipt replay did not converge")
                elapsed(f"{name}_renewal_and_ack_replay", renew)
            fixture.db.execute("BEGIN")
            try:
                snapshot = elapsed("fleet_read", lambda: read_fleet_coverage(fixture.db, fixture.runtime, _NOW + 31_003))
                if snapshot["coverage"]["total_devices"] != 1:
                    raise RuntimeError("fleet fixture lost its enrolled device")
            finally:
                fixture.db.rollback()
        finally:
            fixture.doCleanups()
    usage = resource.getrusage(resource.RUSAGE_SELF)
    return {
        "workload": "one_disposable_sqlite_workspace_and_one_enrolled_peer_per_sample",
        "timing": "signing, validation, and commit included; network and UI excluded",
        "sample_type": "synthetic",
        "process_cpu_ms": round((process_time_ns() - started_cpu) / 1_000_000, 3),
        "process_max_rss_bytes": usage.ru_maxrss * (1 if sys.platform == "darwin" else 1024),
        "stages": {name: _scaled(values) for name, values in stages.items()},
    }


def main():
    cli = argparse.ArgumentParser(description=__doc__ or "Measure synthetic DANIE renewal admission")
    cli.add_argument("--source-tree", required=True)
    cli.add_argument("--samples", type=int, default=24)
    args = cli.parse_args()
    if not 1 <= args.samples <= 64 or len(args.source_tree) not in (40, 64) or any(
        character not in "0123456789abcdef" for character in args.source_tree
    ):
        cli.error("provide a hexadecimal source tree and 1 to 64 samples")
    result = measure(args.samples)
    print(json.dumps({"schema": "danie-renewal-measurement-v1", "source_tree": args.source_tree,
                      "environment": {"platform": platform.platform(), "machine": platform.machine(),
                                      "python": platform.python_version()}, **result}, sort_keys=True))


if __name__ == "__main__":
    main()
