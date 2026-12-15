"""Summarize redacted process samples as aggregate JSON.

[INPUT]: Reads version 1 JSONL rows from a bounded local regular file.
[OUTPUT]: Writes per-role sample counts, sampled RSS maxima and CPU percentiles.
[POS]: Produces L19 profiling evidence for release qualification.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

import argparse
import json
import math
import os
import stat
import sys


SCHEMA_VERSION = 1
MAX_INPUT_BYTES = 16 * 1024 * 1024
MAX_ROW_BYTES = 4096
ROLES = ("app", "engine")
FIELDS = {
    "schema_version", "sample_index", "elapsed_ms", "process", "status",
    "rss_bytes", "cpu_percent",
}


class ProfileError(ValueError):
    """A fixed error suitable for redacted diagnostics."""


def _unique_fields(pairs):
    row = {}
    for key, value in pairs:
        if key in row:
            raise ValueError
        row[key] = value
    return row


def _is_count(value):
    return type(value) is int and value >= 0


def _is_measurement(value):
    return _is_count(value) or (
        type(value) is float and math.isfinite(value) and value >= 0
    )


def _parse_row(line):
    try:
        row = json.loads(line.decode("utf-8"), object_pairs_hook=_unique_fields)
    except (ValueError, RecursionError) as exc:
        raise ProfileError("invalid_sample") from exc

    if (
        not isinstance(row, dict)
        or row.keys() != FIELDS
        or type(row["schema_version"]) is not int
        or row["schema_version"] != SCHEMA_VERSION
        or not _is_count(row["sample_index"])
        or not _is_measurement(row["elapsed_ms"])
        or row["process"] not in ROLES
        or row["status"] not in ("observed", "unavailable")
    ):
        raise ProfileError("invalid_sample")

    rss, cpu = row["rss_bytes"], row["cpu_percent"]
    if row["status"] == "observed":
        if not _is_count(rss) or not _is_measurement(cpu):
            raise ProfileError("invalid_sample")
    elif rss is not None or cpu is not None:
        raise ProfileError("invalid_sample")
    return row


def _open_input(path, flags):
    return os.open(path, flags | getattr(os, "O_NONBLOCK", 0))


def _read_rows(path):
    try:
        with open(path, "rb", opener=_open_input) as source:
            metadata = os.fstat(source.fileno())
            if not stat.S_ISREG(metadata.st_mode):
                raise ProfileError("input_unreadable")
            if metadata.st_size > MAX_INPUT_BYTES:
                raise ProfileError("input_too_large")

            total_bytes = 0
            while line := source.readline(MAX_ROW_BYTES + 1):
                total_bytes += len(line)
                if total_bytes > MAX_INPUT_BYTES:
                    raise ProfileError("input_too_large")
                if len(line) > MAX_ROW_BYTES:
                    raise ProfileError("sample_too_large")
                yield _parse_row(line)
    except OSError as exc:
        raise ProfileError("input_unreadable") from exc


def _nearest_rank(sorted_values, percentile):
    if not sorted_values:
        return None
    rank = (len(sorted_values) * percentile + 99) // 100
    return sorted_values[rank - 1]


def summarize(path):
    observed = {role: [] for role in ROLES}
    unavailable = dict.fromkeys(ROLES, 0)
    seen = set()
    for row in _read_rows(path):
        role = row["process"]
        pair = (row["sample_index"], role)
        if pair in seen:
            raise ProfileError("duplicate_sample")
        seen.add(pair)

        if row["status"] == "observed":
            observed[role].append((row["rss_bytes"], row["cpu_percent"]))
        else:
            unavailable[role] += 1

    processes = {}
    for role, samples in observed.items():
        cpu_values = sorted(cpu for _, cpu in samples)
        processes[role] = {
            "status": "observed" if samples else "unavailable",
            "observed_samples": len(samples),
            "unavailable_samples": unavailable[role],
            "max_sampled_rss_bytes": max((rss for rss, _ in samples), default=None),
            "p50_cpu_percent": _nearest_rank(cpu_values, 50),
            "p95_cpu_percent": _nearest_rank(cpu_values, 95),
        }

    return {
        "schema_version": SCHEMA_VERSION,
        "cpu_percentile_rule": "nearest_rank",
        "processes": processes,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("profile", help="Path to the redacted JSONL sample file")
    args = parser.parse_args()
    try:
        summary = summarize(args.profile)
    except ProfileError as exc:
        print(exc, file=sys.stderr)
        return 1

    print(json.dumps(summary, allow_nan=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
