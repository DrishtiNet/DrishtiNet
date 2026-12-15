"""
[INPUT]: Uses capture and leakage group IDs with a seed or verified timing ranges and frozen boundaries.
[OUTPUT]: Produces seeded legacy assignments or an ordered chronological split report.
[POS]: Keeps complete leakage groups in one offline evaluation partition.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

from collections.abc import Iterable, Sequence
from hashlib import sha256
import json
from typing import Literal, TypedDict


SPLIT_ALGORITHM_VERSION = "sha256-grouped-60-20-20-v1"
CHRONOLOGICAL_SPLIT_VERSION = "chronological-grouped-embargo-v1"
MAX_UTC_MS = 253_402_300_799_999
SplitName = Literal["development", "calibration", "holdout"]


class CaptureAssignment(TypedDict):
    capture_id: str
    leakage_group_id: str
    split: SplitName


class SplitReport(TypedDict):
    algorithm_version: str
    seed: int
    assignments: list[CaptureAssignment]


class ChronologyPolicy(TypedDict):
    development_cutoff_ms: int
    calibration_cutoff_ms: int
    embargo_ms: int


class ChronologicalCaptureAssignment(CaptureAssignment):
    first_observed_ms: int
    last_available_ms: int


class ChronologicalSplitReport(TypedDict):
    algorithm_version: str
    seed: int
    chronology: ChronologyPolicy
    assignments: list[ChronologicalCaptureAssignment]


def utc_milliseconds(value: object) -> bool:
    return type(value) is int and 0 <= value <= MAX_UTC_MS


def split_report_digest(report: object) -> str:
    encoded = json.dumps(report, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("ascii")
    return sha256(encoded).hexdigest()


def chronology_policy(value: object) -> ChronologyPolicy:
    if type(value) is not dict or value.keys() != ChronologyPolicy.__required_keys__:
        raise ValueError("Chronological split policy fields are invalid.")
    development, calibration, embargo = (
        value[key] for key in ("development_cutoff_ms", "calibration_cutoff_ms", "embargo_ms")
    )
    if not (all(utc_milliseconds(item) for item in (development, calibration, embargo))
            and 0 < development and development + embargo < calibration and calibration + embargo < MAX_UTC_MS):
        raise ValueError("Chronological split boundaries or embargo are invalid.")
    return {"development_cutoff_ms": development, "calibration_cutoff_ms": calibration, "embargo_ms": embargo}


def split_chronologically(
    entries: Iterable[tuple[str, str, int, int]], seed: int, policy: object,
) -> ChronologicalSplitReport:
    """Assign complete capture ranges using frozen UTC boundaries and embargoes.

    Each entry gives capture ID, leakage group ID, earliest input observation
    and latest label availability. Never place a capture across a boundary or
    inside an embargo. The seed is carried for review identity only.
    """
    if type(seed) is not int:
        raise ValueError("seed must be an integer")
    chronology = chronology_policy(policy)
    development = chronology["development_cutoff_ms"]
    calibration = chronology["calibration_cutoff_ms"]
    embargo = chronology["embargo_ms"]
    assignments: dict[str, ChronologicalCaptureAssignment] = {}
    group_splits: dict[str, SplitName] = {}
    for capture, group, first, last in entries:
        if any(not isinstance(value, str) or not value.strip() for value in (capture, group)):
            raise ValueError("capture IDs and leakage group IDs must be nonblank strings")
        if not (utc_milliseconds(first) and utc_milliseconds(last) and first < last):
            raise ValueError("Chronological capture range is invalid.")
        if capture in assignments:
            raise ValueError("duplicate capture ID")
        split: SplitName
        if last <= development:
            split = "development"
        elif first >= development + embargo and last <= calibration:
            split = "calibration"
        elif first >= calibration + embargo:
            split = "holdout"
        else:
            raise ValueError("Capture crosses a chronological boundary or embargo.")
        if group_splits.setdefault(group, split) != split:
            raise ValueError("Leakage group crosses chronological partitions.")
        assignments[capture] = {
            "capture_id": capture, "leakage_group_id": group, "split": split,
            "first_observed_ms": first, "last_available_ms": last,
        }
    if len(set(group_splits.values())) != 3:
        raise ValueError("development, calibration, and holdout each require a leakage group")
    return {
        "algorithm_version": CHRONOLOGICAL_SPLIT_VERSION, "seed": seed, "chronology": chronology,
        "assignments": [assignments[capture] for capture in sorted(assignments)],
    }


def split_captures(entries: Iterable[Sequence[str]], seed: int) -> SplitReport:
    """Assign (capture ID, leakage group ID) pairs and report them by capture ID.

    Use exact, case-sensitive IDs. The caller defines groups that contain all
    captures that must stay together to avoid leakage.

    Rank distinct groups by SHA-256 digest, breaking ties by group ID. Hash the
    seed as lowercase hexadecimal (minus sign only for negative seeds), a NUL
    byte, then the group ID as UTF-8 with surrogatepass. For n groups, the cutoffs at
    floor(3*n/5) and floor(4*n/5) give the 60/20/20 development, calibration,
    and holdout targets. These cutoffs use group counts, independent of size.

    Raise ValueError for a non-integer seed (including bool), malformed pairs,
    blank or non-string IDs, repeated capture IDs, or an empty partition.
    """
    if type(seed) is not int:
        raise ValueError("seed must be an integer")

    try:
        rows = iter(entries)
    except TypeError as exc:
        raise ValueError("entries must be an iterable of ID pairs") from exc

    groups_by_capture: dict[str, str] = {}
    for entry in rows:
        if not isinstance(entry, Sequence) or isinstance(entry, str) or len(entry) != 2:
            raise ValueError("each entry must be a (capture ID, leakage group ID) pair")
        capture_id, group_id = entry
        if any(not isinstance(value, str) or not value.strip() for value in (capture_id, group_id)):
            raise ValueError("capture IDs and leakage group IDs must be nonblank strings")
        if capture_id in groups_by_capture:
            raise ValueError("duplicate capture ID")
        groups_by_capture[capture_id] = group_id

    group_ids = set(groups_by_capture.values())
    group_count = len(group_ids)
    development_end = 3 * group_count // 5
    calibration_end = 4 * group_count // 5
    if not 0 < development_end < calibration_end < group_count:
        raise ValueError("development, calibration, and holdout each require a leakage group")

    seed_prefix = f"{seed:x}\0".encode("ascii")
    ranked_groups = sorted(
        group_ids,
        key=lambda group_id: (
            sha256(seed_prefix + group_id.encode("utf-8", "surrogatepass")).digest(),
            group_id,
        ),
    )
    partitions: tuple[tuple[SplitName, list[str]], ...] = (
        ("development", ranked_groups[:development_end]),
        ("calibration", ranked_groups[development_end:calibration_end]),
        ("holdout", ranked_groups[calibration_end:]),
    )
    splits_by_group: dict[str, SplitName] = {}
    for split, groups in partitions:
        for group_id in groups:
            splits_by_group[group_id] = split

    return {
        "algorithm_version": SPLIT_ALGORITHM_VERSION,
        "seed": seed,
        "assignments": [
            {
                "capture_id": capture_id,
                "leakage_group_id": group_id,
                "split": splits_by_group[group_id],
            }
            for capture_id, group_id in sorted(groups_by_capture.items())
        ],
    }
