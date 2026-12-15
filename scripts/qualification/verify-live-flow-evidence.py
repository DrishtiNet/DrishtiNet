"""Validate one redacted BPF qualification record from UTF-8 stdin.

[INPUT]: Run with Python 3 and pass --candidate-id, --candidate-sha256,
  --artifact-kind (app or installer), --target-os, and --target-arch from
  the qualification run's expected candidate. Use the exact OS release and
  build as one token, such as macos-26.1-25B78, and the target architecture,
  such as arm64. Read one JSON object of at most 64 KiB from stdin.

  The record has schema_version (integer 1), candidate_id, candidate_sha256
  (64 hex digits), artifact_kind, target_os, target_arch, and checks. The
  five identity fields must match the arguments. SHA-256 hex is case
  insensitive. Target tokens allow ASCII letters, digits, dots, underscores
  and hyphens. Other IDs omit dots. All tokens are 1–64 characters and start
  with a letter or digit.

  checks contains these four separately recorded outcomes. Each bullet names
  the boolean observations required for a pass.

  - permission_denial (M02/M06): bpf_permission_denied, capture_stayed_off,
    workspace_remained_usable.
  - consented_controlled_capture (M02/M06): os_access_granted,
    native_capture_consented, controlled_fixture_used, scoped_metadata_observed.
  - stop_or_revoke (M02/M05): collection_stopped, live_window_cleared,
    stale_publication_absent.
  - reopen_committed_history (M05/M06): native_storage_consented,
    committed_windows_reopened, capture_off, uncommitted_windows_absent.

  Each check has candidate_id (matching the record), outcome (pending, pass,
  blocked, or fail), started_at and ended_at (UTC YYYY-MM-DDTHH:MM:SSZ or both
  null), observations (an object of booleans from the list above),
  evidence_ids (a list of up to 32 distinct opaque IDs), and blocker_id
  (an opaque ID for blocked, null otherwise). Pass and fail require a time
  range and at least one evidence ID specific to that check. Pass requires
  every listed observation to be true. Other outcomes can record partial
  observations. Use pending for unrecorded outcomes and blocked when the
  source, permission, or fixture prevents completion.

  Maintain a reviewer-accessible index that maps evidence IDs to specific
  redacted observations, such as the permission error, controlled fixture
  run, stop or revoke action, or committed history reopen. Map blocker IDs
  to the missing prerequisite. Keep raw logs, traffic, paths, and URLs out
  of the record. Unknown fields and duplicate JSON keys are invalid.

[OUTPUT]: JSON with decision and the four recorded outcomes. Exit 0 means
  eligible_for_maintainer_review. Exit 1 means blocked by a pending, blocked,
  or failed outcome. Exit 2 means invalid input or invocation. Invalid record
  errors are reported as JSON. Invocation errors go to stderr.
[POS]: Read-only qualification record gate. The reviewer checks the artifact
  hash, resolves references, and authenticates the observations independently.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

import argparse
from collections import Counter
from datetime import datetime
import json
import re
import sys


MAX_RECORD_BYTES = 64 * 1024
MAX_EVIDENCE_IDS = 32
OPAQUE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")
TARGET_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
SHA256 = re.compile(r"[0-9A-Fa-f]{64}")
UTC_TIMESTAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
IDENTITY_FIELDS = (
    "candidate_id", "candidate_sha256", "artifact_kind", "target_os", "target_arch"
)
CHECK_FIELDS = (
    "candidate_id", "outcome", "started_at", "ended_at", "observations",
    "evidence_ids", "blocker_id",
)
REQUIRED_OBSERVATIONS = {
    "permission_denial": (
        "bpf_permission_denied", "capture_stayed_off", "workspace_remained_usable",
    ),
    "consented_controlled_capture": (
        "os_access_granted", "native_capture_consented", "controlled_fixture_used",
        "scoped_metadata_observed",
    ),
    "stop_or_revoke": (
        "collection_stopped", "live_window_cleared", "stale_publication_absent",
    ),
    "reopen_committed_history": (
        "native_storage_consented", "committed_windows_reopened", "capture_off",
        "uncommitted_windows_absent",
    ),
}


class RecordError(ValueError):
    """Validation error that excludes values from the record."""


def unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise RecordError("duplicate JSON key")
    return result


def require_object(value: object, fields: tuple[str, ...], label: str) -> dict:
    if not isinstance(value, dict) or value.keys() != set(fields):
        raise RecordError(f"{label} must contain exactly {', '.join(fields)}")
    return value


def matches(value: object, pattern: re.Pattern[str]) -> bool:
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def validate_identity(record: dict, expected: argparse.Namespace) -> None:
    for field in IDENTITY_FIELDS:
        actual = record[field]
        wanted = getattr(expected, field)
        if field == "candidate_sha256":
            equal = matches(actual, SHA256) and actual.lower() == wanted.lower()
        else:
            equal = actual == wanted
        if not equal:
            raise RecordError(f"record {field} does not match the expected candidate")


def validate_interval(started: object, ended: object, outcome: str, check_id: str) -> None:
    if started is None and ended is None and outcome in ("pending", "blocked"):
        return
    if matches(started, UTC_TIMESTAMP) and matches(ended, UTC_TIMESTAMP):
        try:
            start_time = datetime.strptime(started, "%Y-%m-%dT%H:%M:%SZ")
            end_time = datetime.strptime(ended, "%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            pass
        else:
            if start_time <= end_time:
                return
    raise RecordError(f"{check_id} requires an ordered UTC time range")


def validate_check(value: object, check_id: str, candidate_id: str) -> tuple[str, list[str]]:
    check = require_object(value, CHECK_FIELDS, check_id)
    if check["candidate_id"] != candidate_id:
        raise RecordError(f"{check_id} candidate_id does not match the record")
    outcome = check["outcome"]
    if outcome not in ("pending", "pass", "blocked", "fail"):
        raise RecordError(f"{check_id} has an invalid outcome")
    validate_interval(check["started_at"], check["ended_at"], outcome, check_id)

    blocker_id = check["blocker_id"]
    if outcome == "blocked" and not matches(blocker_id, OPAQUE_ID):
        raise RecordError(f"{check_id} blocked outcome requires an opaque blocker_id")
    if outcome != "blocked" and blocker_id is not None:
        raise RecordError(f"{check_id} requires blocker_id to be null for {outcome}")

    observations = check["observations"]
    required = REQUIRED_OBSERVATIONS[check_id]
    if not isinstance(observations, dict) or any(
        name not in required or type(observed) is not bool
        for name, observed in observations.items()
    ):
        raise RecordError(f"{check_id} observations must use the documented boolean fields")
    if outcome == "pass" and not all(observations.get(name) is True for name in required):
        raise RecordError(f"{check_id} pass requires all documented observations to be true")

    evidence_ids = check["evidence_ids"]
    if (
        not isinstance(evidence_ids, list)
        or len(evidence_ids) > MAX_EVIDENCE_IDS
        or not all(matches(evidence_id, OPAQUE_ID) for evidence_id in evidence_ids)
        or len(evidence_ids) != len(set(evidence_ids))
    ):
        raise RecordError(f"{check_id} evidence_ids must contain up to 32 distinct opaque IDs")
    return outcome, evidence_ids


def validate_record(raw: bytes, expected: argparse.Namespace) -> dict[str, str]:
    if len(raw) > MAX_RECORD_BYTES:
        raise RecordError("record exceeds 64 KiB")
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)
    except RecordError:
        raise
    except (ValueError, RecursionError):
        raise RecordError("record must be valid UTF-8 JSON") from None

    record = require_object(value, ("schema_version", *IDENTITY_FIELDS, "checks"), "record")
    version = record["schema_version"]
    if type(version) is not int or version != 1:
        raise RecordError("schema_version must be integer 1")
    validate_identity(record, expected)

    checks = require_object(record["checks"], tuple(REQUIRED_OBSERVATIONS), "checks")
    results = {
        check_id: validate_check(check, check_id, record["candidate_id"])
        for check_id, check in checks.items()
    }
    ref_counts = Counter(ref for _, references in results.values() for ref in references)
    for check_id, (outcome, evidence_ids) in results.items():
        if outcome in ("pass", "fail") and not any(ref_counts[ref] == 1 for ref in evidence_ids):
            raise RecordError(f"{check_id} {outcome} requires a check-specific evidence ID")
    return {check_id: outcome for check_id, (outcome, _) in results.items()}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0], allow_abbrev=False)
    parser.add_argument("--candidate-id", required=True)
    parser.add_argument("--candidate-sha256", required=True)
    parser.add_argument("--artifact-kind", choices=("app", "installer"), required=True)
    parser.add_argument("--target-os", required=True)
    parser.add_argument("--target-arch", required=True)
    expected = parser.parse_args()
    if not matches(expected.candidate_id, OPAQUE_ID):
        parser.error("--candidate-id must be an opaque ID")
    if not matches(expected.candidate_sha256, SHA256):
        parser.error("--candidate-sha256 must have 64 hexadecimal characters")
    if not all(matches(target, TARGET_ID) for target in (expected.target_os, expected.target_arch)):
        parser.error("--target-os and --target-arch must be target tokens")

    try:
        outcomes = validate_record(sys.stdin.buffer.read(MAX_RECORD_BYTES + 1), expected)
    except (RecordError, OSError) as error:
        message = str(error) if isinstance(error, RecordError) else "could not read stdin"
        print(json.dumps({"decision": "invalid", "error": message}))
        return 2

    eligible = all(outcome == "pass" for outcome in outcomes.values())
    decision = "eligible_for_maintainer_review" if eligible else "blocked"
    print(json.dumps({"decision": decision, "outcomes": outcomes}))
    return 0 if eligible else 1


if __name__ == "__main__":
    sys.exit(main())
