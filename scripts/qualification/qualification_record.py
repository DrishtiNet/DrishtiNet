"""Validate one redacted L19 qualification record from UTF-8 stdin.

[INPUT]: A JSON object of at most 64 KiB with exactly these fields.
  schema_version: integer 1.
  candidate_sha256: 64 hexadecimal characters.
  reference_hardware_id: opaque ID assigned to the reference hardware.
  checks: object keyed by capacity_a, capacity_b, capacity_c, offline,
    recovery, native_e2e, and security. Each value is an object with exactly
    outcome (pending, pass, blocked, or fail) and evidence_ids (a list of up
    to 32 opaque IDs). Pass and fail require at least one evidence ID.
  unresolved_findings: list of up to 128 objects with exactly id (an opaque
    ID) and severity (low, medium, high, or critical).
  Opaque IDs are 1–64 ASCII letters, digits, underscores, or hyphens and
  start with a letter or digit. Assign IDs independently of credentials,
  paths, URLs, logs, and sample data. Duplicate JSON keys are invalid.

[OUTPUT]: A JSON object with decision (blocked or
  eligible_for_maintainer_review) and a list of blocker messages. Exit 0
  means eligible, 1 means a valid but blocked record, and 2 means invalid
  input or invocation (also blocked).
[POS]: L19 record gate before maintainer review. Evidence IDs are validated
  as tokens. The maintainer verifies the underlying evidence separately.
[PROTOCOL]: Update this header on change, then check AGENTS.md

Usage: python3 scripts/qualification/qualification_record.py < record.json
"""

import json
import re
import sys


MAX_RECORD_BYTES = 64 * 1024
MAX_EVIDENCE_IDS = 32
MAX_FINDINGS = 128
REQUIRED_CHECKS = (
    "capacity_a",
    "capacity_b",
    "capacity_c",
    "offline",
    "recovery",
    "native_e2e",
    "security",
)
OUTCOMES = ("pending", "pass", "blocked", "fail")
SEVERITIES = ("low", "medium", "high", "critical")
OPAQUE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")
SHA256 = re.compile(r"[0-9a-fA-F]{64}")


class RecordError(ValueError):
    """A schema error whose message contains no record values."""


def unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise RecordError("duplicate JSON key")
    return result


def require_object(
    value: object, fields: tuple[str, ...], label: str
) -> dict[str, object]:
    if not isinstance(value, dict) or value.keys() != set(fields):
        raise RecordError(f"{label} must be an object with fields {', '.join(fields)}")
    return value


def is_opaque_id(value: object) -> bool:
    return isinstance(value, str) and OPAQUE_ID.fullmatch(value) is not None


def validate_record(raw: bytes) -> list[str]:
    """Return release blockers for a valid record. Raise RecordError otherwise."""
    if len(raw) > MAX_RECORD_BYTES:
        raise RecordError("record exceeds 64 KiB")
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)
    except RecordError:
        raise
    except (ValueError, RecursionError):
        raise RecordError("record must be valid UTF-8 JSON") from None

    record = require_object(
        value,
        (
            "schema_version",
            "candidate_sha256",
            "reference_hardware_id",
            "checks",
            "unresolved_findings",
        ),
        "record",
    )
    version = record["schema_version"]
    if type(version) is not int or version != 1:
        raise RecordError("schema_version must be integer 1")
    candidate = record["candidate_sha256"]
    if not isinstance(candidate, str) or SHA256.fullmatch(candidate) is None:
        raise RecordError("candidate_sha256 must have 64 hexadecimal characters")
    if not is_opaque_id(record["reference_hardware_id"]):
        raise RecordError("reference_hardware_id must be an opaque ID")

    blockers = []
    checks = require_object(record["checks"], REQUIRED_CHECKS, "checks")
    for check_id in REQUIRED_CHECKS:
        check = require_object(checks[check_id], ("outcome", "evidence_ids"), check_id)
        outcome = check["outcome"]
        if outcome not in OUTCOMES:
            raise RecordError(f"{check_id} has an invalid outcome")
        evidence_ids = check["evidence_ids"]
        if not isinstance(evidence_ids, list) or len(evidence_ids) > MAX_EVIDENCE_IDS:
            raise RecordError(f"{check_id} evidence_ids must be a list of up to 32 IDs")
        if not all(is_opaque_id(evidence_id) for evidence_id in evidence_ids):
            raise RecordError(f"{check_id} evidence_ids must contain opaque IDs")
        if outcome in ("pass", "fail") and not evidence_ids:
            raise RecordError(f"{check_id} requires evidence for outcome {outcome}")
        if outcome != "pass":
            blockers.append(f"{check_id} outcome is {outcome}")

    findings = record["unresolved_findings"]
    if not isinstance(findings, list) or len(findings) > MAX_FINDINGS:
        raise RecordError("unresolved_findings must be a list of up to 128 findings")
    blocking_severities = set()
    for value in findings:
        finding = require_object(value, ("id", "severity"), "unresolved finding")
        if not is_opaque_id(finding["id"]):
            raise RecordError("unresolved finding id must be an opaque ID")
        severity = finding["severity"]
        if severity not in SEVERITIES:
            raise RecordError("unresolved finding has an invalid severity")
        if severity in ("high", "critical"):
            blocking_severities.add(severity)
    for severity in sorted(blocking_severities):
        blockers.append(f"unresolved {severity} findings")
    return blockers


def main() -> int:
    try:
        if len(sys.argv) != 1:
            raise RecordError("provide one JSON record on stdin without arguments")
        blockers = validate_record(sys.stdin.buffer.read(MAX_RECORD_BYTES + 1))
        exit_code = 1 if blockers else 0
    except RecordError as error:
        blockers = [str(error)]
        exit_code = 2
    except OSError:
        blockers = ["could not read stdin"]
        exit_code = 2

    decision = "blocked" if blockers else "eligible_for_maintainer_review"
    print(json.dumps({"decision": decision, "blockers": blockers}))
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
