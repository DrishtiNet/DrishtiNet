"""Validate one redacted L21 pilot feedback record from UTF-8 stdin.

[INPUT]: A JSON object of at most 4 KiB with exactly these fields.
  schema_version: integer 1.
  pilot_ref, device_ref, case_ref: opaque UUIDv4 aliases for the pilot,
    authorized device, and feedback case.
  candidate_sha256: 64 hexadecimal characters for the candidate digest.
  affected_workflow: install, onboarding, monitoring, import, fixture_import, workspace,
    forecast, evidence_graph, simulation, report_export, backup_restore,
    diagnostics, update, or uninstall.
  outcome: pass, fail, or blocked.
  evidence_refs: a list of zero to 32 opaque UUIDv4 aliases.
  Write UUIDs in hyphenated form. Assign random aliases for feedback. Keep
  account IDs, device or workspace IDs, and credentials out of these fields.
  Duplicate JSON keys are invalid.
[OUTPUT]: validate_record returns metadata with lowercase UUIDs and digest.
  The CLI writes one JSON object to stdout on success (exit 0). Invalid
  input or invocation yields a value-free error on stderr (exit 2).
[POS]: Local feedback intake. Alias provenance and evidence content require
  human review. Keep richer redacted notes separately for that review.
[PROTOCOL]: Update this header on change, then check AGENTS.md

Usage: python3 scripts/pilot/feedback_record.py < record.json
"""

import json
import re
import sys


MAX_RECORD_BYTES = 4 * 1024
MAX_EVIDENCE_REFS = 32
FIELDS = (
    "schema_version",
    "pilot_ref",
    "candidate_sha256",
    "device_ref",
    "case_ref",
    "affected_workflow",
    "outcome",
    "evidence_refs",
)
WORKFLOWS = (
    "install",
    "onboarding",
    "monitoring",
    "import",
    "fixture_import",
    "workspace",
    "forecast",
    "evidence_graph",
    "simulation",
    "report_export",
    "backup_restore",
    "diagnostics",
    "update",
    "uninstall",
)
OUTCOMES = ("pass", "fail", "blocked")
UUID4 = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}", re.ASCII | re.IGNORECASE)
SHA256 = re.compile(r"[0-9a-fA-F]{64}")


class RecordError(ValueError):
    """An invalid record or invocation with no input values in the message."""


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise RecordError("duplicate JSON key")
    return result


def _normalize_ref(value: object, field: str) -> str:
    if not isinstance(value, str) or UUID4.fullmatch(value) is None:
        raise RecordError(f"{field} must be a hyphenated UUIDv4 alias")
    return value.lower()


def validate_record(raw: bytes) -> dict[str, object]:
    """Return normalized metadata or raise RecordError for an invalid record."""
    if len(raw) > MAX_RECORD_BYTES:
        raise RecordError("record exceeds 4 KiB")
    try:
        record = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
    except RecordError:
        raise
    except (ValueError, RecursionError):
        raise RecordError("record must be valid UTF-8 JSON") from None

    if not isinstance(record, dict) or record.keys() != set(FIELDS):
        raise RecordError("record must be an object with exactly the schema fields")
    version = record["schema_version"]
    if type(version) is not int or version != 1:
        raise RecordError("schema_version must be integer 1")
    candidate = record["candidate_sha256"]
    if not isinstance(candidate, str) or SHA256.fullmatch(candidate) is None:
        raise RecordError("candidate_sha256 must have 64 hexadecimal characters")
    workflow = record["affected_workflow"]
    if workflow not in WORKFLOWS:
        raise RecordError("affected_workflow has an invalid value")
    outcome = record["outcome"]
    if outcome not in OUTCOMES:
        raise RecordError("outcome has an invalid value")
    evidence = record["evidence_refs"]
    if not isinstance(evidence, list) or len(evidence) > MAX_EVIDENCE_REFS:
        raise RecordError("evidence_refs must be a list of up to 32 aliases")

    return {
        "schema_version": 1,
        "pilot_ref": _normalize_ref(record["pilot_ref"], "pilot_ref"),
        "candidate_sha256": candidate.lower(),
        "device_ref": _normalize_ref(record["device_ref"], "device_ref"),
        "case_ref": _normalize_ref(record["case_ref"], "case_ref"),
        "affected_workflow": workflow,
        "outcome": outcome,
        "evidence_refs": [_normalize_ref(ref, "each evidence_refs entry") for ref in evidence],
    }


def main() -> int:
    try:
        if len(sys.argv) != 1:
            raise RecordError("provide one JSON record on stdin without arguments")
        record = validate_record(sys.stdin.buffer.read(MAX_RECORD_BYTES + 1))
    except RecordError as error:
        print(error, file=sys.stderr)
        return 2
    except OSError:
        print("could not read stdin", file=sys.stderr)
        return 2

    print(json.dumps(record))
    return 0


if __name__ == "__main__":
    sys.exit(main())
