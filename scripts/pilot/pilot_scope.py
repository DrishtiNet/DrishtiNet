"""Validate an offline L21 pilot scope record.

[INPUT]: Up to 64 KiB of UTF-8 JSON with exactly schema_version (integer 1),
pilot_id, candidate_sha256 (64 hex digits), and devices (1 to 128 entries).
Each device has exactly device_ref, authorization_ref, and allowed_workflows.
References are case-sensitive, independently assigned tokens of 1 to 64 ASCII
letters, digits, underscores, or hyphens, starting with a letter or digit.
Assign them independently of names, device identifiers, and contact details.
The evidence owner retains the authorization evidence. A single authorization
reference can cover several devices.

Each device lists one or more distinct local desktop workflows:
  fixture_import: import an offline fixture into a workspace.
  local_capture: capture authorized local traffic.
  graph_review: inspect the local evidence graph.
  report_export: export a local report.
  backup_restore: back up and restore a local workspace.

[OUTPUT]: validate_scope returns schema_version, device_count, and per-workflow
device counts for all five workflows. Invalid records raise ScopeError with
a redacted message. The summary excludes all references and the candidate hash.
[POS]: L21 operator record validation. The operator verifies consent, device
coverage, and candidate identity against evidence held by its owner.
[PROTOCOL]: Update this header on change, then check AGENTS.md

Usage: python3 scripts/pilot/pilot_scope.py < scope.json
Exit 0 prints the summary. Exit 2 reports a redacted error on stderr.
"""

import json
import re
import sys


MAX_RECORD_BYTES = 64 * 1024
MAX_DEVICES = 128
ALLOWED_WORKFLOWS = (
    "fixture_import",
    "local_capture",
    "graph_review",
    "report_export",
    "backup_restore",
)
_RECORD_FIELDS = {"schema_version", "pilot_id", "candidate_sha256", "devices"}
_DEVICE_FIELDS = {"device_ref", "authorization_ref", "allowed_workflows"}
_OPAQUE_REF = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")
_SHA256 = re.compile(r"[0-9a-fA-F]{64}")


class ScopeError(ValueError):
    """A validation error whose message contains no record values."""


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ScopeError("duplicate JSON key")
    return result


def _reject_constant(_: str) -> None:
    raise ScopeError("nonfinite JSON number")


def _require_reference(value: object, field: str) -> str:
    if not isinstance(value, str) or _OPAQUE_REF.fullmatch(value) is None:
        raise ScopeError(f"{field} must be an opaque reference")
    return value


def validate_scope(raw: bytes) -> dict[str, object]:
    """Validate scope bytes and return the redacted summary."""
    if not isinstance(raw, bytes):
        raise ScopeError("scope record must be bytes")
    if len(raw) > MAX_RECORD_BYTES:
        raise ScopeError("scope record exceeds 64 KiB")
    try:
        record = json.loads(
            raw.decode("utf-8"), object_pairs_hook=_unique_object, parse_constant=_reject_constant
        )
    except ScopeError:
        raise
    except (ValueError, RecursionError):
        raise ScopeError("scope record must be valid UTF-8 JSON") from None

    if not isinstance(record, dict) or record.keys() != _RECORD_FIELDS:
        raise ScopeError("scope record requires schema_version, pilot_id, candidate_sha256, and devices")
    version = record["schema_version"]
    if type(version) is not int or version != 1:
        raise ScopeError("schema_version must be integer 1")
    _require_reference(record["pilot_id"], "pilot_id")
    candidate = record["candidate_sha256"]
    if not isinstance(candidate, str) or _SHA256.fullmatch(candidate) is None:
        raise ScopeError("candidate_sha256 must have 64 hexadecimal characters")

    devices = record["devices"]
    if not isinstance(devices, list) or not 1 <= len(devices) <= MAX_DEVICES:
        raise ScopeError(f"devices must be a list of 1 to {MAX_DEVICES} entries")

    device_refs: set[str] = set()
    workflow_counts = dict.fromkeys(ALLOWED_WORKFLOWS, 0)
    for device in devices:
        if not isinstance(device, dict) or device.keys() != _DEVICE_FIELDS:
            raise ScopeError("each device requires device_ref, authorization_ref, and allowed_workflows")
        device_ref = _require_reference(device["device_ref"], "device_ref")
        if device_ref in device_refs:
            raise ScopeError("duplicate device_ref")
        device_refs.add(device_ref)
        _require_reference(device["authorization_ref"], "authorization_ref")

        workflows = device["allowed_workflows"]
        if not isinstance(workflows, list) or not 1 <= len(workflows) <= len(ALLOWED_WORKFLOWS):
            raise ScopeError(f"allowed_workflows must be a list of 1 to {len(ALLOWED_WORKFLOWS)} entries")
        seen_workflows: set[str] = set()
        for workflow in workflows:
            if not isinstance(workflow, str) or workflow not in workflow_counts:
                raise ScopeError("unknown allowed_workflows entry")
            if workflow in seen_workflows:
                raise ScopeError("duplicate allowed_workflows entry")
            seen_workflows.add(workflow)
            workflow_counts[workflow] += 1

    return {
        "schema_version": version,
        "device_count": len(devices),
        "workflow_counts": workflow_counts,
    }


def main() -> int:
    try:
        if len(sys.argv) != 1:
            raise ScopeError("provide one scope record on stdin without arguments")
        summary = validate_scope(sys.stdin.buffer.read(MAX_RECORD_BYTES + 1))
    except ScopeError as error:
        print(error, file=sys.stderr)
        return 2
    except OSError:
        print("could not read stdin", file=sys.stderr)
        return 2

    print(json.dumps(summary, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
