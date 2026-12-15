"""Bind redacted L21 feedback to an owner-provided pilot scope.

[INPUT]: Bounded UTF-8 scope and feedback JSON bytes validated by pilot_scope
and feedback_record. Pilot and device aliases must match as written. The
candidate digest matches by hexadecimal value.
[OUTPUT]: validate_scoped_feedback returns normalized feedback for a mapped,
authorized workflow or raises FeedbackScopeError with a fixed code. The CLI
compares a private scope file with one feedback record on stdin.
[POS]: Local feedback intake. The evidence owner retains authorization
provenance and verifies that the scope is current.
[PROTOCOL]: Update this header on change, then check AGENTS.md

Usage: python3 scripts/pilot/pilot_feedback_scope.py scope.json < feedback.json
"""

import json
import sys

if __package__:
    from .feedback_record import MAX_RECORD_BYTES as MAX_FEEDBACK_BYTES
    from .feedback_record import RecordError, validate_record
    from .pilot_scope import MAX_RECORD_BYTES as MAX_SCOPE_BYTES
    from .pilot_scope import ScopeError, validate_scope
else:
    from feedback_record import MAX_RECORD_BYTES as MAX_FEEDBACK_BYTES
    from feedback_record import RecordError, validate_record
    from pilot_scope import MAX_RECORD_BYTES as MAX_SCOPE_BYTES
    from pilot_scope import ScopeError, validate_scope


_SCOPE_WORKFLOWS = {
    "fixture_import": "fixture_import",
    "monitoring": "local_capture",
    "evidence_graph": "graph_review",
    "report_export": "report_export",
    "backup_restore": "backup_restore",
}


class FeedbackScopeError(ValueError):
    """A scope binding failure identified by a fixed, value-free code."""


def validate_scoped_feedback(scope_raw: bytes, feedback_raw: bytes) -> dict[str, object]:
    """Return normalized feedback after checking the device's scoped workflows."""
    try:
        validate_scope(scope_raw)
    except ScopeError:
        raise FeedbackScopeError("invalid_scope") from None

    if not isinstance(feedback_raw, bytes):
        raise FeedbackScopeError("invalid_feedback")
    try:
        feedback = validate_record(feedback_raw)
    except RecordError:
        raise FeedbackScopeError("invalid_feedback") from None

    # The scope validator returns counts and the feedback validator folds UUID case.
    scope = json.loads(scope_raw.decode("utf-8"))
    submitted = json.loads(feedback_raw.decode("utf-8"))
    if scope["pilot_id"] != submitted["pilot_ref"]:
        raise FeedbackScopeError("pilot_mismatch")
    if scope["candidate_sha256"].lower() != feedback["candidate_sha256"]:
        raise FeedbackScopeError("candidate_mismatch")

    for device in scope["devices"]:
        if device["device_ref"] == submitted["device_ref"]:
            break
    else:
        raise FeedbackScopeError("device_not_in_scope")

    workflow = _SCOPE_WORKFLOWS.get(feedback["affected_workflow"])
    if workflow is None:
        raise FeedbackScopeError("workflow_scope_unmapped")
    if workflow not in device["allowed_workflows"]:
        raise FeedbackScopeError("workflow_not_authorized")

    return feedback


def main() -> int:
    if len(sys.argv) != 2:
        print("invalid_invocation", file=sys.stderr)
        return 2

    try:
        with open(sys.argv[1], "rb") as scope_file:
            scope_raw = scope_file.read(MAX_SCOPE_BYTES + 1)
    except OSError:
        print("invalid_scope", file=sys.stderr)
        return 2

    try:
        feedback_raw = sys.stdin.buffer.read(MAX_FEEDBACK_BYTES + 1)
    except OSError:
        print("invalid_feedback", file=sys.stderr)
        return 2

    try:
        feedback = validate_scoped_feedback(scope_raw, feedback_raw)
    except FeedbackScopeError as error:
        print(error, file=sys.stderr)
        return 2

    print(json.dumps(feedback))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
