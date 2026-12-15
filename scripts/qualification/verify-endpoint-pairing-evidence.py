"""Validate one redacted P05 native LAN pairing record from UTF-8 stdin.

[INPUT]: Python 3, the expected --candidate-sha256, --desktop-alias and
  --endpoint-alias, and one JSON object of at most 64 KiB on stdin.

  The record has schema_version (integer 1), candidate_sha256 (64 hex digits),
  desktop_alias, endpoint_alias, and checks. The digest and role-specific
  aliases must match the CLI values in the record and each check. Digest hex
  is case insensitive. The two aliases must be distinct. Opaque IDs contain
  1–64 ASCII letters, digits, underscores or hyphens and start with a letter
  or digit. Aliases, evidence IDs and owner aliases follow this format.

  checks contains exactly the eight keys in REQUIRED_OBSERVATIONS below.
  Each check has candidate_sha256, desktop_alias, endpoint_alias, outcome
  (pending, pass, blocked, or fail), started_at, ended_at, observations,
  evidence_ids, reason_code, and owner_alias. Pass and fail require ordered
  UTC timestamps (YYYY-MM-DDTHH:MM:SSZ). Pending and blocked also allow both
  timestamps to be null. Observations are booleans keyed by the names for
  that check below. Pass requires every listed observation to be true.

  evidence_ids is a list of up to 32 opaque IDs. Each ID can occur once in
  the record. Pass and fail require at least one ID. For fail, reason_code
  names a false observation. For blocked, it names a prerequisite from
  BLOCKED_PREREQUISITES or an observation that could not be obtained and is
  absent from observations. Fail and blocked require an opaque owner_alias.
  Pass and pending require null reason_code and owner_alias.

  Assign tokens independently of actual identities and secret material.
  Resolve evidence IDs in a reviewer-accessible redacted index with the
  run context and underlying observations required by the P05 table. Keep
  invitations, addresses, device identifiers, credentials and raw traffic
  out of both the record and the shared evidence. Unknown fields and
  duplicate JSON keys are invalid.

[OUTPUT]: JSON with decision and all eight outcomes on a valid record.
  Exit 0 means eligible_for_maintainer_review, 1 means blocked by any
  non-pass outcome, and 2 means invalid input or invocation. Invalid record
  errors are JSON. Invocation errors go to stderr.
[POS]: Read-only gate for P05 two-device qualification in L10. The reviewer
  independently verifies the candidate and resolves the evidence references.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

import argparse
from datetime import datetime
import json
import re
import sys

from qualification_record import (
    MAX_EVIDENCE_IDS,
    MAX_RECORD_BYTES,
    OUTCOMES,
    SHA256,
    RecordError,
    is_opaque_id,
    require_object,
    unique_object,
)


UTC_TIMESTAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
IDENTITY_FIELDS = ("candidate_sha256", "desktop_alias", "endpoint_alias")
CHECK_FIELDS = (
    *IDENTITY_FIELDS, "outcome", "started_at", "ended_at", "observations",
    "evidence_ids", "reason_code", "owner_alias",
)
BLOCKED_PREREQUISITES = (
    "candidate_unavailable", "candidate_digest_mismatch",
    "authorized_desktop_unavailable", "authorized_endpoint_unavailable",
    "isolated_lan_unavailable", "disposable_workspace_unavailable",
    "disposable_peer_key_unavailable", "native_approval_unavailable",
    "supported_fault_fixture_unavailable", "synthetic_metadata_fixture_unavailable",
)
REQUIRED_OBSERVATIONS = {
    "correct_pin_and_proof": (
        "exact_pin_verified", "proof_succeeded", "fingerprints_matched_before_approval",
        "pending_before_approval", "one_durable_binding", "matching_acceptance_received",
        "synthetic_envelope_sent_over_mutual_tls", "durable_ack_in_active_workspace",
        "failed_proof_yielded_zero_bindings", "failed_proof_yielded_no_acceptance",
    ),
    "decline": (
        "pin_and_proof_verified", "matching_claim_declined_in_native_prompt",
        "denial_observed_on_desktop", "endpoint_rejected_or_closed",
        "zero_new_bindings", "peer_submission_rejected",
    ),
    "wrong_pin": (
        "target_and_invitation_unchanged", "valid_format_nonmatching_pin_used",
        "endpoint_reported_pin_mismatch", "disconnected_before_claim_or_secret",
        "no_approval_prompt", "zero_new_bindings", "no_acceptance",
    ),
    "replaced_invitation": (
        "old_claim_pending_before_replacement", "replacement_issued_in_same_generation",
        "old_pending_claim_rejected_or_closed", "old_fresh_attempt_rejected_or_closed",
        "zero_bindings_for_old_invitation", "fresh_proof_and_approval_for_replacement",
        "one_binding_for_replacement",
    ),
    "expired_invitation": (
        "generation_stayed_active", "first_claim_after_monotonic_deadline",
        "elapsed_time_recorded", "expired_claim_rejected_or_closed",
        "no_approval_prompt", "zero_new_bindings", "no_acceptance",
    ),
    "lost_receipt": (
        "fixture_dropped_receipt_after_commit_before_exchange", "one_durable_binding",
        "endpoint_timed_out_or_closed_without_acceptance", "consumed_invitation_rejected",
        "same_key_retried_with_fresh_invitation_proof_and_approval",
        "original_endpoint_alias_preserved", "original_enrollment_time_preserved",
        "registry_count_stayed_one",
    ),
    "revocation": (
        "synthetic_submission_acknowledged_before_revocation", "revoked_in_native_ui",
        "revoked_state_observed", "next_sequence_on_existing_session_rejected_or_closed",
        "revoked_key_reconnect_rejected_or_closed",
        "reenrollment_with_revoked_key_rejected_or_closed",
        "zero_additional_commits_acks_or_bindings",
    ),
    "generation_retirement": (
        "restart_with_enrolled_session_and_pending_claim",
        "restart_old_and_new_generations_recorded", "restart_old_listener_closed_and_intake_off",
        "restart_old_session_and_claim_rejected_before_and_after_approval",
        "restart_zero_stale_commits_or_acks", "restart_fresh_invitation_and_approval_required",
        "workspace_switch_with_enrolled_session_and_pending_claim",
        "workspace_switch_old_and_new_generations_recorded",
        "workspace_switch_old_listener_closed_and_intake_off",
        "workspace_switch_old_session_and_claim_rejected_before_and_after_approval",
        "workspace_switch_zero_stale_commits_or_acks",
        "workspace_switch_fresh_invitation_and_approval_required",
    ),
}


def validate_identity(record: dict, expected: argparse.Namespace, label: str) -> None:
    digest = record["candidate_sha256"]
    if (
        not isinstance(digest, str)
        or SHA256.fullmatch(digest) is None
        or digest.lower() != expected.candidate_sha256.lower()
    ):
        raise RecordError(f"{label} candidate_sha256 does not match the expected digest")
    for field in ("desktop_alias", "endpoint_alias"):
        if record[field] != getattr(expected, field):
            raise RecordError(f"{label} {field} does not match the expected alias")


def validate_interval(started: object, ended: object, outcome: str, check_id: str) -> None:
    if started is None and ended is None and outcome in ("pending", "blocked"):
        return
    if (
        isinstance(started, str) and UTC_TIMESTAMP.fullmatch(started)
        and isinstance(ended, str) and UTC_TIMESTAMP.fullmatch(ended)
    ):
        try:
            start_time = datetime.strptime(started, "%Y-%m-%dT%H:%M:%SZ")
            end_time = datetime.strptime(ended, "%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            pass
        else:
            if start_time <= end_time:
                return
    raise RecordError(f"{check_id} requires an ordered UTC time range")


def validate_reason(check: dict, check_id: str, observations: dict, outcome: str) -> None:
    reason = check["reason_code"]
    owner = check["owner_alias"]
    if outcome in ("blocked", "fail") and not is_opaque_id(owner):
        raise RecordError(f"{check_id} {outcome} requires an opaque owner_alias")
    if outcome == "blocked":
        if not isinstance(reason, str) or (
            reason not in BLOCKED_PREREQUISITES
            and (reason not in REQUIRED_OBSERVATIONS[check_id] or reason in observations)
        ):
            raise RecordError(f"{check_id} blocked requires a prerequisite or missing observation")
    elif outcome == "fail":
        if not isinstance(reason, str) or observations.get(reason) is not False:
            raise RecordError(f"{check_id} fail requires reason_code to name a false observation")
    elif reason is not None or owner is not None:
        raise RecordError(f"{check_id} {outcome} requires null reason_code and owner_alias")


def validate_check(value: object, check_id: str, expected: argparse.Namespace) -> tuple[str, list[str]]:
    check = require_object(value, CHECK_FIELDS, check_id)
    validate_identity(check, expected, check_id)
    outcome = check["outcome"]
    if outcome not in OUTCOMES:
        raise RecordError(f"{check_id} has an invalid outcome")
    validate_interval(check["started_at"], check["ended_at"], outcome, check_id)

    observations = check["observations"]
    required = REQUIRED_OBSERVATIONS[check_id]
    if not isinstance(observations, dict) or any(
        name not in required or type(observed) is not bool
        for name, observed in observations.items()
    ):
        raise RecordError(f"{check_id} observations must use the documented boolean fields")
    if outcome == "pass" and not all(observations.get(name) is True for name in required):
        raise RecordError(f"{check_id} pass requires all documented observations to be true")
    validate_reason(check, check_id, observations, outcome)

    evidence_ids = check["evidence_ids"]
    if (
        not isinstance(evidence_ids, list)
        or len(evidence_ids) > MAX_EVIDENCE_IDS
        or not all(is_opaque_id(ref) for ref in evidence_ids)
        or len(evidence_ids) != len(set(evidence_ids))
    ):
        raise RecordError(f"{check_id} evidence_ids must contain up to 32 distinct opaque IDs")
    if outcome in ("pass", "fail") and not evidence_ids:
        raise RecordError(f"{check_id} {outcome} requires an evidence ID")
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
    validate_identity(record, expected, "record")

    checks = require_object(record["checks"], tuple(REQUIRED_OBSERVATIONS), "checks")
    outcomes = {}
    used_evidence_ids = set()
    for check_id in REQUIRED_OBSERVATIONS:
        outcome, evidence_ids = validate_check(checks[check_id], check_id, expected)
        if used_evidence_ids.intersection(evidence_ids):
            raise RecordError(f"{check_id} reuses an evidence ID from another check")
        used_evidence_ids.update(evidence_ids)
        outcomes[check_id] = outcome
    return outcomes


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0], allow_abbrev=False)
    for field in IDENTITY_FIELDS:
        parser.add_argument(f"--{field.replace('_', '-')}", required=True)
    expected = parser.parse_args()
    if SHA256.fullmatch(expected.candidate_sha256) is None:
        parser.error("--candidate-sha256 must have 64 hexadecimal characters")
    if not all(is_opaque_id(alias) for alias in (expected.desktop_alias, expected.endpoint_alias)):
        parser.error("--desktop-alias and --endpoint-alias must be opaque IDs")
    if expected.desktop_alias == expected.endpoint_alias:
        parser.error("--desktop-alias and --endpoint-alias must be distinct")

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
