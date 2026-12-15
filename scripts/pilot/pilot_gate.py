"""Decide whether an L21 candidate record is ready for human review.

[INPUT]: A decoded JSON object with integer schema_version 1, candidate_sha256,
and five top-level gate objects:
- l20_release: approved L20 distribution handoff.
- authorized_devices: design-partner consent and explicit device scope.
- capacity_and_limitations: measured capacity, agreed limits, and validated claims.
- support_ready: support and recovery instructions.
- manual_feedback_ready: manual feedback workflow with no automatic upload.
Each gate has exactly candidate_sha256, status (approved, pending, or blocked),
and evidence_ref (null or an opaque ID). Digests are 64 hexadecimal characters
and compare case-insensitively. An opaque ID starts with an ASCII letter or
digit and contains up to 64 ASCII letters, digits, underscores, or hyphens.

[OUTPUT]: evaluate_pilot_gate returns decision (blocked or
eligible_for_private_beta_review) and reason_codes in fixed order. An eligible
record has five approvals, five matching digests, and five evidence IDs.
Record-level codes are invalid_record, invalid_schema_version, and
invalid_candidate_sha256. Gate codes use <gate>.<reason>, where the reason is
missing_gate, invalid_gate, invalid_candidate_sha256, candidate_mismatch,
invalid_status, pending, blocked, missing_evidence_ref, or invalid_evidence_ref.
[POS]: Offline L21 decision boundary. Reviewers verify the claims behind each
opaque ID and own the separate launch decisions.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

import re
from typing import TypeGuard


_GATES = (
    "l20_release",
    "authorized_devices",
    "capacity_and_limitations",
    "support_ready",
    "manual_feedback_ready",
)
_RECORD_FIELDS = {"schema_version", "candidate_sha256", *_GATES}
_GATE_FIELDS = {"candidate_sha256", "status", "evidence_ref"}
_STATUSES = ("approved", "pending", "blocked")
_SHA256 = re.compile(r"[0-9a-fA-F]{64}")
_EVIDENCE_REF = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")


def _is_sha256(value: object) -> TypeGuard[str]:
    return isinstance(value, str) and _SHA256.fullmatch(value) is not None


def evaluate_pilot_gate(record: object) -> dict[str, str | list[str]]:
    """Return the decision without resolving or echoing evidence references."""
    if not isinstance(record, dict) or record.keys() - _RECORD_FIELDS:
        return {"decision": "blocked", "reason_codes": ["invalid_record"]}

    reasons: list[str] = []
    version = record.get("schema_version")
    if type(version) is not int or version != 1:
        reasons.append("invalid_schema_version")
    digest = record.get("candidate_sha256")
    candidate = digest.lower() if _is_sha256(digest) else None
    if candidate is None:
        reasons.append("invalid_candidate_sha256")

    for name in _GATES:
        if name not in record:
            reasons.append(f"{name}.missing_gate")
            continue
        gate = record[name]
        if not isinstance(gate, dict) or gate.keys() != _GATE_FIELDS:
            reasons.append(f"{name}.invalid_gate")
            continue

        gate_digest = gate["candidate_sha256"]
        if not _is_sha256(gate_digest):
            reasons.append(f"{name}.invalid_candidate_sha256")
        elif candidate is not None and gate_digest.lower() != candidate:
            reasons.append(f"{name}.candidate_mismatch")

        status = gate["status"]
        if status not in _STATUSES:
            reasons.append(f"{name}.invalid_status")
        elif status != "approved":
            reasons.append(f"{name}.{status}")

        evidence_ref = gate["evidence_ref"]
        if evidence_ref is None:
            reasons.append(f"{name}.missing_evidence_ref")
        elif not isinstance(evidence_ref, str) or _EVIDENCE_REF.fullmatch(evidence_ref) is None:
            reasons.append(f"{name}.invalid_evidence_ref")

    return {
        "decision": "blocked" if reasons else "eligible_for_private_beta_review",
        "reason_codes": reasons,
    }
