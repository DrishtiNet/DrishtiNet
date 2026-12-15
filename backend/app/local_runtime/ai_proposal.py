"""
[INPUT]: Receives model output bytes, request-local reference kinds, offered preview pairs, and the selected finding and asset aliases.
[OUTPUT]: Returns an immutable v1 proposal or refusal, or a fixed validation error code.
[POS]: Validates provider output before the local service resolves aliases and requests simulation.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import json
from collections.abc import Collection, Mapping
from dataclasses import dataclass, field
from typing import Literal, NoReturn, cast

from .counterfactual_contract import CounterfactualOperation

_MAX_FRAME_BYTES = 2048
_MAX_EVIDENCE_REFS = 8

ProposalReferenceKind = Literal["finding", "asset", "connection"]
NoProposalReason = Literal["insufficient_evidence", "declined"]
ProposalValidationError = Literal[
    "invalid_frame",
    "too_large",
    "invalid_json",
    "duplicate_key",
    "invalid_schema",
    "unsupported_version",
    "unsupported_operation",
    "unoffered_pair",
    "unknown_reference",
    "duplicate_reference",
    "wrong_reference_kind",
    "missing_required_reference",
]


@dataclass(frozen=True, slots=True)
class ProposalEvidenceRef:
    kind: ProposalReferenceKind
    ref: str


@dataclass(frozen=True, slots=True)
class ValidatedRemediationProposal:
    operation_id: CounterfactualOperation
    target_ref: str
    evidence_refs: tuple[ProposalEvidenceRef, ...]
    schema_version: Literal[1] = field(init=False, default=1)
    status: Literal["proposal"] = field(init=False, default="proposal")


@dataclass(frozen=True, slots=True)
class ValidatedNoProposal:
    reason: NoProposalReason
    schema_version: Literal[1] = field(init=False, default=1)
    status: Literal["no_proposal"] = field(init=False, default="no_proposal")


ProposalValidationResult = ValidatedRemediationProposal | ValidatedNoProposal | ProposalValidationError


class _DuplicateKeyError(ValueError):
    pass


def _unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields: dict[str, object] = {}
    for key, value in pairs:
        if key in fields:
            raise _DuplicateKeyError
        fields[key] = value
    return fields


def _reject_constant(_: str) -> NoReturn:
    raise ValueError


def validate_remediation_proposal(
    raw: bytes,
    *,
    reference_kinds: Mapping[str, str],
    allowed_pairs: Collection[tuple[str, str]],
    finding_ref: str,
    asset_ref: str,
) -> ProposalValidationResult:
    """Validate one v1 model response against the aliases and pairs offered for its request."""
    if type(raw) is not bytes:
        return "invalid_frame"
    if len(raw) > _MAX_FRAME_BYTES:
        return "too_large"

    try:
        data = json.loads(
            raw.decode("utf-8"), object_pairs_hook=_unique_fields, parse_constant=_reject_constant
        )
    except _DuplicateKeyError:
        return "duplicate_key"
    except (ValueError, RecursionError):
        return "invalid_json"

    if not isinstance(data, dict) or type(data.get("schema_version")) is not int:
        return "invalid_schema"
    if data["schema_version"] != 1:
        return "unsupported_version"

    if data.get("status") == "no_proposal":
        if data.keys() != {"schema_version", "status", "reason"}:
            return "invalid_schema"
        reason = data["reason"]
        if reason not in ("insufficient_evidence", "declined"):
            return "invalid_schema"
        return ValidatedNoProposal(cast(NoProposalReason, reason))

    if data.get("status") != "proposal" or data.keys() != {
        "schema_version", "status", "operation_id", "target_ref", "evidence_refs"
    }:
        return "invalid_schema"

    operation = data["operation_id"]
    target = data["target_ref"]
    evidence = data["evidence_refs"]
    if not isinstance(operation, str) or not isinstance(target, str):
        return "invalid_schema"
    if not isinstance(evidence, list) or len(evidence) > _MAX_EVIDENCE_REFS:
        return "invalid_schema"

    if operation == "remove_recorded_exposure":
        target_kind = "asset"
    elif operation == "block_recorded_connection":
        target_kind = "connection"
    else:
        return "unsupported_operation"

    if (operation, target) not in allowed_pairs or (target_kind == "asset" and target != asset_ref):
        return "unoffered_pair"

    for ref, expected_kind in ((finding_ref, "finding"), (asset_ref, "asset"), (target, target_kind)):
        actual_kind = reference_kinds.get(ref)
        if actual_kind is None:
            return "unknown_reference"
        if actual_kind != expected_kind:
            return "wrong_reference_kind"

    seen: set[str] = set()
    citations: list[ProposalEvidenceRef] = []
    for item in evidence:
        if not isinstance(item, dict) or item.keys() != {"kind", "ref"}:
            return "invalid_schema"
        kind, ref = item["kind"], item["ref"]
        if not isinstance(kind, str) or not isinstance(ref, str):
            return "invalid_schema"
        try:
            ref.encode("utf-8")
        except UnicodeEncodeError:
            return "invalid_schema"
        if ref in seen:
            return "duplicate_reference"
        actual_kind = reference_kinds.get(ref)
        if actual_kind is None:
            return "unknown_reference"
        if kind not in ("finding", "asset", "connection") or kind != actual_kind:
            return "wrong_reference_kind"

        seen.add(ref)
        citations.append(ProposalEvidenceRef(cast(ProposalReferenceKind, kind), ref))

    if not {finding_ref, asset_ref, target}.issubset(seen):
        return "missing_required_reference"
    return ValidatedRemediationProposal(cast(CounterfactualOperation, operation), target, tuple(citations))
