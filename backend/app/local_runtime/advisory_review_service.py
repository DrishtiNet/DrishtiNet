"""
[INPUT]: Uses complete local counterfactual previews and the current workspace evidence projection.
[OUTPUT]: Offers a bounded advisory review, prepares native confirmation, and commits or retrieves an exact decision.
[POS]: Keeps pending evidence bindings in engine memory and retrieves committed decisions from scoped storage.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from hashlib import sha256
from threading import Lock
from uuid import uuid4

from .ai_evidence import project_remediation_evidence
from .ai_proposal import ValidatedRemediationProposal, validate_remediation_proposal
from .ai_proposal_review import (
    ProposalReviewBinding, ProposalReviewDecision, ProposalReviewError, ProposalReviewPreview,
    append_proposal_review, read_committed_proposal_review,
)
from .counterfactual_contract import CounterfactualOperation
from .identity import LocalPrincipal

ADVISORY_REVIEW_SCHEMA_VERSION = 6


@dataclass(frozen=True, slots=True)
class _AdmittedReview:
    principal: LocalPrincipal
    proposal_id: str
    preview: ProposalReviewPreview
    proposal: ValidatedRemediationProposal
    binding: ProposalReviewBinding


class AdvisoryReviewSession:
    def __init__(self) -> None:
        self._lock = Lock()
        self._admitted: _AdmittedReview | None = None

    def clear(self) -> None:
        with self._lock:
            self._admitted = None

    def offer(
        self, connection: sqlite3.Connection, principal: LocalPrincipal, *,
        run_id: str, snapshot_id: str, operation: CounterfactualOperation, target_id: str,
    ) -> dict | None:
        rows = connection.execute(
            """
            SELECT f.id, f.asset_id
            FROM main.asset_vulnerabilities AS f
            JOIN main.assets AS a ON a.id = f.asset_id AND a.org_id = f.org_id
            WHERE f.org_id = :org_id AND f.status = 'open'
              AND (
                (:operation = 'remove_recorded_exposure' AND a.id = :target)
                OR (:operation = 'block_recorded_connection' AND EXISTS (
                    SELECT 1 FROM main.connections AS c
                    WHERE c.org_id = :org_id AND c.id = :target
                      AND a.id IN (c.from_asset_id, c.to_asset_id)
                ))
              )
            ORDER BY f.detected_at DESC, f.id
            LIMIT 1
            """,
            {"org_id": principal.organization_id, "operation": operation, "target": target_id},
        ).fetchone()
        if rows is None:
            return None
        finding_id, asset_id = rows
        candidate = _current_proposal(
            connection, principal, finding_id, asset_id, target_id, snapshot_id, operation,
        )
        if candidate is None:
            return None
        proposal, binding = candidate
        entry = _AdmittedReview(
            principal, uuid4().hex, ProposalReviewPreview("observed", run_id), proposal, binding,
        )
        with self._lock:
            self._admitted = entry
        return {"proposal_id": entry.proposal_id, "finding_id": finding_id, "asset_id": asset_id}

    def save(
        self, connection: sqlite3.Connection, principal: LocalPrincipal,
        proposal_id: str, decision: ProposalReviewDecision,
        *, expected_evidence_digest: str,
    ) -> dict:
        with self._lock:
            entry = self._admitted
            if entry is None or entry.proposal_id != proposal_id or entry.principal != principal:
                saved = _matching_receipt(connection, principal, proposal_id, decision, expected_evidence_digest)
                if saved is None:
                    raise ProposalReviewError("stale_review")
                return saved
            if entry.binding.evidence_digest != expected_evidence_digest:
                raise ProposalReviewError("stale_review")
            return append_proposal_review(
                connection, principal, entry.proposal,
                proposal_id=entry.proposal_id, binding=entry.binding, preview=entry.preview,
                decision=decision, resolve_current=_resolve_current,
            )

    def prepare(
        self, connection: sqlite3.Connection, principal: LocalPrincipal,
        proposal_id: str, decision: ProposalReviewDecision,
    ) -> dict:
        with self._lock:
            saved = _matching_receipt(connection, principal, proposal_id, decision)
            if saved is not None:
                return {"status": "committed", "record": saved}
            entry = self._admitted
            if (entry is None or entry.proposal_id != proposal_id or entry.principal != principal
                    or _resolve_current(connection, principal, entry.binding, entry.proposal) != entry.binding):
                raise ProposalReviewError("stale_review")
            binding = entry.binding
            return {"status": "pending", "binding": {
                "proposal_id": proposal_id, "decision": decision,
                "finding_id": binding.finding_id, "target_id": binding.target_id, "snapshot_id": binding.snapshot_id,
                "operation_id": entry.proposal.operation_id, "evidence_digest": binding.evidence_digest,
            }}

    def receipt(self, connection, principal, proposal_id, decision):
        saved = _matching_receipt(connection, principal, proposal_id, decision)
        if saved is None:
            raise ProposalReviewError("stale_review")
        return saved


def _matching_receipt(
    connection: sqlite3.Connection, principal: LocalPrincipal,
    proposal_id: str, decision: ProposalReviewDecision, expected_evidence_digest: str | None = None,
) -> dict | None:
    saved = read_committed_proposal_review(connection, principal, proposal_id)
    if saved is not None:
        if saved["decision"] != decision:
            raise ProposalReviewError("conflicting_review")
        if expected_evidence_digest is not None and saved["evidence_digest"] != expected_evidence_digest:
            raise ProposalReviewError("stale_review")
    return saved


def _current_proposal(
    connection: sqlite3.Connection, principal: LocalPrincipal, finding_id: str, asset_id: str,
    target_id: str, snapshot_id: str, operation: CounterfactualOperation,
) -> tuple[ValidatedRemediationProposal, ProposalReviewBinding] | None:
    projected = project_remediation_evidence(
        connection, principal.organization_id, finding_id=finding_id, asset_id=asset_id, snapshot_id=snapshot_id,
    )
    if projected["status"] != "ready":
        return None
    context = projected["validation_context"]
    reference_ids = context["reference_ids"]
    allowed_pairs = context["allowed_pairs"]
    target_ref = next(
        (ref for offered, ref in sorted(allowed_pairs) if offered == operation and reference_ids[ref] == target_id),
        None,
    )
    if target_ref is None:
        return None
    finding_ref, asset_ref = context["finding_ref"], context["asset_ref"]
    refs = dict.fromkeys((finding_ref, asset_ref, target_ref))
    kinds = context["reference_kinds"]
    frame = json.dumps({
        "schema_version": 1, "status": "proposal", "operation_id": operation, "target_ref": target_ref,
        "evidence_refs": [{"kind": kinds[ref], "ref": ref} for ref in refs],
    }).encode()
    proposal = validate_remediation_proposal(
        frame, reference_kinds=kinds, allowed_pairs=allowed_pairs, finding_ref=finding_ref, asset_ref=asset_ref,
    )
    if not isinstance(proposal, ValidatedRemediationProposal):
        return None

    evidence = {
        "input": projected["model_input"],
        "references": reference_ids,
        "coverage": {k: v for k, v in context["coverage"].items() if k != "last_counter_interval_at_ms"},
    }
    digest = sha256(json.dumps(evidence, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    binding = ProposalReviewBinding(
        finding_id, asset_id, target_id, snapshot_id, context["graph_schema_version"],
        context["finding_digest"], digest, context["policy_revision"],
    )
    return proposal, binding


def _resolve_current(
    connection: sqlite3.Connection, principal: LocalPrincipal, bound: ProposalReviewBinding,
    proposal: ValidatedRemediationProposal,
) -> ProposalReviewBinding | None:
    current = _current_proposal(
        connection, principal, bound.finding_id, bound.asset_id, bound.target_id, bound.snapshot_id,
        proposal.operation_id,
    )
    return current[1] if current is not None and current[0] == proposal else None
