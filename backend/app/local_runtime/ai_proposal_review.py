"""
[INPUT]: Takes a leased SQLite connection, local principal, validated proposal, and scoped evidence resolver.
[OUTPUT]: Defines review DDL, transactional decision append, committed receipt lookup, and bounded history reads.
[POS]: Records manual decisions and their evidence and preview identity in the local advisory audit.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import json
import re
import sqlite3
from collections.abc import Callable
from dataclasses import asdict, dataclass
from hashlib import sha256
from time import time_ns
from typing import Literal

from .ai_proposal import ValidatedRemediationProposal
from .identity import LocalPrincipal

AI_PROPOSAL_REVIEW_DDL: tuple[str, ...] = (
    """
    CREATE TABLE ai_proposal_reviews (
        organization_id TEXT NOT NULL REFERENCES workspace_meta(organization_id) CHECK (length(organization_id) = 36),
        workspace_id TEXT NOT NULL CHECK (length(workspace_id) = 36),
        proposal_id TEXT NOT NULL CHECK (length(proposal_id) = 32),
        proposal_digest TEXT NOT NULL CHECK (length(proposal_digest) = 64),
        proposal_schema_version INTEGER NOT NULL CHECK (proposal_schema_version = 1),
        operation_id TEXT NOT NULL CHECK (operation_id IN ('remove_recorded_exposure', 'block_recorded_connection')),
        finding_id TEXT NOT NULL CHECK (length(finding_id) BETWEEN 1 AND 128),
        asset_id TEXT NOT NULL CHECK (length(asset_id) BETWEEN 1 AND 128),
        target_id TEXT NOT NULL CHECK (length(target_id) BETWEEN 1 AND 128),
        snapshot_id TEXT NOT NULL CHECK (length(snapshot_id) = 64),
        graph_schema_version INTEGER NOT NULL CHECK (typeof(graph_schema_version) = 'integer' AND graph_schema_version > 0),
        finding_digest TEXT NOT NULL CHECK (length(finding_digest) = 64),
        evidence_digest TEXT NOT NULL CHECK (length(evidence_digest) = 64),
        policy_revision INTEGER NOT NULL CHECK (typeof(policy_revision) = 'integer' AND policy_revision > 0),
        preview_state TEXT NOT NULL CHECK (preview_state IN ('observed', 'skipped', 'unavailable')),
        preview_id TEXT,
        decision TEXT NOT NULL CHECK (decision IN ('reviewed', 'dismissed')),
        decided_at_ms INTEGER NOT NULL CHECK (typeof(decided_at_ms) = 'integer' AND decided_at_ms >= 0),
        PRIMARY KEY (organization_id, workspace_id, proposal_id),
        CHECK (operation_id <> 'remove_recorded_exposure' OR target_id = asset_id),
        CHECK (
            (preview_state = 'observed' AND preview_id IS NOT NULL AND length(preview_id) = 32)
            OR (preview_state <> 'observed' AND preview_id IS NULL)
        )
    )
    """,
    """
    CREATE INDEX ix_ai_proposal_reviews_scope_decided_at
        ON ai_proposal_reviews (organization_id, workspace_id, decided_at_ms DESC, proposal_id DESC)
    """,
)

AI_PROPOSAL_REVIEW_PAGE_SIZE = 50
_LOCAL_ID = re.compile(r"[A-Za-z0-9_-]{1,128}")
_RUN_ID = re.compile(r"[0-9a-f]{32}")
_DIGEST = re.compile(r"[0-9a-f]{64}")
_OPERATIONS = ("remove_recorded_exposure", "block_recorded_connection")
_SCOPE = "organization_id = ? AND workspace_id = ?"
_TABLE = "main.ai_proposal_reviews"
_FIELDS = (
    "proposal_id", "proposal_digest", "proposal_schema_version", "operation_id",
    "finding_id", "asset_id", "target_id", "snapshot_id", "graph_schema_version",
    "finding_digest", "evidence_digest", "policy_revision", "preview_state", "preview_id",
    "decision", "decided_at_ms",
)
_COLUMNS = ", ".join(_FIELDS)
_PARAMETERS = ", ".join("?" for _ in range(len(_FIELDS) + 2))

ProposalReviewDecision = Literal["reviewed", "dismissed"]
ProposalPreviewState = Literal["observed", "skipped", "unavailable"]
ProposalReviewErrorCode = Literal[
    "invalid_scope", "invalid_review", "unsupported_operation", "stale_review", "conflicting_review", "invalid_page",
]


class ProposalReviewError(ValueError):
    """Report a fixed review error code."""

    def __init__(self, code: ProposalReviewErrorCode) -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class ProposalReviewBinding:
    """Local selection, snapshot, and revisions captured when the proposal was admitted.

    The evidence digest represents the supporting evidence and its freshness states.
    """

    finding_id: str
    asset_id: str
    target_id: str
    snapshot_id: str
    graph_schema_version: int
    finding_digest: str
    evidence_digest: str
    policy_revision: int


@dataclass(frozen=True, slots=True)
class ProposalReviewPreview:
    """Trusted preview outcome for this proposal. Observed previews carry a local run ID."""

    state: ProposalPreviewState
    preview_id: str | None = None


ProposalReviewResolver = Callable[
    [sqlite3.Connection, LocalPrincipal, ProposalReviewBinding, ValidatedRemediationProposal],
    ProposalReviewBinding | None,
]


def _matches(value: object, pattern: re.Pattern[str]) -> bool:
    return type(value) is str and pattern.fullmatch(value) is not None


def _check_scope(connection: sqlite3.Connection, principal: LocalPrincipal) -> tuple[str, str]:
    if not isinstance(principal, LocalPrincipal) or connection.execute(
        "SELECT 1 FROM main.workspace_meta WHERE singleton = 1 AND organization_id = ? "
        "AND workspace_id = ? AND installation_id = ?",
        (principal.organization_id, principal.workspace_id, principal.installation_id),
    ).fetchone() is None:
        raise ProposalReviewError("invalid_scope")
    return principal.organization_id, principal.workspace_id


def _proposal_digest(proposal: ValidatedRemediationProposal) -> str:
    frame = (
        proposal.schema_version, proposal.operation_id, proposal.target_ref,
        tuple((citation.kind, citation.ref) for citation in proposal.evidence_refs),
    )
    return sha256(json.dumps(frame, ensure_ascii=True, separators=(",", ":")).encode("ascii")).hexdigest()


def read_committed_proposal_review(
    connection: sqlite3.Connection, principal: LocalPrincipal, proposal_id: str,
) -> dict | None:
    if not _matches(proposal_id, _RUN_ID):
        raise ProposalReviewError("invalid_review")
    return _committed_review(connection, _check_scope(connection, principal), proposal_id)


def _committed_review(
    connection: sqlite3.Connection, scope: tuple[str, str], proposal_id: str,
) -> dict | None:
    row = connection.execute(
        f"SELECT {_COLUMNS} FROM {_TABLE} WHERE {_SCOPE} AND proposal_id = ?", (*scope, proposal_id),
    ).fetchone()
    return dict(zip(_FIELDS, row)) if row is not None else None


def append_proposal_review(
    connection: sqlite3.Connection,
    principal: LocalPrincipal,
    proposal: ValidatedRemediationProposal,
    *,
    proposal_id: str,
    binding: ProposalReviewBinding,
    preview: ProposalReviewPreview,
    decision: ProposalReviewDecision,
    resolve_current: ProposalReviewResolver,
) -> dict:
    """Commit one decision through the idle workspace writer.

    The trusted resolver reads current scoped evidence on this connection and checks
    the proposal's operation, target, and citations against it. It returns the current
    binding, or None if the proposal no longer resolves. It uses the transaction for reads.
    """
    if not isinstance(proposal, ValidatedRemediationProposal) or proposal.schema_version != 1:
        raise ProposalReviewError("invalid_review")
    if proposal.operation_id not in _OPERATIONS:
        raise ProposalReviewError("unsupported_operation")
    if (
        not _matches(proposal_id, _RUN_ID)
        or type(binding) is not ProposalReviewBinding
        or not all(_matches(value, _LOCAL_ID) for value in (binding.finding_id, binding.asset_id, binding.target_id))
        or not all(
            _matches(value, _DIGEST) for value in (binding.snapshot_id, binding.finding_digest, binding.evidence_digest)
        )
        or not all(
            type(value) is int and 0 < value < 1 << 63
            for value in (binding.graph_schema_version, binding.policy_revision)
        )
        or (proposal.operation_id == "remove_recorded_exposure" and binding.target_id != binding.asset_id)
        or decision not in ("reviewed", "dismissed")
        or not isinstance(preview, ProposalReviewPreview)
        or preview.state not in ("observed", "skipped", "unavailable")
        or (not _matches(preview.preview_id, _RUN_ID) if preview.state == "observed" else preview.preview_id is not None)
    ):
        raise ProposalReviewError("invalid_review")
    if connection.in_transaction:
        raise sqlite3.OperationalError("proposal review requires an idle workspace writer")

    connection.execute("BEGIN IMMEDIATE")
    try:
        scope = _check_scope(connection, principal)
        record = {
            "proposal_id": proposal_id,
            "proposal_digest": _proposal_digest(proposal),
            "proposal_schema_version": proposal.schema_version,
            "operation_id": proposal.operation_id,
            **asdict(binding),
            "preview_state": preview.state,
            "preview_id": preview.preview_id,
            "decision": decision,
        }
        saved = _committed_review(connection, scope, proposal_id)
        if saved is not None:
            if any(saved[field] != value for field, value in record.items()):
                raise ProposalReviewError("conflicting_review")
            connection.execute("COMMIT")
            return saved

        if resolve_current(connection, principal, binding, proposal) != binding:
            raise ProposalReviewError("stale_review")

        record["decided_at_ms"] = time_ns() // 1_000_000
        connection.execute(
            f"INSERT INTO {_TABLE} (organization_id, workspace_id, {_COLUMNS}) VALUES ({_PARAMETERS})",
            (*scope, *(record[field] for field in _FIELDS)),
        )
        connection.execute("COMMIT")
        return record
    finally:
        if connection.in_transaction:
            connection.execute("ROLLBACK")


def read_proposal_review_page(
    connection: sqlite3.Connection,
    principal: LocalPrincipal,
    *,
    limit: int = AI_PROPOSAL_REVIEW_PAGE_SIZE,
    after: str | None = None,
) -> dict:
    """Read a descending keyset page from the leased workspace read snapshot."""
    if type(limit) is not int or not 1 <= limit <= AI_PROPOSAL_REVIEW_PAGE_SIZE:
        raise ProposalReviewError("invalid_page")
    if after is not None and not _matches(after, _RUN_ID):
        raise ProposalReviewError("invalid_page")

    scope = _check_scope(connection, principal)
    query = f"SELECT {_COLUMNS} FROM {_TABLE} WHERE {_SCOPE}"
    parameters: tuple[str | int, ...] = scope
    if after is not None:
        anchor = connection.execute(
            f"SELECT decided_at_ms, proposal_id FROM {_TABLE} WHERE {_SCOPE} AND proposal_id = ?", (*scope, after),
        ).fetchone()
        if anchor is None:
            raise ProposalReviewError("invalid_page")
        query += " AND (decided_at_ms, proposal_id) < (?, ?)"
        parameters += tuple(anchor)

    query += " ORDER BY decided_at_ms DESC, proposal_id DESC LIMIT ?"
    rows = connection.execute(query, (*parameters, limit + 1)).fetchall()
    records = [dict(zip(_FIELDS, row)) for row in rows[:limit]]
    return {"records": records, "next_cursor": records[-1]["proposal_id"] if len(rows) > limit else None}
