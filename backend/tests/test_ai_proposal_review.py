"""
[INPUT]: Uses standalone review DDL and synthetic workspace, evidence, and proposal fixtures.
[OUTPUT]: Exercises scoped decisions, freshness, retry, rollback, and bounded history.
[POS]: Covers the advisory SQLite store independently of schema registration and the sidecar.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

import sqlite3
import unittest
from contextlib import closing
from dataclasses import replace
from unittest.mock import patch

from app.local_runtime import schema_v2
from app.local_runtime.ai_proposal import (
    ProposalEvidenceRef,
    ValidatedRemediationProposal,
    validate_remediation_proposal,
)
from app.local_runtime.ai_proposal_review import (
    AI_PROPOSAL_REVIEW_DDL,
    AI_PROPOSAL_REVIEW_PAGE_SIZE,
    ProposalReviewBinding,
    ProposalReviewError,
    ProposalReviewPreview,
    append_proposal_review,
    read_proposal_review_page,
)
from app.local_runtime.identity import LocalPrincipal

_PRINCIPAL = LocalPrincipal(
    installation_id="10000000-0000-4000-8000-000000000001",
    workspace_id="10000000-0000-4000-8000-000000000002",
    organization_id="10000000-0000-4000-8000-000000000003",
)
_FOREIGN_ID = "10000000-0000-4000-8000-000000000004"
_PROPOSAL_ID = "a" * 32
_PREVIEW_ID = "b" * 32
_BINDING = ProposalReviewBinding(
    finding_id="local-finding",
    asset_id="local-asset",
    target_id="local-connection",
    snapshot_id="c" * 64,
    graph_schema_version=1,
    finding_digest="d" * 64,
    evidence_digest="e" * 64,
    policy_revision=2,
)
_PROPOSAL_FRAME = (
    b'{"schema_version":1,"status":"proposal","operation_id":"block_recorded_connection","target_ref":"c1",'
    b'"evidence_refs":[{"kind":"finding","ref":"f1"},{"kind":"asset","ref":"a1"},'
    b'{"kind":"connection","ref":"c1"}]}'
)


class ProposalReviewTests(unittest.TestCase):
    def setUp(self):
        self.connection = self.enterContext(closing(sqlite3.connect(":memory:", isolation_level=None)))
        self.connection.execute("PRAGMA foreign_keys = ON")
        self.connection.execute("PRAGMA trusted_schema = OFF")
        self.connection.execute("CREATE TABLE organizations (id TEXT PRIMARY KEY)")
        for statement in (*schema_v2.STATEMENTS, *AI_PROPOSAL_REVIEW_DDL):
            self.connection.execute(statement)
        self.connection.execute("INSERT INTO organizations VALUES (?)", (_PRINCIPAL.organization_id,))
        self.connection.execute(
            "INSERT INTO workspace_meta VALUES (1, ?, ?, ?)",
            (_PRINCIPAL.installation_id, _PRINCIPAL.workspace_id, _PRINCIPAL.organization_id),
        )
        self.connection.execute(
            """CREATE TABLE fixture_evidence (
                organization_id TEXT, finding_id TEXT, asset_id TEXT, target_id TEXT,
                snapshot_id TEXT, graph_schema_version INTEGER, finding_digest TEXT,
                evidence_digest TEXT, policy_revision INTEGER
            )""",
        )
        self.connection.execute(
            "INSERT INTO fixture_evidence VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (_PRINCIPAL.organization_id, _BINDING.finding_id, _BINDING.asset_id, _BINDING.target_id,
             _BINDING.snapshot_id, _BINDING.graph_schema_version, _BINDING.finding_digest,
             _BINDING.evidence_digest, _BINDING.policy_revision),
        )
        self.proposal = validate_remediation_proposal(
            _PROPOSAL_FRAME,
            reference_kinds={"f1": "finding", "a1": "asset", "c1": "connection"},
            allowed_pairs={("block_recorded_connection", "c1")},
            finding_ref="f1",
            asset_ref="a1",
        )
        self.assertIsInstance(self.proposal, ValidatedRemediationProposal)

    def _resolve_current(self, connection, principal, binding, proposal):
        self.assertIs(connection, self.connection)
        self.assertTrue(connection.in_transaction)
        self.assertEqual(proposal, self.proposal)
        row = connection.execute(
            """SELECT finding_id, asset_id, target_id, snapshot_id, graph_schema_version,
                      finding_digest, evidence_digest, policy_revision
               FROM fixture_evidence WHERE organization_id = ? AND finding_id = ? AND asset_id = ?""",
            (principal.organization_id, binding.finding_id, binding.asset_id),
        ).fetchone()
        return ProposalReviewBinding(*row) if row is not None else None

    def _append(self, **changes):
        arguments = {
            "connection": self.connection,
            "principal": _PRINCIPAL,
            "proposal": self.proposal,
            "proposal_id": _PROPOSAL_ID,
            "binding": _BINDING,
            "preview": ProposalReviewPreview("observed", _PREVIEW_ID),
            "decision": "reviewed",
            "resolve_current": self._resolve_current,
        }
        return append_proposal_review(**(arguments | changes))

    def _history(self, **options):
        return read_proposal_review_page(self.connection, _PRINCIPAL, **options)

    def test_scope_matches_the_leased_principal_on_reads_and_writes(self):
        record = self._append()
        foreign_scopes = (
            replace(_PRINCIPAL, organization_id=_FOREIGN_ID),
            replace(_PRINCIPAL, workspace_id=_FOREIGN_ID),
            replace(_PRINCIPAL, installation_id=_FOREIGN_ID),
            {"organization_id": _PRINCIPAL.organization_id},
        )
        for principal in foreign_scopes:
            with self.subTest(principal=principal):
                with self.assertRaisesRegex(ProposalReviewError, "^invalid_scope$"):
                    self._append(principal=principal)
                with self.assertRaisesRegex(ProposalReviewError, "^invalid_scope$"):
                    read_proposal_review_page(self.connection, principal, after=_PROPOSAL_ID)
        with self.assertRaisesRegex(ProposalReviewError, "^stale_review$"):
            self._append(proposal_id="1" * 32, binding=replace(_BINDING, finding_id="foreign-finding"))
        self.assertEqual(self._history(), {"records": [record], "next_cursor": None})

    def test_stale_snapshot_evidence_and_policy_leave_no_review(self):
        changes = {
            "snapshot_id": "1" * 64,
            "graph_schema_version": 2,
            "finding_digest": "2" * 64,
            "evidence_digest": "3" * 64,
            "policy_revision": 1,
            "target_id": "foreign-connection",
        }
        for field, value in changes.items():
            with self.subTest(field=field), self.assertRaisesRegex(ProposalReviewError, "^stale_review$"):
                self._append(binding=replace(_BINDING, **{field: value}))
        self.assertEqual(self._history(), {"records": [], "next_cursor": None})

    def test_retry_preserves_the_exact_decision_and_preview_binding(self):
        first = self._append()
        self.assertEqual(first, self._append())
        self.assertEqual(first["decision"], "reviewed")
        self.assertEqual(first["preview_id"], _PREVIEW_ID)
        self.assertEqual(first["snapshot_id"], _BINDING.snapshot_id)
        self.assertEqual(first["finding_digest"], _BINDING.finding_digest)
        self.assertEqual(first["evidence_digest"], _BINDING.evidence_digest)
        self.assertEqual(first["policy_revision"], _BINDING.policy_revision)
        self.assertRegex(first["proposal_digest"], r"^[0-9a-f]{64}$")
        self.assertNotIn("evidence_refs", first)
        self.assertNotIn("target_ref", first)

        conflicts = (
            {"decision": "dismissed"},
            {"preview": ProposalReviewPreview("observed", "d" * 32)},
            {"preview": ProposalReviewPreview("skipped")},
            {"binding": replace(_BINDING, evidence_digest="1" * 64)},
            {"proposal": replace(self.proposal, evidence_refs=(
                *self.proposal.evidence_refs, ProposalEvidenceRef("connection", "c2"),
            ))},
        )
        for changes in conflicts:
            with self.subTest(changes=changes), self.assertRaisesRegex(ProposalReviewError, "^conflicting_review$"):
                self._append(**changes)

        self.connection.execute("UPDATE fixture_evidence SET policy_revision = 3")
        self.assertEqual(first, self._append())
        self.assertEqual(self._history(), {"records": [first], "next_cursor": None})

    def test_advisory_decisions_distinguish_skipped_and_unavailable_previews(self):
        for index, state in enumerate(("skipped", "unavailable")):
            with self.subTest(state=state):
                record = self._append(
                    proposal_id=f"{index:032x}", preview=ProposalReviewPreview(state), decision="dismissed",
                )
                self.assertEqual(record["preview_state"], state)
                self.assertIsNone(record["preview_id"])
                self.assertEqual(record["decision"], "dismissed")

    def test_invalid_review_and_unsupported_operations_are_rejected(self):
        with self.assertRaisesRegex(ProposalReviewError, "^unsupported_operation$"):
            self._append(proposal=replace(self.proposal, operation_id="patch_host"))
        invalid = (
            {"decision": "approved"},
            {"proposal_id": "A" * 32},
            {"preview": ProposalReviewPreview("observed")},
            {"preview": ProposalReviewPreview("unavailable", _PREVIEW_ID)},
            {"binding": replace(_BINDING, finding_id="private finding text")},
            {"binding": replace(_BINDING, target_id="x" * 129)},
            {"binding": replace(_BINDING, policy_revision=True)},
            {"binding": replace(_BINDING, snapshot_id="invalid")},
            {"proposal": replace(self.proposal, operation_id="remove_recorded_exposure")},
        )
        for changes in invalid:
            with self.subTest(changes=changes), self.assertRaisesRegex(ProposalReviewError, "^invalid_review$"):
                self._append(**changes)
        self.assertEqual(self._history(), {"records": [], "next_cursor": None})

    def test_write_failure_rolls_back_the_insert(self):
        self.connection.execute(
            """CREATE TRIGGER fixture_audit_failure AFTER INSERT ON ai_proposal_reviews
               BEGIN SELECT RAISE(FAIL, 'synthetic review failure'); END""",
        )
        with self.assertRaisesRegex(sqlite3.IntegrityError, "synthetic review failure"):
            self._append()
        self.assertFalse(self.connection.in_transaction)
        self.assertEqual(self._history(), {"records": [], "next_cursor": None})
        self.connection.execute("DROP TRIGGER fixture_audit_failure")
        self.assertEqual(self._append()["proposal_id"], _PROPOSAL_ID)

    def test_keyset_pages_are_bounded_and_break_timestamp_ties_by_id(self):
        count = AI_PROPOSAL_REVIEW_PAGE_SIZE + 2
        times = [2_000_000, *([1_000_000] * (count - 1))]
        with patch("app.local_runtime.ai_proposal_review.time_ns", side_effect=times):
            records = [self._append(proposal_id=f"{index:032x}") for index in range(count)]
        ordered = [records[0], *reversed(records[1:])]
        self.connection.row_factory = sqlite3.Row

        page = self._history()
        self.assertEqual(page["records"], ordered[:AI_PROPOSAL_REVIEW_PAGE_SIZE])
        self.assertEqual(page["next_cursor"], ordered[-3]["proposal_id"])
        page = self._history(after=page["next_cursor"], limit=1)
        self.assertEqual(page, {"records": ordered[-2:-1], "next_cursor": ordered[-2]["proposal_id"]})
        self.assertEqual(self._history(after=page["next_cursor"], limit=1), {
            "records": ordered[-1:], "next_cursor": None,
        })

        invalid = ({"after": "bad"}, {"after": "f" * 32}, {"limit": True}, {"limit": 0}, {"limit": count})
        for options in invalid:
            with self.subTest(options=options), self.assertRaisesRegex(ProposalReviewError, "^invalid_page$"):
                self._history(**options)
