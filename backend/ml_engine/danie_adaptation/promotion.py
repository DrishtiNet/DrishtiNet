"""Atomic manual promotion and rollback for one local bundle pointer.

[INPUT]: A disposable SQLite path, candidate bytes, and an explicit approval.
[OUTPUT]: The active digest and generation. Rejected calls leave the pointer unchanged.
[POS]: DN-R04. Gate acceptance is not approval. Old decision rows are not rewritten.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from .canonical import CanonicalError, load_object, sha256_hex
from .drift import SCHEMA


class PromotionError(ValueError):
    """A promotion or rollback refusal. The message is a stable code."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


class PromotionStore:
    """One pointer row. Bundle inserts commit before the pointer swap."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._connection = sqlite3.connect(path)
        self._connection.execute("PRAGMA foreign_keys = ON")
        self._connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS bundles (
                digest TEXT PRIMARY KEY,
                body TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS pointer (
                singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                active_digest TEXT NOT NULL,
                previous_digest TEXT,
                generation INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS decisions (
                decision_id INTEGER PRIMARY KEY,
                evidence_id TEXT NOT NULL,
                bundle_digest TEXT NOT NULL,
                status TEXT NOT NULL
            );
            """
        )
        self._connection.commit()

    def close(self) -> None:
        self._connection.close()

    def install_initial(self, artifact: bytes) -> dict[str, object]:
        body = _require_bundle(artifact)
        digest = sha256_hex(artifact)
        if self._connection.execute("SELECT singleton FROM pointer").fetchone() is not None:
            raise PromotionError("already_installed")
        with self._connection:
            self._connection.execute("INSERT INTO bundles(digest, body) VALUES (?, ?)", (digest, body))
            self._connection.execute(
                "INSERT INTO pointer(singleton, active_digest, previous_digest, generation) VALUES (1, ?, NULL, 1)",
                (digest,),
            )
        return self.pointer()

    def pointer(self) -> dict[str, object]:
        row = self._connection.execute(
            "SELECT active_digest, previous_digest, generation FROM pointer WHERE singleton = 1"
        ).fetchone()
        if row is None:
            raise PromotionError("not_installed")
        return {"active_digest": row[0], "previous_digest": row[1], "generation": row[2]}

    def add_decision(self, evidence_id: str, status: str) -> None:
        active = self.pointer()["active_digest"]
        with self._connection:
            self._connection.execute(
                "INSERT INTO decisions(evidence_id, bundle_digest, status) VALUES (?, ?, ?)",
                (evidence_id, active, status),
            )

    def decisions(self) -> list[tuple[str, str, str]]:
        return list(self._connection.execute(
            "SELECT evidence_id, bundle_digest, status FROM decisions ORDER BY decision_id"
        ))

    def promote(
        self,
        artifact: bytes,
        report: dict[str, object],
        *,
        approved: bool,
        expected_generation: int,
        crash: str | None = None,
    ) -> dict[str, object]:
        """Swap the pointer only after an accepted report and explicit approval."""
        if approved is not True:
            raise PromotionError("not_approved")
        if report.get("cancelled") is True:
            raise PromotionError("cancelled")
        if report.get("accepted") is not True:
            raise PromotionError("gate_rejected")
        digest = sha256_hex(artifact)
        if report.get("digest") != digest:
            raise PromotionError("tampered")
        _require_bundle(artifact)
        current = self.pointer()
        if report.get("bound_generation") != current["generation"] or expected_generation != current["generation"]:
            raise PromotionError("stale_or_concurrent")
        if current["active_digest"] == digest:
            return current
        stored = self._connection.execute("SELECT digest FROM bundles WHERE digest = ?", (digest,)).fetchone()
        if stored is None:
            with self._connection:
                self._connection.execute(
                    "INSERT INTO bundles(digest, body) VALUES (?, ?)",
                    (digest, artifact.decode("utf-8")),
                )
        if crash == "before_swap":
            return self.pointer()
        with self._connection:
            cursor = self._connection.execute(
                """
                UPDATE pointer
                SET previous_digest = active_digest, active_digest = ?, generation = generation + 1
                WHERE singleton = 1 AND generation = ?
                """,
                (digest, expected_generation),
            )
            if cursor.rowcount != 1:
                raise PromotionError("stale_or_concurrent")
        updated = self.pointer()
        if crash == "after_swap":
            return updated
        return updated

    def promote_controlled(
        self,
        artifact: bytes,
        *,
        rows: list[dict[str, object]],
        train_ids: list[str],
        validation_ids: list[str],
        calibration_ids: list[str],
        test_ids: list[str],
        baseline_digest: str,
        feature_contract: str,
        policy_revision: str,
        workspace_id: str,
        expected_generation: int,
        authorization: str,
        seal,
    ) -> dict[str, object]:
        """Promote only after the controlled evaluator accepts the artifact.

        The caller does not supply an approval flag or the metric block.
        """
        if authorization != "native_operator":
            raise PromotionError("not_authorized")
        from .gate import evaluate_sealed

        report = evaluate_sealed(
            artifact,
            rows=rows,
            train_ids=train_ids,
            validation_ids=validation_ids,
            calibration_ids=calibration_ids,
            test_ids=test_ids,
            baseline_digest=baseline_digest,
            feature_contract=feature_contract,
            policy_revision=policy_revision,
            workspace_id=workspace_id,
            seal=seal,
        )
        if report.get("accepted") is not True or report.get("caller_metrics_accepted") is not False:
            raise PromotionError("gate_rejected")
        promoted = dict(report)
        promoted["bound_generation"] = expected_generation
        return self.promote(artifact, promoted, approved=True, expected_generation=expected_generation)

    def rollback(self) -> dict[str, object]:
        """Restore the previous compatible bundle. Decision history stays as written."""
        current = self.pointer()
        previous = current["previous_digest"]
        if type(previous) is not str:
            raise PromotionError("nothing_to_restore")
        row = self._connection.execute("SELECT body FROM bundles WHERE digest = ?", (previous,)).fetchone()
        if row is None:
            raise PromotionError("incompatible_rollback")
        try:
            body = load_object(row[0].encode("utf-8"))
        except CanonicalError:
            raise PromotionError("incompatible_rollback") from None
        if body.get("schema") != SCHEMA:
            raise PromotionError("incompatible_rollback")
        with self._connection:
            cursor = self._connection.execute(
                """
                UPDATE pointer
                SET previous_digest = active_digest, active_digest = ?, generation = generation + 1
                WHERE singleton = 1 AND generation = ?
                """,
                (previous, current["generation"]),
            )
            if cursor.rowcount != 1:
                raise PromotionError("stale_or_concurrent")
        return self.pointer()

    def reopen(self) -> PromotionStore:
        self.close()
        return PromotionStore(self.path)


def _require_bundle(artifact: bytes) -> str:
    try:
        body = load_object(artifact)
    except CanonicalError as error:
        raise PromotionError(error.code) from None
    if body.get("schema") != SCHEMA:
        raise PromotionError("incompatible")
    for field in ("median", "sigma", "epsilon"):
        if field not in body:
            raise PromotionError("incompatible")
    text = artifact.decode("utf-8")
    if json.loads(text) != body:
        raise PromotionError("incompatible")
    return text
