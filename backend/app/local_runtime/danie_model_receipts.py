"""
[INPUT]: The current leased workspace principal and an approved model pointer change.
[OUTPUT]: Additive receipt storage and exact committed activation or rollback reads.
[POS]: Stores the operator receipt in the same transaction as the model pointer.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from sqlite3 import Connection

from .identity import LocalPrincipal


DANIE_MODEL_RECEIPT_SCHEMA_V14 = (
    """
    CREATE TABLE danie_model_change_receipt (
        workspace_id TEXT NOT NULL,
        installation_id TEXT NOT NULL,
        approval_id TEXT NOT NULL CHECK (length(approval_id) = 36),
        action TEXT NOT NULL CHECK (action IN ('activate', 'rollback')),
        active_digest TEXT NOT NULL CHECK (length(active_digest) = 64),
        previous_digest TEXT NOT NULL CHECK (length(previous_digest) = 64 AND previous_digest != active_digest),
        runtime_generation INTEGER NOT NULL CHECK (runtime_generation BETWEEN 1 AND 9007199254740991),
        writer_generation INTEGER NOT NULL CHECK (writer_generation > 0),
        committed_at_ms INTEGER NOT NULL CHECK (committed_at_ms >= 0),
        PRIMARY KEY (workspace_id, approval_id)
    )
    """,
)


def read_model_receipt(
    connection: Connection, principal: LocalPrincipal, approval_id: str, runtime_generation: int,
) -> dict | None:
    row = connection.execute(
        """SELECT action, active_digest, previous_digest, runtime_generation
           FROM danie_model_change_receipt
           WHERE workspace_id = ? AND installation_id = ? AND approval_id = ?""",
        (principal.workspace_id, principal.installation_id, approval_id),
    ).fetchone()
    if row is None:
        return None
    action, active, previous, committed_generation = row
    return {
        "approval_id": approval_id,
        "action": action,
        "active_digest": active,
        "previous_digest": previous,
        "runtime_generation": runtime_generation,
        "committed_runtime_generation": committed_generation,
        "reactivated_training": False,
    }


def insert_model_receipt(
    connection: Connection, principal: LocalPrincipal, approval_id: str, action: str,
    target: str, previous: str, runtime_generation: int, writer_generation: int, now_ms: int,
) -> None:
    connection.execute(
        """INSERT INTO danie_model_change_receipt (
               workspace_id, installation_id, approval_id, action, active_digest, previous_digest,
               runtime_generation, writer_generation, committed_at_ms
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            principal.workspace_id, principal.installation_id, approval_id, action, target, previous,
            runtime_generation, writer_generation, now_ms,
        ),
    )
