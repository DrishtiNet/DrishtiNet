"""
[INPUT]: A workspace SQLite connection with the validated migration schema
[OUTPUT]: The local principal and its installation, workspace, and organization IDs
[POS]: Creates or adopts one organization without a legacy account or producer session.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from sqlite3 import Connection
from uuid import NAMESPACE_URL, RFC_4122, UUID, uuid4, uuid5

_DEMO_ORGANIZATION_ID = str(uuid5(NAMESPACE_URL, "urn:drishtinet:legacy-demo-sandbox"))
_DEMO_ORGANIZATION_SLUG = "acme-retail"
_LEGACY_IDENTITY_TABLES = ("users", "agents", "endpoint_agents", "endpoint_pairing_sessions")


class PrincipalError(Exception):
    """Workspace identity failed validation."""

    code = "workspace_identity_invalid"


def _canonical_uuid(value: object) -> bool:
    if not isinstance(value, str):
        return False
    try:
        parsed = UUID(value)
    except ValueError:
        return False
    return str(parsed) == value and parsed.variant == RFC_4122


@dataclass(frozen=True)
class LocalPrincipal:
    """Non-secret workspace scope for internal operations."""

    installation_id: str
    workspace_id: str
    organization_id: str

    def __post_init__(self) -> None:
        if not all(_canonical_uuid(value) for value in (
            self.installation_id, self.workspace_id, self.organization_id,
        )):
            raise PrincipalError("Invalid workspace identity")


def _workspace_organization(connection: Connection) -> str:
    organizations = connection.execute("SELECT id, slug FROM main.organizations LIMIT 2").fetchall()
    if len(organizations) != 1:
        raise PrincipalError("Workspace must contain one organization")
    organization_id, slug = organizations[0]
    if not _canonical_uuid(organization_id) or not isinstance(slug, str) or not slug.strip():
        raise PrincipalError("Invalid workspace organization")
    if organization_id == _DEMO_ORGANIZATION_ID or slug.strip().casefold() == _DEMO_ORGANIZATION_SLUG:
        raise PrincipalError("Sample organizations cannot be used as a workspace")
    return organization_id


def _check_scope(connection: Connection, organization_id: str) -> None:
    # The pinned schema binds the other organization-scoped tables by foreign key.
    if connection.execute("PRAGMA main.foreign_key_check").fetchone() is not None:
        raise PrincipalError("Invalid workspace references")
    foreign_pairing = connection.execute(
        "SELECT 1 FROM main.endpoint_pairing_sessions WHERE org_id <> ? LIMIT 1",
        (organization_id,),
    ).fetchone()
    if foreign_pairing is not None:
        raise PrincipalError("Invalid workspace references")


def validate_legacy_identity(connection: Connection) -> str:
    """Return the sole supported legacy organization ID without changing data."""
    organization_id = _workspace_organization(connection)
    _check_scope(connection, organization_id)
    return organization_id


def load_principal(connection: Connection) -> LocalPrincipal:
    rows = connection.execute(
        "SELECT singleton, installation_id, workspace_id, organization_id FROM main.workspace_meta LIMIT 2",
    ).fetchall()
    if len(rows) != 1 or rows[0][0] != 1:
        raise PrincipalError("Workspace identity is missing or ambiguous")
    principal = LocalPrincipal(*rows[0][1:])
    if principal.organization_id != _workspace_organization(connection):
        raise PrincipalError("Workspace organization does not match its identity")
    _check_scope(connection, principal.organization_id)
    for table in _LEGACY_IDENTITY_TABLES:
        if connection.execute(f"SELECT 1 FROM main.{table} LIMIT 1").fetchone() is not None:
            raise PrincipalError("Workspace still contains legacy identities")
    return principal


def initialize_principal(connection: Connection, *, legacy: bool = False) -> LocalPrincipal:
    """Write the local scope inside the caller's migration transaction."""
    if not connection.in_transaction:
        raise PrincipalError("Workspace identity requires a migration transaction")
    if connection.execute("SELECT 1 FROM main.workspace_meta LIMIT 1").fetchone() is not None:
        raise PrincipalError("Workspace identity already exists")

    if legacy:
        organization_id = validate_legacy_identity(connection)
        connection.execute("PRAGMA main.secure_delete = ON")
        for table in _LEGACY_IDENTITY_TABLES:
            connection.execute(f"DELETE FROM main.{table}")
    else:
        organization_id = str(uuid4())
        now = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S.%f")
        connection.execute(
            "INSERT INTO main.organizations (id, name, slug, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
            (organization_id, "Local Workspace", "local-workspace", now, now),
        )

    connection.execute(
        "INSERT INTO main.workspace_meta (singleton, installation_id, workspace_id, organization_id) "
        "VALUES (1, ?, ?, ?)",
        (str(uuid4()), str(uuid4()), organization_id),
    )
    return load_principal(connection)
