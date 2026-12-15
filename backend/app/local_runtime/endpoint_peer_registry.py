"""
[INPUT]: Uses a leased SQLite connection, the trusted local principal, and cryptography to validate native-approved DER.
[OUTPUT]: Defines schema v9 bindings and v11 retirement history. Registers, rotates, resolves, revokes, and lists scoped peers.
[POS]: Persists native-approved public identity. A scoped revocation checks the approved fingerprint inside the writer transaction.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

import hashlib
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from uuid import uuid4

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_der_public_key

from .identity import LocalPrincipal, _canonical_uuid

ENDPOINT_PEER_SCHEMA_VERSION = 9
ENDPOINT_PEER_ROTATION_SCHEMA_VERSION = 11
MAX_ENDPOINT_PUBLIC_KEY_BYTES = 4096
MAX_ENDPOINT_PEERS = 256
MAX_ENDPOINT_PEER_RETIREMENTS = 4096
_FINGERPRINT_BYTES = 32
_MAX_TIME = 2**53 - 1

ENDPOINT_PEER_SCHEMA_V9 = (
    f"""
    CREATE TABLE endpoint_peers (
        organization_id TEXT NOT NULL REFERENCES workspace_meta(organization_id),
        endpoint_id TEXT NOT NULL CHECK (
            endpoint_id GLOB '????????-????-4???-[89ab]???-????????????'
            AND endpoint_id NOT GLOB '*[^0-9a-f-]*'
            AND length(replace(endpoint_id, '-', '')) = 32
        ),
        fingerprint BLOB NOT NULL CHECK (typeof(fingerprint) = 'blob' AND length(fingerprint) = {_FINGERPRINT_BYTES}),
        public_key_der BLOB NOT NULL CHECK (
            typeof(public_key_der) = 'blob' AND length(public_key_der) BETWEEN 1 AND {MAX_ENDPOINT_PUBLIC_KEY_BYTES}
        ),
        enrolled_at_ms INTEGER NOT NULL CHECK (
            typeof(enrolled_at_ms) = 'integer' AND enrolled_at_ms BETWEEN 0 AND {_MAX_TIME}
        ),
        revoked_at_ms INTEGER CHECK (
            revoked_at_ms IS NULL OR (typeof(revoked_at_ms) = 'integer' AND revoked_at_ms BETWEEN 0 AND {_MAX_TIME})
        ),
        PRIMARY KEY (organization_id, endpoint_id),
        UNIQUE (organization_id, fingerprint)
    )
    """,
)

ENDPOINT_PEER_ROTATION_SCHEMA_V11 = (
    f"""
    CREATE TABLE endpoint_peer_retirements (
        organization_id TEXT NOT NULL,
        endpoint_id TEXT NOT NULL,
        retired_fingerprint BLOB NOT NULL CHECK (
            typeof(retired_fingerprint) = 'blob' AND length(retired_fingerprint) = {_FINGERPRINT_BYTES}
        ),
        replacement_fingerprint BLOB NOT NULL CHECK (
            typeof(replacement_fingerprint) = 'blob' AND length(replacement_fingerprint) = {_FINGERPRINT_BYTES}
            AND replacement_fingerprint != retired_fingerprint
        ),
        retired_at_ms INTEGER NOT NULL CHECK (
            typeof(retired_at_ms) = 'integer' AND retired_at_ms BETWEEN 0 AND {_MAX_TIME}
        ),
        PRIMARY KEY (organization_id, retired_fingerprint),
        FOREIGN KEY (organization_id, endpoint_id) REFERENCES endpoint_peers(organization_id, endpoint_id)
    )
    """,
)


class EndpointPeerStoreError(ValueError):
    """The workspace or endpoint binding cannot be used."""


@dataclass(frozen=True, slots=True)
class EndpointPeer:
    endpoint_id: str
    fingerprint: bytes
    public_key_der: bytes
    enrolled_at_ms: int
    revoked_at_ms: int | None


@dataclass(frozen=True, slots=True)
class EndpointPeerSummary:
    endpoint_id: str
    fingerprint: bytes
    enrolled_at_ms: int
    revoked_at_ms: int | None


def _require_scope(connection: sqlite3.Connection, principal: LocalPrincipal) -> None:
    if connection.execute(
        """SELECT 1 FROM main.workspace_meta
           WHERE singleton = 1 AND installation_id = ? AND workspace_id = ? AND organization_id = ?""",
        (principal.installation_id, principal.workspace_id, principal.organization_id),
    ).fetchone() is None:
        raise EndpointPeerStoreError("invalid_scope")


@contextmanager
def _peer_write(connection: sqlite3.Connection, principal: LocalPrincipal) -> Iterator[None]:
    connection.execute("BEGIN IMMEDIATE")
    try:
        _require_scope(connection, principal)
        yield
        connection.execute("COMMIT")
    finally:
        if connection.in_transaction:
            connection.execute("ROLLBACK")


def _validate_fingerprint(fingerprint: bytes) -> None:
    if type(fingerprint) is not bytes or len(fingerprint) != _FINGERPRINT_BYTES:
        raise EndpointPeerStoreError("invalid_fingerprint")


def _validate_binding(public_key_der: bytes, fingerprint: bytes) -> None:
    _validate_fingerprint(fingerprint)
    if type(public_key_der) is not bytes or not 1 <= len(public_key_der) <= MAX_ENDPOINT_PUBLIC_KEY_BYTES:
        raise EndpointPeerStoreError("invalid_public_key")
    if hashlib.sha256(public_key_der).digest() != fingerprint:
        raise EndpointPeerStoreError("fingerprint_mismatch")
    try:
        key = load_der_public_key(public_key_der)
        canonical = key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    except (ValueError, UnsupportedAlgorithm):
        raise EndpointPeerStoreError("invalid_public_key") from None
    if canonical != public_key_der:
        raise EndpointPeerStoreError("invalid_public_key")


def _find_peer(connection: sqlite3.Connection, organization_id: str, fingerprint: bytes) -> EndpointPeer | None:
    row = connection.execute(
        """SELECT endpoint_id, fingerprint, public_key_der, enrolled_at_ms, revoked_at_ms
           FROM main.endpoint_peers WHERE organization_id = ? AND fingerprint = ?""",
        (organization_id, fingerprint),
    ).fetchone()
    return EndpointPeer(*row) if row is not None else None


def _find_retirement(
    connection: sqlite3.Connection, organization_id: str, fingerprint: bytes,
) -> tuple[str, bytes] | None:
    row = connection.execute(
        """SELECT endpoint_id, replacement_fingerprint FROM main.endpoint_peer_retirements
           WHERE organization_id = ? AND retired_fingerprint = ?""",
        (organization_id, fingerprint),
    ).fetchone()
    return (row[0], row[1]) if row is not None else None


def commit_endpoint_peer(
    connection: sqlite3.Connection, principal: LocalPrincipal, public_key_der: bytes, fingerprint: bytes,
    *, enrolled_at_ms: int,
) -> EndpointPeer:
    """Commit the native-approved key on an idle leased writer and return its binding."""
    _validate_binding(public_key_der, fingerprint)
    if type(enrolled_at_ms) is not int or not 0 <= enrolled_at_ms <= _MAX_TIME:
        raise EndpointPeerStoreError("invalid_enrollment_time")

    with _peer_write(connection, principal):
        organization_id = principal.organization_id
        if _find_retirement(connection, organization_id, fingerprint) is not None:
            raise EndpointPeerStoreError("peer_retired")
        existing = _find_peer(connection, organization_id, fingerprint)
        if existing is not None:
            if existing.revoked_at_ms is not None:
                raise EndpointPeerStoreError("peer_revoked")
            if existing.public_key_der != public_key_der:
                raise EndpointPeerStoreError("peer_binding_conflict")
            return existing

        count, = connection.execute(
            "SELECT count(*) FROM main.endpoint_peers WHERE organization_id = ?", (organization_id,),
        ).fetchone()
        if count >= MAX_ENDPOINT_PEERS:
            raise EndpointPeerStoreError("peer_registry_full")

        endpoint_id = str(uuid4())
        connection.execute(
            """INSERT INTO main.endpoint_peers
               (organization_id, endpoint_id, fingerprint, public_key_der, enrolled_at_ms)
               VALUES (?, ?, ?, ?, ?)""",
            (organization_id, endpoint_id, fingerprint, public_key_der, enrolled_at_ms),
        )
        return EndpointPeer(endpoint_id, fingerprint, public_key_der, enrolled_at_ms, None)


def rotate_endpoint_peer(
    connection: sqlite3.Connection, principal: LocalPrincipal, endpoint_id: str,
    expected_old_fingerprint: bytes, replacement_public_key_der: bytes, replacement_fingerprint: bytes,
    *, rotated_at_ms: int,
) -> EndpointPeer | None:
    """Rotate an active binding on the leased writer, or return None for an absent endpoint."""
    if not _canonical_uuid(endpoint_id):
        raise EndpointPeerStoreError("invalid_endpoint_id")
    _validate_fingerprint(expected_old_fingerprint)
    _validate_binding(replacement_public_key_der, replacement_fingerprint)
    if type(rotated_at_ms) is not int or not 0 <= rotated_at_ms <= _MAX_TIME:
        raise EndpointPeerStoreError("invalid_rotation_time")
    if expected_old_fingerprint == replacement_fingerprint:
        raise EndpointPeerStoreError("peer_rotation_conflict")

    with _peer_write(connection, principal):
        organization_id = principal.organization_id
        scope = (organization_id, endpoint_id)
        row = connection.execute(
            """SELECT endpoint_id, fingerprint, public_key_der, enrolled_at_ms, revoked_at_ms
               FROM main.endpoint_peers WHERE organization_id = ? AND endpoint_id = ?""",
            scope,
        ).fetchone()
        if row is None:
            return None
        current = EndpointPeer(*row)
        if current.revoked_at_ms is not None:
            raise EndpointPeerStoreError("peer_revoked")
        if _find_retirement(connection, organization_id, replacement_fingerprint) is not None:
            raise EndpointPeerStoreError("peer_retired")
        if current.fingerprint != expected_old_fingerprint:
            if (
                current.fingerprint == replacement_fingerprint
                and current.public_key_der == replacement_public_key_der
                and _find_retirement(connection, organization_id, expected_old_fingerprint)
                == (endpoint_id, replacement_fingerprint)
            ):
                return current
            raise EndpointPeerStoreError("peer_rotation_conflict")
        if _find_peer(connection, organization_id, replacement_fingerprint) is not None:
            raise EndpointPeerStoreError("peer_binding_conflict")

        count, = connection.execute(
            "SELECT count(*) FROM main.endpoint_peer_retirements WHERE organization_id = ?", (organization_id,),
        ).fetchone()
        if count >= MAX_ENDPOINT_PEER_RETIREMENTS:
            raise EndpointPeerStoreError("peer_rotation_history_full")

        connection.execute(
            """INSERT INTO main.endpoint_peer_retirements
               (organization_id, endpoint_id, retired_fingerprint, replacement_fingerprint, retired_at_ms)
               VALUES (?, ?, ?, ?, ?)""",
            (*scope, expected_old_fingerprint, replacement_fingerprint, rotated_at_ms),
        )
        connection.execute(
            """UPDATE main.endpoint_peers SET fingerprint = ?, public_key_der = ?
               WHERE organization_id = ? AND endpoint_id = ?""",
            (replacement_fingerprint, replacement_public_key_der, *scope),
        )
        return EndpointPeer(endpoint_id, replacement_fingerprint, replacement_public_key_der, current.enrolled_at_ms, None)


def read_endpoint_by_id(
    connection: sqlite3.Connection, principal: LocalPrincipal, endpoint_id: str,
) -> EndpointPeer | None:
    """Read the current binding under the exact workspace principal."""
    if not _canonical_uuid(endpoint_id):
        raise EndpointPeerStoreError("invalid_endpoint_id")
    _require_scope(connection, principal)
    row = connection.execute(
        """SELECT endpoint_id, fingerprint, public_key_der, enrolled_at_ms, revoked_at_ms
           FROM main.endpoint_peers WHERE organization_id = ? AND endpoint_id = ?""",
        (principal.organization_id, endpoint_id),
    ).fetchone()
    return EndpointPeer(*row) if row is not None else None


def read_endpoint_rotation(
    connection: sqlite3.Connection, principal: LocalPrincipal, endpoint_id: str,
    before: bytes, after: bytes,
) -> int | None:
    """Recognize an exact committed transition while its replacement remains active."""
    _validate_fingerprint(before)
    _validate_fingerprint(after)
    if not _canonical_uuid(endpoint_id):
        raise EndpointPeerStoreError("invalid_endpoint_id")
    _require_scope(connection, principal)
    row = connection.execute(
        """SELECT r.retired_at_ms
           FROM main.endpoint_peer_retirements r
           JOIN main.endpoint_peers p USING (organization_id, endpoint_id)
           WHERE r.organization_id = ? AND r.endpoint_id = ? AND r.retired_fingerprint = ?
             AND r.replacement_fingerprint = ? AND p.fingerprint = ? AND p.revoked_at_ms IS NULL""",
        (principal.organization_id, endpoint_id, before, after, after),
    ).fetchone()
    return row[0] if row is not None else None


def resolve_endpoint_peer(
    connection: sqlite3.Connection, principal: LocalPrincipal, fingerprint: bytes,
) -> EndpointPeer | None:
    """Resolve an active binding in the caller's leased read snapshot."""
    _validate_fingerprint(fingerprint)
    _require_scope(connection, principal)
    organization_id = principal.organization_id
    peer = _find_peer(connection, organization_id, fingerprint)
    if peer is None or peer.revoked_at_ms is not None:
        return None
    if _find_retirement(connection, organization_id, fingerprint) is not None:
        return None
    try:
        _validate_binding(peer.public_key_der, fingerprint)
    except EndpointPeerStoreError:
        raise EndpointPeerStoreError("peer_binding_conflict") from None
    return peer


def list_endpoint_peers(
    connection: sqlite3.Connection, principal: LocalPrincipal,
) -> list[EndpointPeerSummary]:
    """Read active and revoked peer summaries in the caller's leased snapshot."""
    _require_scope(connection, principal)
    rows = connection.execute(
        """SELECT endpoint_id, fingerprint, enrolled_at_ms, revoked_at_ms
           FROM main.endpoint_peers WHERE organization_id = ?
           ORDER BY enrolled_at_ms DESC, endpoint_id ASC LIMIT ?""",
        (principal.organization_id, MAX_ENDPOINT_PEERS),
    )
    return [EndpointPeerSummary(*row) for row in rows]


def revoke_endpoint_peer(
    connection: sqlite3.Connection, principal: LocalPrincipal, endpoint_id: str, *, revoked_at_ms: int,
    expected_fingerprint: bytes | None = None,
) -> int | None:
    """Keep the first revocation time, or return None if the endpoint ID is absent."""
    with _peer_write(connection, principal):
        return persist_peer_revocation(
            connection, principal, endpoint_id, revoked_at_ms=revoked_at_ms, expected_fingerprint=expected_fingerprint,
        )


def persist_peer_revocation(
    connection: sqlite3.Connection, principal: LocalPrincipal, endpoint_id: str, *, revoked_at_ms: int,
    expected_fingerprint: bytes | None = None,
) -> int | None:
    """Retire the peer in the caller's workspace transaction."""
    if not connection.in_transaction:
        raise EndpointPeerStoreError("workspace_transaction_required")
    _require_scope(connection, principal)
    if not _canonical_uuid(endpoint_id):
        raise EndpointPeerStoreError("invalid_endpoint_id")
    if type(revoked_at_ms) is not int or not 0 <= revoked_at_ms <= _MAX_TIME:
        raise EndpointPeerStoreError("invalid_revocation_time")
    if expected_fingerprint is not None:
        _validate_fingerprint(expected_fingerprint)

    scope = (principal.organization_id, endpoint_id)
    row = connection.execute(
        "SELECT fingerprint, revoked_at_ms FROM main.endpoint_peers WHERE organization_id = ? AND endpoint_id = ?", scope,
    ).fetchone()
    if row is None:
        return None
    fingerprint, previous_revocation = row
    if expected_fingerprint is not None and fingerprint != expected_fingerprint:
        raise EndpointPeerStoreError("peer_credential_changed")
    if previous_revocation is not None:
        return previous_revocation
    connection.execute(
        """UPDATE main.endpoint_peers SET revoked_at_ms = ?
           WHERE organization_id = ? AND endpoint_id = ?""",
        (revoked_at_ms, *scope),
    )
    return revoked_at_ms
