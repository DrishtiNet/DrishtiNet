"""
[INPUT]: Authenticated endpoint monitoring authorizations and explicit native renewal scope.
[OUTPUT]: Revision-19 policy, one-use offers, and durable lease receipts.
[POS]: Keeps separate counter and flow lease generations under their original evidence authorization.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

DANIE_RENEWAL_SCHEMA_V19 = (
    """
    CREATE TABLE danie_monitor_renewal (
        authorization_id TEXT PRIMARY KEY CHECK (length(authorization_id) = 36),
        source TEXT NOT NULL CHECK (source IN ('counter', 'flow')),
        workspace_id TEXT NOT NULL,
        endpoint_id TEXT NOT NULL,
        fingerprint BLOB NOT NULL CHECK (length(fingerprint) = 32),
        runtime_generation INTEGER NOT NULL CHECK (runtime_generation > 0),
        writer_generation INTEGER NOT NULL CHECK (writer_generation > 0),
        approval_id TEXT NOT NULL UNIQUE CHECK (length(approval_id) = 36),
        host_approved_at_ms INTEGER NOT NULL,
        endpoint_approved_at_ms INTEGER NOT NULL,
        consent_observed_at_ms INTEGER NOT NULL,
        interface_index INTEGER NOT NULL CHECK (interface_index BETWEEN 1 AND 4294967295),
        host_address TEXT NOT NULL CHECK (length(host_address) BETWEEN 1 AND 45),
        local_addresses_json TEXT NOT NULL CHECK (length(local_addresses_json) BETWEEN 2 AND 3072),
        policy_revision TEXT NOT NULL CHECK (length(policy_revision) BETWEEN 1 AND 64),
        lease_ms INTEGER NOT NULL CHECK (lease_ms BETWEEN 60000 AND 1800000),
        absolute_deadline_ms INTEGER NOT NULL CHECK (
            absolute_deadline_ms > MAX(host_approved_at_ms, endpoint_approved_at_ms, consent_observed_at_ms)
            AND absolute_deadline_ms <= consent_observed_at_ms + 7200000
        )
    )
    """,
    """
    CREATE TABLE danie_monitor_lease (
        offer_id TEXT PRIMARY KEY CHECK (length(offer_id) = 36),
        authorization_id TEXT NOT NULL REFERENCES danie_monitor_renewal(authorization_id) ON DELETE CASCADE,
        prior_lease_id TEXT,
        lease_id TEXT NOT NULL UNIQUE CHECK (length(lease_id) = 36),
        renewal_generation INTEGER NOT NULL CHECK (renewal_generation BETWEEN 0 AND 240),
        nonce BLOB NOT NULL CHECK (length(nonce) = 32),
        issued_at_ms INTEGER NOT NULL,
        proof_expires_at_ms INTEGER NOT NULL CHECK (proof_expires_at_ms > issued_at_ms),
        prior_lease_expires_at_ms INTEGER NOT NULL,
        lease_expires_at_ms INTEGER NOT NULL CHECK (lease_expires_at_ms >= proof_expires_at_ms),
        valid_from_ms INTEGER,
        proof_digest BLOB,
        retired_at_ms INTEGER,
        failures INTEGER NOT NULL DEFAULT 0 CHECK (failures BETWEEN 0 AND 3),
        CHECK ((proof_digest IS NULL) = (valid_from_ms IS NULL)),
        CHECK (proof_digest IS NULL OR length(proof_digest) = 32),
        CHECK (valid_from_ms IS NULL OR valid_from_ms BETWEEN issued_at_ms AND proof_expires_at_ms - 1),
        CHECK (retired_at_ms IS NULL OR retired_at_ms >= valid_from_ms)
    )
    """,
    """
    CREATE UNIQUE INDEX ix_danie_monitor_live_lease
        ON danie_monitor_lease(authorization_id)
        WHERE valid_from_ms IS NOT NULL AND retired_at_ms IS NULL
    """,
    """
    CREATE INDEX ix_danie_monitor_lease_attempt
        ON danie_monitor_lease(authorization_id, renewal_generation, issued_at_ms)
    """,
    """
    CREATE TRIGGER danie_retire_leased_counters
    AFTER UPDATE OF retired_at_ms ON danie_authorization_period
    WHEN OLD.retired_at_ms IS NULL AND NEW.retired_at_ms IS NOT NULL
    BEGIN
        UPDATE danie_monitor_lease SET retired_at_ms = MAX(valid_from_ms, NEW.retired_at_ms)
        WHERE authorization_id = OLD.authorization_id AND valid_from_ms IS NOT NULL AND retired_at_ms IS NULL;
    END
    """,
    """
    CREATE TRIGGER danie_retire_leased_flows
    AFTER UPDATE OF retired_at_ms ON danie_flow_period
    WHEN OLD.retired_at_ms IS NULL AND NEW.retired_at_ms IS NOT NULL
    BEGIN
        UPDATE danie_monitor_lease SET retired_at_ms = MAX(valid_from_ms, NEW.retired_at_ms)
        WHERE authorization_id = OLD.authorization_id AND valid_from_ms IS NOT NULL AND retired_at_ms IS NULL;
    END
    """,
)
