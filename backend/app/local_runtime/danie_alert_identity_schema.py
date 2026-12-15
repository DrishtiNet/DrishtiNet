"""
[INPUT]: Schema-19 alert decisions and retained credential-scoped DANIE counter decisions.
[OUTPUT]: Revision-20 alert decision keys that distinguish counter credentials.
[POS]: Preserves older case, outbox and evidence identities as a workspace migration.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

_ALERT_COLUMNS = (
    "scope_id, device_id, policy_revision, window_seq, incident_id, kind, reason, score, "
    "evidence_ref, contributions_json, baseline_label, coverage, source_kind, reference_count, "
    "observed_at_ms, stale, security_anomaly, verified_indicator, model_profile, calibration_claim"
)

DANIE_ALERT_IDENTITY_SCHEMA_V20 = (
    "ALTER TABLE alert_decisions RENAME TO alert_decisions_v19",
    """
    CREATE TABLE alert_decisions (
        scope_id TEXT NOT NULL,
        device_id TEXT NOT NULL,
        policy_revision TEXT NOT NULL,
        window_seq INTEGER NOT NULL,
        incident_id TEXT,
        kind TEXT NOT NULL,
        reason TEXT NOT NULL,
        score TEXT,
        evidence_ref TEXT NOT NULL,
        contributions_json TEXT NOT NULL,
        baseline_label TEXT NOT NULL,
        coverage TEXT NOT NULL,
        source_kind TEXT NOT NULL,
        reference_count INTEGER NOT NULL,
        observed_at_ms INTEGER NOT NULL,
        stale INTEGER NOT NULL CHECK (stale IN (0, 1)),
        security_anomaly INTEGER NOT NULL CHECK (security_anomaly IN (0, 1)),
        verified_indicator INTEGER NOT NULL CHECK (verified_indicator IN (0, 1)),
        model_profile TEXT NOT NULL,
        calibration_claim TEXT NOT NULL,
        credential_revision TEXT NOT NULL DEFAULT '' CHECK (
            credential_revision = '' OR (
                length(credential_revision) = 64 AND credential_revision NOT GLOB '*[^0-9a-f]*'
            )
        ),
        PRIMARY KEY (scope_id, device_id, policy_revision, window_seq, credential_revision)
    )
    """,
    f"""
    INSERT INTO alert_decisions ({_ALERT_COLUMNS}, credential_revision)
    SELECT {_ALERT_COLUMNS}, COALESCE((
        SELECT e.credential_revision FROM danie_ecrnd_decision AS e
        WHERE a.source_kind = 'endpoint_counter' AND e.workspace_id = a.scope_id
          AND e.endpoint_id = a.device_id AND e.policy_revision = a.policy_revision
          AND e.sequence = a.window_seq AND e.evidence_id = a.evidence_ref
          AND e.incident_id = a.incident_id
    ), '')
    FROM alert_decisions_v19 AS a
    """,
    "DROP TABLE alert_decisions_v19",
)
