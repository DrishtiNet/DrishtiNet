"""
[INPUT]: Grant-linked counter evidence, committed detector policy and decisions, and conservative clock bounds.
[OUTPUT]: Exact eligible reference documents, laboratory reference memory, and prospective reference provenance.
[POS]: Records explicit approval separately from the broker's post-commit observation.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
import json
import sqlite3
from dataclasses import dataclass

from ml_engine.adaptive_network.contract import CONTRACT_ID, FIXTURE_ALERT, FIXTURE_POLICY_NAME
from ml_engine.adaptive_network.features import CounterObservation, counter_mapping, dump_counter, parse_counter_document
from ml_engine.adaptive_network.memory import MemoryConfig, ReferenceMemory

from ..danie_evidence.schema import MAX_TIMESTAMP_MS, DanieEvidenceError, quota_limits
from .counter_cadence import BrokerClock, EndpointClockBound
from .errors import DanieRuntimeError


# Built-in D and all v1 reference bundles use this recorded policy. A rounded
# score at the threshold cannot establish that the original score was below it.
SCORED_REFERENCE_ELIGIBILITY = f"""d.policy_revision = '{FIXTURE_POLICY_NAME}'
    AND d.status = 'normal_score' AND d.incident_id IS NULL AND d.score_milli < {int(FIXTURE_ALERT * 1000)}"""
_REFERENCE_ELIGIBILITY = f"""(
    (d.policy_revision = '{FIXTURE_POLICY_NAME}' AND d.status = 'warming'
        AND d.incident_id IS NULL AND d.score_milli IS NULL)
    OR ({SCORED_REFERENCE_ELIGIBILITY})
)"""
_REFERENCE_DECISION_JOIN = """JOIN danie_ecrnd_decision AS d ON d.evidence_id = b.evidence_id
    AND d.workspace_id = b.workspace_id AND d.endpoint_id = b.endpoint_id
    AND d.credential_revision = b.credential_revision AND d.sequence = b.sequence AND d.sequence = c.sequence"""
_REFERENCE_ROWS = f"""FROM danie_behaviour_sample AS b
    JOIN danie_authorized_counter AS c USING (evidence_id)
    {_REFERENCE_DECISION_JOIN}
    WHERE b.workspace_id = ? AND {_REFERENCE_ELIGIBILITY}"""


@dataclass(frozen=True, slots=True)
class ApprovedCounter:
    evidence_id: str
    approval_id: str
    commit_observed_at_ms: int
    observation: CounterObservation


def load_reference(
    connection: sqlite3.Connection,
    workspace_id: str,
    config: MemoryConfig,
    *,
    endpoint_id: str | None = None,
    credential_revision: str | None = None,
) -> ReferenceMemory:
    documents = _reference_documents(connection, workspace_id, endpoint_id, credential_revision)
    return memory_from_documents((payload for (payload,) in documents), config)


def _reference_documents(connection, workspace_id, endpoint_id, credential_revision):
    query = f"SELECT b.canonical_json {_REFERENCE_ROWS}"
    args = (workspace_id,)
    if endpoint_id is not None:
        query += " AND b.endpoint_id = ? AND b.credential_revision = ?"
        args += (endpoint_id, credential_revision)
    return connection.execute(query + " ORDER BY b.sequence, b.evidence_id", args)


def read_scoring_reference(connection, workspace_id, endpoint_id, credential_revision):
    """Copy retained approvals under the evidence quota before replay trims working memory."""
    _, max_evidence, _ = quota_limits(connection)
    documents = []
    # Each admitted approval references one retained counter evidence row. Its bound is the
    # workspace quota, while max_reference controls only the replayed per-context window.
    for (payload,) in _reference_documents(connection, workspace_id, endpoint_id, credential_revision):
        if len(documents) >= max_evidence:
            raise DanieEvidenceError("storage_full")
        documents.append(payload)
    return tuple(documents)


def memory_from_documents(documents, config):
    reference = ReferenceMemory(config)
    for payload in documents:
        reference.admit(parse_counter_document(payload.encode("ascii")), approved=True)
    return reference


def reference_sample_count(connection, workspace_id, endpoint_id, credential_revision, policy_revision) -> int:
    """Count retained reference rows with the same decision gate as the scorer."""
    return connection.execute(
        f"""SELECT COUNT(*) {_REFERENCE_ROWS} AND b.endpoint_id = ? AND b.credential_revision = ?
            AND b.scope_revision = ? AND b.source_contract = ?""",
        (workspace_id, endpoint_id, credential_revision, policy_revision, CONTRACT_ID),
    ).fetchone()[0]


def persist_reference_approvals(
    connection, workspace_id, endpoint_id, credential_revision, authorization_id, through_sequence,
    policy_revision, config, *, approval_id, approval_started_at_ms,
) -> int:
    scope = (workspace_id, endpoint_id, credential_revision, policy_revision, authorization_id)
    scoped_evidence = """FROM danie_authorized_counter AS c
                          JOIN danie_evidence AS e ON e.commit_evidence_id = c.evidence_id
                          WHERE e.workspace_id = ? AND e.endpoint_id = ? AND e.credential_revision = ?
                            AND e.policy_revision = ? AND e.source_kind = 'endpoint_counter_v1'
                            AND c.authorization_id = ?"""
    if connection.execute(
        f"SELECT 1 {scoped_evidence} AND c.sequence = ?", (*scope, through_sequence),
    ).fetchone() is None:
        raise DanieRuntimeError("missing_reference_cutoff")
    reference = load_reference(
        connection, workspace_id, config, endpoint_id=endpoint_id, credential_revision=credential_revision,
    )
    rows = connection.execute(
        f"""SELECT e.projection_json, e.available_at_ms {scoped_evidence}
            AND c.sequence BETWEEN ? AND ? AND EXISTS (
                SELECT 1 FROM danie_ecrnd_decision AS d
                WHERE d.evidence_id = e.commit_evidence_id AND d.workspace_id = e.workspace_id
                  AND d.endpoint_id = e.endpoint_id AND d.credential_revision = e.credential_revision
                  AND d.sequence = c.sequence AND {_REFERENCE_ELIGIBILITY}
            ) ORDER BY c.sequence""",
        (*scope, max(1, through_sequence - config.max_reference + 1), through_sequence),
    )
    admitted = 0
    for projection, available_at_ms in rows:
        document = _math_document(json.loads(projection), policy_revision)
        observation = parse_counter_document(document)
        status = reference.admit(observation, approved=True).status
        if status not in {"admitted", "duplicate"}:
            continue
        keys = (workspace_id, endpoint_id, CONTRACT_ID, credential_revision, policy_revision, observation.evidence_id)
        body = document.decode("ascii")
        if status == "admitted":
            admitted += connection.execute(
                """INSERT INTO danie_behaviour_sample (
                       workspace_id, endpoint_id, source_contract, credential_revision, scope_revision,
                       evidence_id, sequence, canonical_json
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT DO NOTHING""",
                (*keys, observation.sequence, body),
            ).rowcount
        if available_at_ms is not None and available_at_ms <= approval_started_at_ms:
            # An explicit fresh approval can witness a pre-v15 or interrupted approval.
            connection.execute(
                """INSERT INTO danie_reference_approval (evidence_id, approval_id, approval_started_at_ms)
                   SELECT evidence_id, ?, ? FROM danie_behaviour_sample
                   WHERE workspace_id = ? AND endpoint_id = ? AND source_contract = ?
                     AND credential_revision = ? AND scope_revision = ? AND evidence_id = ?
                     AND canonical_json = ?
                   ON CONFLICT (evidence_id) DO UPDATE
                   SET approval_id = excluded.approval_id, approval_started_at_ms = excluded.approval_started_at_ms
                   WHERE commit_observed_at_ms IS NULL""",
                (approval_id, approval_started_at_ms, *keys, body),
            )
    return admitted


def load_prospective_reference(
    connection: sqlite3.Connection, *, workspace_id: str, endpoint_id: str, credential_revision: str,
    authorization_id: str, source_session_id: str, policy_revision: str, issue_clock: BrokerClock,
    target_earliest_ms: int, clock: EndpointClockBound | None, config: MemoryConfig,
) -> tuple[ApprovedCounter, ...]:
    """Read eligible retained approvals from the caller's active, pinned snapshot."""
    issue_cutoff_ms = issue_clock.utc_ms
    if type(target_earliest_ms) is not int or not 0 <= issue_cutoff_ms < target_earliest_ms <= MAX_TIMESTAMP_MS:
        raise DanieRuntimeError("invalid_clock")
    rows = connection.execute(
        f"""SELECT b.canonical_json, a.approval_id, a.commit_observed_at_ms,
                  a.commit_observed_monotonic_ns, e.interval_start_ms, e.interval_end_ms,
                  t.lower_ms, t.upper_ms, p.started_at_ms
           FROM danie_behaviour_sample AS b
           JOIN danie_reference_approval AS a USING (evidence_id)
           JOIN danie_authorized_counter AS c USING (evidence_id)
           {_REFERENCE_DECISION_JOIN}
           JOIN danie_authorization_period AS p USING (authorization_id)
           JOIN danie_evidence AS e ON e.commit_evidence_id = c.evidence_id
           LEFT JOIN danie_counter_timing AS t ON t.evidence_id = c.evidence_id
           WHERE b.workspace_id = ? AND b.endpoint_id = ? AND b.credential_revision = ?
             AND b.scope_revision = ? AND b.source_contract = ?
             AND c.authorization_id = ?
             AND CASE WHEN ? THEN c.source_session_id ELSE t.collection_session_id END = ?
             AND p.workspace_id = b.workspace_id AND p.endpoint_id = b.endpoint_id
             AND lower(hex(p.fingerprint)) = b.credential_revision AND p.policy_revision = b.scope_revision
             AND p.retired_at_ms IS NULL AND p.started_at_ms <= a.approval_started_at_ms
             AND e.workspace_id = b.workspace_id AND e.endpoint_id = b.endpoint_id
             AND e.credential_revision = b.credential_revision AND e.policy_revision = b.scope_revision
             AND e.source_session_id = c.source_session_id AND b.sequence = c.sequence
             AND e.source_kind = 'endpoint_counter_v1' AND e.coverage = 'observed_complete'
             AND {_REFERENCE_ELIGIBILITY}
             AND e.clock_quality != 'unknown'
             AND e.available_at_ms <= a.approval_started_at_ms AND a.commit_observed_at_ms <= ?
           ORDER BY c.sequence DESC""",
        (
            workspace_id, endpoint_id, credential_revision, policy_revision, CONTRACT_ID,
            authorization_id, clock is not None, source_session_id, issue_cutoff_ms,
        ),
    )
    eligible = []
    for payload, approval_id, commit_observed_at_ms, monotonic_ns, start_ms, end_ms, low, high, grant_start in rows:
        witnessed = BrokerClock(commit_observed_at_ms, monotonic_ns)
        latest_end = end_ms + high if low is not None and start_ms + low >= grant_start else None
        if clock is not None:
            latest_end = end_ms + clock.upper_ms if clock.covers(start_ms, end_ms) else None
        if (
            witnessed.consistent_with(issue_clock)
            and latest_end is not None and latest_end <= issue_cutoff_ms
        ):
            observation = parse_counter_document(payload.encode("ascii"))
            eligible.append(ApprovedCounter(observation.evidence_id, approval_id, commit_observed_at_ms, observation))
            if len(eligible) == config.max_reference:
                break
    return tuple(reversed(eligible))


def math_observation(mapped: dict, policy_revision: str):
    return parse_counter_document(_math_document(mapped, policy_revision))


def _math_document(mapped: dict, policy_revision: str) -> bytes:
    fields = mapped["fields"]
    return dump_counter(counter_mapping(
        endpoint_id=mapped["endpoint_id"],
        evidence_id=mapped["commit_evidence_id"],
        sequence=int(mapped["sequence"]),
        interval_start_ms=mapped["interval_start_ms"],
        duration_ms=mapped["interval_end_ms"] - mapped["interval_start_ms"],
        credential_revision=mapped["credential_revision"],
        scope_revision=policy_revision,
        rx_bytes=int(fields["rx_bytes"]),
        tx_bytes=int(fields["tx_bytes"]),
        rx_packets=int(fields["rx_packets"]),
        tx_packets=int(fields["tx_packets"]),
        available_at_ms=mapped["available_at_ms"],
    ))
