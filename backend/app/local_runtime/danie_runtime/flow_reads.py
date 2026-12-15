"""
[INPUT]: Scope-bound remote flow links and retained metadata, an endpoint selector, and a UTC cutoff.
[OUTPUT]: Bounded per-device history and cutoff-visible directional relations, with optional Twin time and grant provenance.
[POS]: Shares grant and evidence joins with the certified G reader and keeps remote addresses as unknown identities.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

from dataclasses import asdict
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json

from ml_engine.danie_graph.causal import NodeRef, RelationEvent, build_causal_graph
from ml_engine.danie_graph.common import stamp

from ..danie_evidence.schema import MAX_TIMESTAMP_MS
from ..danie_flows.codec import SAMPLE_INTERVAL_MS
from ..identity import _canonical_uuid
from .errors import DanieRuntimeError

_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_MAX_UTC_MS = (datetime.max.replace(tzinfo=timezone.utc) - _EPOCH) // timedelta(milliseconds=1)
_GRAPH_WINDOW_MS = 300_000
_MAX_GRAPH_WINDOWS = 32
_MAX_GRAPH_TRAILING_GAP_MS = 2 * SAMPLE_INTERVAL_MS
_MAX_HISTORY_PAGE = 4
_FLOW_TABLES = """
    FROM danie_authorized_flow AS f
    JOIN danie_flow_period AS a USING (authorization_id)
    JOIN danie_evidence AS e ON e.commit_evidence_id = f.evidence_id
        AND e.workspace_id = a.workspace_id AND e.endpoint_id = a.endpoint_id
        AND e.source_session_id = a.source_session_id AND e.credential_revision = lower(hex(a.fingerprint))
"""
_FLOW_SCOPE = """
    WHERE a.workspace_id = ? AND a.endpoint_id = ? AND e.source_kind = 'endpoint_flow_v1'
      AND a.endpoint_approved_at_ms IS NOT NULL
"""
_FLOW_JOIN = _FLOW_TABLES + _FLOW_SCOPE


def endpoint_flow_history(connection, principal, endpoint_id, limit, before) -> dict:
    if not _canonical_uuid(endpoint_id) or type(limit) is not int or not 1 <= limit <= _MAX_HISTORY_PAGE:
        raise DanieRuntimeError("invalid_flow_page")
    if before is not None and (type(before) is not int or not 1 <= before < 1 << 63):
        raise DanieRuntimeError("invalid_flow_page")
    rows = connection.execute(
        """SELECT e.save_order, f.evidence_id, a.authorization_id, a.runtime_generation, a.writer_generation,
                  e.credential_revision, e.available_at_ms, f.window_json, e.policy_revision"""
        + _FLOW_JOIN
        + """ AND (? IS NULL OR e.save_order < ?)
              ORDER BY e.save_order DESC LIMIT ?""",
        (principal.workspace_id, endpoint_id, before, before, limit + 1),
    ).fetchall()
    records = [{
        "evidence_id": evidence_id, "authorization_id": authorization_id,
        "runtime_generation": runtime_generation, "writer_generation": writer_generation,
        "credential_revision": fingerprint, "policy_revision": revision, "available_at_ms": available,
        "window": json.loads(payload),
    } for _, evidence_id, authorization_id, runtime_generation, writer_generation, fingerprint,
          available, payload, revision in rows[:limit]]
    return {"version": 1, "endpoint_id": endpoint_id, "records": records,
            "next_before": rows[limit - 1][0] if len(rows) > limit else None}


def lookup_remote_projection(connection, principal, endpoint_id, session_id, sequence) -> dict | None:
    result = connection.execute(
        """SELECT f.evidence_id, e.coverage"""
        + _FLOW_JOIN
        + """ AND a.source_session_id = ? AND f.sequence = ?""",
        (principal.workspace_id, endpoint_id, session_id, sequence),
    ).fetchone()
    if result is None:
        return None
    return {
        "status": "committed", "score": None, "evidence_id": result[0], "duplicated": False,
        "source_kind": "endpoint_flow_v1", "coverage": result[1], "sequence": sequence, "session_id": session_id,
        "decision_recorded": False, "bpf_qualification": "BLOCKED", "confirmed_attack": False,
    }


def remote_graph(connection, workspace_id, endpoint_id, cutoff_ms, *, include_provenance=False) -> dict | None:
    """Project observations that were available inside one flow grant at the requested cutoff."""
    if not 0 <= cutoff_ms <= min(MAX_TIMESTAMP_MS, _MAX_UTC_MS):
        raise DanieRuntimeError("invalid_clock")
    if connection.execute("PRAGMA user_version").fetchone()[0] < 14:
        return None
    eligible = connection.execute(
        """SELECT a.authorization_id, a.runtime_generation, a.writer_generation, a.endpoint_approved_at_ms
           FROM danie_flow_period AS a
           JOIN danie_policy AS p ON p.workspace_id = a.workspace_id AND p.endpoint_id = a.endpoint_id
               AND p.revision = a.policy_revision AND p.storage_permitted = 1 AND p.revoked = 0
           WHERE a.workspace_id = ? AND a.endpoint_id = ? AND a.endpoint_approved_at_ms <= ?
             AND a.expires_at_ms > ? AND (a.retired_at_ms IS NULL OR a.retired_at_ms > ?)
           ORDER BY a.endpoint_approved_at_ms DESC LIMIT 1""",
        (workspace_id, endpoint_id, cutoff_ms, cutoff_ms, cutoff_ms),
    ).fetchone()
    if eligible is None:
        return None
    authorization_id, runtime_generation, writer_generation, approved_ms = eligible
    if include_provenance:
        commits = _twin_windows(
            connection, workspace_id, endpoint_id, authorization_id, approved_ms, cutoff_ms,
        )
        rows = [commit[:6] for commit in commits]
    else:
        rows = connection.execute(
        """SELECT f.evidence_id, f.window_json, e.available_at_ms, e.coverage,
                  e.interval_start_ms, e.interval_end_ms"""
        + _FLOW_JOIN
        + """ AND a.authorization_id = ? AND e.interval_end_ms BETWEEN ? AND ?
                AND e.available_at_ms <= ?
              ORDER BY f.sequence DESC LIMIT ?""",
        (workspace_id, endpoint_id, authorization_id, max(approved_ms, cutoff_ms - _GRAPH_WINDOW_MS),
         cutoff_ms, cutoff_ms, _MAX_GRAPH_WINDOWS + 1),
        ).fetchall()
    if not rows:
        result = {"state": "unavailable", "reason": "missing_recent_flow", "visible_ids": [], "complete": False,
                "nodes": [], "edges": [], "partial_count": 0, "causal_state": "unavailable",
                "causal_reason": "missing_source"}
        if include_provenance:
            result["evidence"] = []
        return result
    clipped = len(rows) > _MAX_GRAPH_WINDOWS
    rows = rows[:_MAX_GRAPH_WINDOWS]
    partial = sum(row[3] != "observed_complete" for row in rows)
    gapped = any(newer[4] != older[5] for newer, older in zip(rows, rows[1:]))
    available = any(row[3] != "unavailable" for row in rows)
    generation = f"{runtime_generation}:{writer_generation}:{authorization_id}"
    events, references = _flow_events(workspace_id, endpoint_id, generation, rows)
    graph = build_causal_graph(
        workspace_id=workspace_id, generation=generation, cutoff=_when(cutoff_ms), source_present=available,
        events=events,
    )
    if not available:
        state, reason = "unavailable", "capture_unavailable"
    elif partial or clipped or gapped or graph.state == "truncated":
        state, reason = "partial", "bounded_or_incomplete_capture"
    elif cutoff_ms - rows[0][5] > _MAX_GRAPH_TRAILING_GAP_MS:
        state, reason = "partial", "recent_capture_gap"
    elif not events:
        state, reason = "empty", "observed_empty_windows"
    elif graph.state == "available":
        state, reason = "available", None
    else:
        state, reason = "unavailable", graph.reason
    result = {
        "state": state, "reason": reason, "visible_ids": [row[0] for row in rows], "partial_count": partial,
        "nodes": [asdict(node) for node in graph.nodes],
        "edges": [{
            "source": asdict(edge.source), "target": asdict(edge.target), "relation": edge.relation,
            "observation_id": edge.observation_id, "observation_end": stamp(edge.observation_end),
            "available_at": stamp(edge.available_at), "evidence_kind": edge.evidence_kind,
            "evidence_id": references[edge.observation_id],
        } for edge in graph.edges],
        "complete": state == "available" and graph.complete, "causal_state": graph.state, "causal_reason": graph.reason,
    }
    if include_provenance:
        result["evidence"] = [
            {
                "evidence_id": evidence_id, "source_kind": "endpoint_flow_v1", "coverage": coverage,
                "authorization_id": authorization_id, "source_session_id": session_id,
                "credential_revision": credential_revision, "policy_revision": policy_revision,
                "runtime_generation": runtime_generation, "writer_generation": writer_generation,
                "interval_start_ms": original_start, "interval_end_ms": original_end,
                "available_at_ms": available, "observed_latest_end_ms": end,
                "clock": {
                    "basis": "certified" if committed is not None else "broker_admission",
                    "lower_ms": lower, "upper_ms": upper, "committed_at_ms": committed,
                },
            }
            for evidence_id, _, available, coverage, _, end, original_start, original_end,
                session_id, credential_revision, policy_revision, lower, upper, committed
            in commits[:_MAX_GRAPH_WINDOWS]
        ]
    return result


def _twin_windows(connection, workspace_id, endpoint_id, authorization_id, approved_ms, cutoff_ms):
    # এই সীমা স্বাক্ষরিত সময়ের সর্বশেষ সম্ভাব্য সমাপ্তি এবং প্রমাণের প্রাপ্যতা যাচাই করে।
    return connection.execute(
        """SELECT f.evidence_id, f.window_json, max(e.available_at_ms, coalesce(t.committed_at_ms, 0)),
                  e.coverage, e.interval_start_ms + coalesce(t.upper_ms, 0),
                  e.interval_end_ms + coalesce(t.upper_ms, 0), e.interval_start_ms, e.interval_end_ms,
                  e.source_session_id, e.credential_revision, e.policy_revision, t.lower_ms, t.upper_ms,
                  t.committed_at_ms"""
        + _FLOW_TABLES
        + " LEFT JOIN danie_flow_timing AS t ON t.evidence_id = f.evidence_id "
        + _FLOW_SCOPE
        + """ AND a.authorization_id = ?
                AND (t.evidence_id IS NULL OR t.committed_at_ms <= ?)
                AND e.interval_end_ms + coalesce(t.upper_ms, 0) BETWEEN ? AND ?
                AND e.available_at_ms <= ?
              ORDER BY f.sequence DESC LIMIT ?""",
        (workspace_id, endpoint_id, authorization_id, cutoff_ms, max(approved_ms, cutoff_ms - _GRAPH_WINDOW_MS),
         cutoff_ms, cutoff_ms, _MAX_GRAPH_WINDOWS + 1),
    ).fetchall()


def _when(milliseconds: int) -> datetime:
    return _EPOCH + timedelta(milliseconds=milliseconds)


def _flow_events(workspace_id, endpoint_id, generation, rows):
    enrolled = NodeRef("enrolled_endpoint", endpoint_id)
    events, references = [], {}
    for evidence_id, payload, available_at, _coverage, _start, end in rows:
        observed = set()
        for flow in json.loads(payload)["flows"]:
            outbound = flow["direction"] == "outbound"
            observed.add((outbound, flow["destination_address" if outbound else "source_address"]))
        for outbound, address in sorted(observed):
            opaque = sha256(f"{workspace_id}:{address}".encode("ascii")).hexdigest()
            remote = NodeRef("unknown_remote", opaque, ip_only=True)
            source, target = (enrolled, remote) if outbound else (remote, enrolled)
            observation_id = sha256(f"{evidence_id}:{outbound}:{opaque}".encode("ascii")).hexdigest()
            references[observation_id] = evidence_id
            events.append(RelationEvent(
                workspace_id, generation, source, target, "observed", _when(end), _when(available_at),
                observation_id, "flow",
            ))
    return events, references
