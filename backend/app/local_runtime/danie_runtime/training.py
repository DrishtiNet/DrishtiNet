"""
[INPUT]: Native training consent, an exact evaluation selection, and cutoff-visible certified below-threshold counters.
[OUTPUT]: Revocable training consent and a redacted receipt for an immutable, bounded evidence manifest and candidate.
[POS]: Builds bounded local candidates from one exact manifest. Reference approval or incident feedback cannot grant training consent.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from contextlib import contextmanager
from hashlib import sha256
import json
from re import fullmatch
from threading import Event, Lock
from time import monotonic
from uuid import uuid4

from ml_engine.adaptive_network.bundle import BundleError, export_bundle, load_bundle
from ml_engine.adaptive_network.contract import MIN_REFERENCE, contract_sha256

from ml_engine.adaptive_network.features import transform_observation
from ml_engine.adaptive_network.memory import ReferenceMemory
from ml_engine.danie_adaptation.drift import flag_drift

from ..danie_evidence.schema import MAX_TIMESTAMP_MS, immediate
from ..identity import _canonical_uuid
from .errors import DanieRuntimeError
from .prospective import _digest, _json
from .reference import SCORED_REFERENCE_ELIGIBILITY, math_observation

_CONSENT_MS = 15 * 60_000
_LOOKBACK_MS = 30 * 86_400_000
_MAX_INPUTS = 256
_MAX_CONSENTS = 128
_BUILD_SECONDS = 3
_CONSENT = """
    SELECT consent_id, cutoff_ms, expires_at_ms, authorization_id, credential_revision
    FROM danie_training_consent
    WHERE workspace_id = ? AND endpoint_id = ? AND retired_at_ms IS NULL
      AND runtime_generation = ? AND writer_generation = ? AND expires_at_ms > ? AND approved_at_ms <= ?
"""
_INPUTS = f"""
    SELECT e.commit_evidence_id, e.projection_json, r.approval_id, r.commit_observed_at_ms, e.policy_revision,
           d.decision_id, d.model_digest, d.policy_revision
    FROM danie_evidence AS e
    JOIN danie_authorized_counter AS a ON a.evidence_id = e.commit_evidence_id
    JOIN danie_counter_timing AS t ON t.evidence_id = a.evidence_id
    JOIN danie_reference_approval AS r ON r.evidence_id = a.evidence_id
    JOIN danie_behaviour_sample AS b ON b.evidence_id = a.evidence_id
      AND b.workspace_id = e.workspace_id AND b.endpoint_id = e.endpoint_id
      AND b.credential_revision = e.credential_revision AND b.scope_revision = e.policy_revision
    JOIN danie_ecrnd_decision AS d ON d.evidence_id = a.evidence_id
      AND d.workspace_id = e.workspace_id AND d.endpoint_id = e.endpoint_id
      AND d.credential_revision = e.credential_revision AND d.sequence = a.sequence
    WHERE e.workspace_id = ? AND e.endpoint_id = ? AND a.authorization_id = ? AND e.credential_revision = ?
      AND e.source_kind = 'endpoint_counter_v1' AND e.coverage = 'observed_complete'
      AND {SCORED_REFERENCE_ELIGIBILITY}
      AND e.interval_start_ms + t.lower_ms >= ?
      AND MAX(e.available_at_ms, e.interval_end_ms + t.upper_ms, t.decision_committed_at_ms,
              r.commit_observed_at_ms) <= ?
    ORDER BY e.interval_end_ms DESC, a.sequence DESC LIMIT ?
"""


class TrainingBuilds:
    def __init__(self):
        self._lock = Lock()
        self._active = None

    @contextmanager
    def start(self, consent_id):
        signal = Event()
        with self._lock:
            if self._active is not None:
                raise DanieRuntimeError("training_build_busy")
            self._active = (consent_id, signal)
        try:
            yield signal
        finally:
            with self._lock:
                self._active = None

    def cancel(self, consent_id):
        with self._lock:
            if self._active is not None and self._active[0] == consent_id:
                self._active[1].set()


def _current(connection, runtime, endpoint_id, now_ms):
    workspace = runtime.principal.workspace_id
    consent = connection.execute(
        _CONSENT, (workspace, endpoint_id, runtime.generation, runtime.lease.generation, now_ms, now_ms),
    ).fetchone()
    active = runtime._active_period(connection, endpoint_id)
    if (consent is None or active is None
            or (consent[3], consent[4]) != (active[0], active[1].hex())):
        return None
    return consent


def _status(connection, runtime, endpoint_id, now_ms):
    advice = {"version": 1, "runtime_generation": runtime.generation, "endpoint_id": endpoint_id,
              "state": "off", "consent_id": None, "cutoff_ms": None, "expires_at_ms": None, "manifest": None}
    consent = _current(connection, runtime, endpoint_id, now_ms)
    if consent is None:
        return advice
    consent_id, cutoff, expires, *_scope = consent
    manifest = connection.execute(
        """SELECT m.manifest_id, m.evidence_count, COUNT(i.evidence_id), a.candidate_digest
           FROM danie_training_manifest AS m LEFT JOIN danie_training_input AS i USING (manifest_id)
           LEFT JOIN danie_training_artifact AS a USING (manifest_id)
           WHERE m.consent_id = ? GROUP BY m.manifest_id, a.candidate_digest""", (consent_id,),
    ).fetchone()
    if manifest is not None:
        valid = manifest[1] == manifest[2]
        manifest_id, count, _, digest = manifest
        if valid:
            try:
                _read_manifest(connection, runtime, endpoint_id, consent_id, now_ms)
            except DanieRuntimeError:
                valid = False
        outcome = None
        if valid and digest is not None:
            seal = connection.execute(
                """SELECT accepted FROM danie_evaluation_seal
                   WHERE workspace_id = ? AND candidate_digest = ?
                     AND json_extract(report_json, '$.training_manifest_id') = ?
                   ORDER BY created_at_ms DESC LIMIT 1""",
                (runtime.principal.workspace_id, digest, manifest_id),
            ).fetchone()
            outcome = ("accepted" if seal[0] else "rejected") if seal else (
                "ready" if runtime.model_activation.has_independent_cohort() else "independent_cohort_required"
            )
        manifest = {"id": manifest_id, "input_count": count, "valid": valid,
                    "candidate_digest": digest if valid else None, "evaluation": outcome}
    return {**advice, "state": "allowed", "consent_id": consent_id, "cutoff_ms": cutoff,
            "expires_at_ms": expires, "manifest": manifest}


def training_action(connection, runtime, payload, now_ms):
    runtime._live()
    runtime._clock(now_ms)
    endpoint = payload["endpoint_id"]
    runtime._endpoint(endpoint)
    operation = payload["operation"]
    if operation == "training_build":
        if not _canonical_uuid(payload["consent_id"]):
            raise DanieRuntimeError("invalid_training_scope")
        with runtime.training_builds.start(payload["consent_id"]) as cancel:
            return _build(connection, runtime, endpoint, payload["consent_id"], now_ms, cancel)
    if operation == "training_evaluate":
        candidate_digest = payload.get("candidate_digest")
        if any(type(value) is not str or fullmatch(r"[0-9a-f]{64}", value) is None
               for value in (payload.get("manifest_id"), candidate_digest)):
            raise DanieRuntimeError("invalid_training_evaluation_scope")
        with immediate(connection, runtime.lease):
            manifest_id, _ = _read_manifest(connection, runtime, endpoint, payload["consent_id"], now_ms)
            if manifest_id != payload["manifest_id"]:
                raise DanieRuntimeError("stale_training_manifest")
            artifact = _require_candidate(connection, runtime, manifest_id, now_ms, candidate_digest)
        try:
            runtime.model_activation.stage(connection, runtime, artifact.raw, now_ms, training_manifest_id=manifest_id)
        except DanieRuntimeError as error:
            if error.code not in {"candidate_evaluation_rejected", "independent_model_evaluation_unavailable"}:
                raise
        with immediate(connection, runtime.lease):
            return _status(connection, runtime, endpoint, now_ms)
    with immediate(connection, runtime.lease):
        if operation == "training_approve":
            _approve(connection, runtime, endpoint, payload["fingerprint"], payload["cutoff_ms"], now_ms)
        elif operation == "training_revoke":
            consent = _current(connection, runtime, endpoint, now_ms)
            if consent is not None:
                runtime.training_builds.cancel(consent[0])
            connection.execute(
                """UPDATE danie_training_consent SET retired_at_ms = MAX(approved_at_ms, ?)
                   WHERE workspace_id = ? AND endpoint_id = ? AND retired_at_ms IS NULL""",
                (now_ms, runtime.principal.workspace_id, endpoint),
            )
        elif operation == "training_cancel":
            consent = _current(connection, runtime, endpoint, now_ms)
            if consent is None or consent[0] != payload["consent_id"]:
                raise DanieRuntimeError("training_not_authorized")
            runtime.training_builds.cancel(consent[0])
        elif operation == "training_manifest":
            _manifest(connection, runtime, endpoint, payload["consent_id"], now_ms)
        return _status(connection, runtime, endpoint, now_ms)


def _approve(connection, runtime, endpoint, fingerprint, cutoff, now_ms):
    if (type(fingerprint) is not str or fullmatch(r"[0-9a-f]{64}", fingerprint) is None
            or type(cutoff) is not int or not now_ms - _CONSENT_MS <= cutoff <= now_ms
            or not 0 <= cutoff <= MAX_TIMESTAMP_MS - _CONSENT_MS or now_ms > MAX_TIMESTAMP_MS - _CONSENT_MS):
        raise DanieRuntimeError("invalid_training_scope")
    active = runtime._active_period(connection, endpoint)
    if active is None or fingerprint != active[1].hex() or cutoff < active[2]:
        raise DanieRuntimeError("training_scope_inactive")
    current = _current(connection, runtime, endpoint, now_ms)
    if current is not None and current[1] == cutoff:
        return
    workspace = runtime.principal.workspace_id
    connection.execute(
        """UPDATE danie_training_consent SET retired_at_ms = MAX(approved_at_ms, ?)
           WHERE workspace_id = ? AND endpoint_id = ? AND retired_at_ms IS NULL""", (now_ms, workspace, endpoint),
    )
    if connection.execute("SELECT COUNT(*) FROM danie_training_consent WHERE workspace_id = ?", (workspace,)).fetchone()[0] >= _MAX_CONSENTS:
        raise DanieRuntimeError("training_history_full")
    connection.execute(
        """INSERT INTO danie_training_consent
           (consent_id, workspace_id, endpoint_id, credential_revision, authorization_id, runtime_generation,
            writer_generation, cutoff_ms, approved_at_ms, expires_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (str(uuid4()), workspace, endpoint, fingerprint, active[0], runtime.generation, runtime.lease.generation,
         cutoff, now_ms, now_ms + _CONSENT_MS),
    )


def _manifest(connection, runtime, endpoint, consent_id, now_ms):
    consent = _current(connection, runtime, endpoint, now_ms)
    if consent is None or consent[0] != consent_id:
        raise DanieRuntimeError("training_not_authorized")
    if connection.execute("SELECT 1 FROM danie_training_manifest WHERE consent_id = ?", (consent_id,)).fetchone():
        return
    _, cutoff, _, authorization, fingerprint = consent
    workspace = runtime.principal.workspace_id
    rows = _inputs(connection, workspace, endpoint, consent)
    if len(rows) < MIN_REFERENCE:
        raise DanieRuntimeError("insufficient_approved_training_evidence")
    document = {
        "schema": "danie-approved-training-v1", "workspace_id": workspace, "endpoint_id": endpoint,
        "credential_revision": fingerprint, "consent_id": consent_id, "authorization_id": authorization,
        "actor": "native_operator", "cutoff_ms": cutoff, "feature_contract": contract_sha256(),
        "selection_policy": "approved-below-alert-certified-counter-v2",
        "candidate_builder": "canonical-danie-reference-memory-v1", "randomness": "none",
        "inputs": [_input_document(row) for row in rows],
    }
    manifest_id = _digest(document)
    connection.execute("INSERT INTO danie_training_manifest VALUES (?, ?, ?, ?, ?)",
                       (manifest_id, consent_id, now_ms, len(rows), _json(document)))
    connection.executemany("INSERT INTO danie_training_input VALUES (?, ?)",
                           ((manifest_id, row[0]) for row in rows))



def _inputs(connection, workspace, endpoint, consent):
    _, cutoff, _, authorization, fingerprint = consent
    return tuple(reversed(connection.execute(
        _INPUTS, (workspace, endpoint, authorization, fingerprint, max(0, cutoff - _LOOKBACK_MS), cutoff, _MAX_INPUTS),
    ).fetchall()))


def _input_document(row):
    evidence, projection, approval, approved, policy, decision, model, decision_policy = row
    return {
        "evidence_id": evidence, "projection_digest": sha256(projection.encode("ascii")).hexdigest(),
        "approval_id": approval, "approval_committed_at_ms": approved, "evidence_policy": policy,
        "decision_id": decision, "model_digest": model, "decision_policy": decision_policy,
    }


def _read_manifest(connection, runtime, endpoint, consent_id, now_ms):
    consent = _current(connection, runtime, endpoint, now_ms)
    if consent is None or consent[0] != consent_id:
        raise DanieRuntimeError("training_not_authorized")
    row = connection.execute(
        "SELECT manifest_id, document FROM danie_training_manifest WHERE consent_id = ?", (consent_id,),
    ).fetchone()
    if row is None:
        raise DanieRuntimeError("training_manifest_required")
    manifest_id, document = row
    try:
        manifest = json.loads(document)
        if type(manifest) is not dict or type(manifest.get("inputs")) is not list or _digest(manifest) != manifest_id:
            raise ValueError
    except (ValueError, RecursionError):
        raise DanieRuntimeError("invalid_training_manifest") from None
    rows = _inputs(connection, runtime.principal.workspace_id, endpoint, consent)
    if [_input_document(row) for row in rows] != manifest["inputs"]:
        raise DanieRuntimeError("stale_training_manifest")
    return manifest_id, rows


def _build_time(runtime, now_ms, started, cancel):
    elapsed = monotonic() - started
    if not 0 <= elapsed <= _BUILD_SECONDS or runtime.retired or cancel.is_set():
        raise DanieRuntimeError("training_build_cancelled")
    return now_ms + int(elapsed * 1000)


def _build(connection, runtime, endpoint, consent_id, now_ms, cancel):
    started = monotonic()
    with immediate(connection, runtime.lease):
        manifest_id, inputs = _read_manifest(connection, runtime, endpoint, consent_id, now_ms)
        if connection.execute(
            "SELECT 1 FROM danie_training_artifact WHERE manifest_id = ?", (manifest_id,),
        ).fetchone():
            return _status(connection, runtime, endpoint, now_ms)

    reference = ReferenceMemory()
    values = []
    for _, payload, _, _, policy, *_lineage in inputs:
        _build_time(runtime, now_ms, started, cancel)
        observation = math_observation(json.loads(payload), policy)
        if reference.admit(observation, approved=True).status != "admitted":
            raise DanieRuntimeError("invalid_training_evidence")
        values.append(transform_observation(observation).values)
    midpoint = len(values) // 2
    drift = [flag_drift([row[index] for row in values[:midpoint]], [row[index] for row in values[midpoint:]])
             for index in range(len(values[0]))]
    try:
        candidate = load_bundle(export_bundle(reference))
    except BundleError:
        raise DanieRuntimeError("training_artifact_invalid") from None

    with immediate(connection, runtime.lease):
        revalidating = _build_time(runtime, now_ms, started, cancel)
        current_manifest, current_inputs = _read_manifest(connection, runtime, endpoint, consent_id, revalidating)
        if current_manifest != manifest_id or current_inputs != inputs:
            raise DanieRuntimeError("stale_training_manifest")
        completed = _build_time(runtime, now_ms, started, cancel)
        consent = _current(connection, runtime, endpoint, completed)
        if consent is None or consent[0] != consent_id:
            raise DanieRuntimeError("training_not_authorized")
        connection.execute(
            """INSERT INTO danie_training_artifact VALUES (?, ?, ?, ?, ?)
               ON CONFLICT (manifest_id) DO NOTHING""",
            (manifest_id, candidate.digest, candidate.raw, completed, _json(drift)),
        )
        status = _status(connection, runtime, endpoint, completed)
        if _build_time(runtime, now_ms, started, cancel) >= consent[2]:
            raise DanieRuntimeError("training_not_authorized")
        return status



def _require_candidate(connection, runtime, manifest_id, now_ms, candidate_digest=None):
    row = connection.execute(
        """SELECT c.endpoint_id, c.consent_id, a.candidate_digest, a.candidate_blob
           FROM danie_training_consent AS c JOIN danie_training_manifest AS m USING (consent_id)
           JOIN danie_training_artifact AS a USING (manifest_id)
           WHERE c.workspace_id = ? AND m.manifest_id = ?""",
        (runtime.principal.workspace_id, manifest_id),
    ).fetchone()
    if row is None:
        raise DanieRuntimeError("training_candidate_unavailable")
    endpoint, consent_id, digest, raw = row
    if candidate_digest is not None and digest != candidate_digest:
        raise DanieRuntimeError("training_candidate_mismatch")
    selected, _inputs = _read_manifest(connection, runtime, endpoint, consent_id, now_ms)
    if selected != manifest_id:
        raise DanieRuntimeError("stale_training_manifest")
    try:
        return load_bundle(raw, expected_digest=digest)
    except BundleError:
        raise DanieRuntimeError("training_artifact_invalid") from None
