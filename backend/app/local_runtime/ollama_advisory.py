"""
[INPUT]: Uses an authenticated engine generation, scoped workspace reader, and bounded local model JSON.
[OUTPUT]: Prepares an alias-only model input or resolves a validated advisory against the same evidence digest.
[POS]: Admits read-only proposals before preview. The native broker owns provider consent and transport.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from dataclasses import dataclass
from hashlib import sha256
from hmac import compare_digest
import json
import re
from sqlite3 import Connection
from typing import Literal

from .ai_evidence import project_remediation_evidence
from .ai_proposal import ValidatedNoProposal, validate_remediation_proposal
from .identity import LocalPrincipal

MAX_MODEL_ADVISORY_FRAME_BYTES = 16 * 1024
_MAX_MODEL_INPUT_BYTES = 1024
_MAX_MODEL_OUTPUT_BYTES = 2048
_DIGEST = re.compile(r"[0-9a-f]{64}")
_SELECTOR_FIELDS = {"operation", "finding_id", "asset_id", "snapshot_id"}
_VALIDATE_FIELDS = _SELECTOR_FIELDS | {"evidence_digest", "model_output"}


class ModelAdvisoryError(ValueError):
    def __init__(self, code: str, status: int) -> None:
        super().__init__(code)
        self.code = code
        self.status = status


@dataclass(frozen=True, slots=True)
class ModelAdvisoryRequest:
    operation: Literal["prepare", "validate"]
    finding_id: str
    asset_id: str
    snapshot_id: str
    evidence_digest: str | None = None
    model_output: bytes | None = None


def _utf8(value: object) -> bytes:
    if type(value) is not str:
        raise ValueError("expected model advisory text")
    return value.encode("utf-8")


def _selector_id(value: object) -> str:
    if type(value) is not str or not 1 <= len(value) <= 128:
        raise ValueError("invalid model advisory selector")
    _utf8(value)
    return value


def _digest(value: object) -> str:
    if type(value) is not str or _DIGEST.fullmatch(value) is None:
        raise ValueError("invalid model advisory digest")
    return value


def parse_model_advisory_request(payload: object) -> ModelAdvisoryRequest:
    if type(payload) is not dict:
        raise ValueError("invalid model advisory frame")
    operation = payload.get("operation")
    if not ((operation == "prepare" and payload.keys() == _SELECTOR_FIELDS)
            or (operation == "validate" and payload.keys() == _VALIDATE_FIELDS)):
        raise ValueError("invalid model advisory fields")
    finding_id, asset_id = _selector_id(payload["finding_id"]), _selector_id(payload["asset_id"])
    snapshot_id = _digest(payload["snapshot_id"])
    if operation == "prepare":
        return ModelAdvisoryRequest("prepare", finding_id, asset_id, snapshot_id)
    digest = _digest(payload["evidence_digest"])
    output = _utf8(payload["model_output"])
    if not 1 <= len(output) <= _MAX_MODEL_OUTPUT_BYTES:
        raise ModelAdvisoryError("model_output_rejected", 422)
    return ModelAdvisoryRequest("validate", finding_id, asset_id, snapshot_id, digest, output)


def _canonical(value: dict) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _bounded_model_input(projected: dict) -> dict:
    pairs = [{"operation_id": pair["operation_id"], "target_ref": pair["target_ref"]}
             for pair in projected["eligible_pairs"]]
    limitations = list(projected["limitation_codes"])
    asset = {"ref": projected["asset"]["ref"]}
    if "recorded_exposed" in projected["asset"]:
        asset["recorded_exposed"] = projected["asset"]["recorded_exposed"]
    while pairs:
        targets = {pair["target_ref"] for pair in pairs}
        connections = [{"ref": item["ref"], "direction": item["direction"]}
                       for item in projected["connections"] if item["ref"] in targets]
        offered = {
            "schema_version": projected["schema_version"],
            "finding": {"ref": projected["finding"]["ref"], "status": projected["finding"]["status"]},
            "asset": asset,
            "connections": connections,
            "eligible_pairs": pairs,
            "limitation_codes": limitations,
        }
        if len(_canonical(offered)) <= _MAX_MODEL_INPUT_BYTES:
            return offered
        pairs.pop()
        if "candidate_cap" not in limitations:
            limitations.append("candidate_cap")
    raise ModelAdvisoryError("evidence_gap", 409)


def _scope_matches(connection: Connection, principal: LocalPrincipal) -> bool:
    return connection.execute(
        """SELECT 1 FROM main.workspace_meta WHERE singleton = 1
           AND installation_id = ? AND workspace_id = ? AND organization_id = ?""",
        (principal.installation_id, principal.workspace_id, principal.organization_id),
    ).fetchone() is not None


def model_advisory(
    connection: Connection, principal: LocalPrincipal, runtime_generation: int, request: ModelAdvisoryRequest,
) -> dict:
    """Reproject an exact open finding and keep raw model output outside all responses and storage."""
    if not _scope_matches(connection, principal):
        raise ModelAdvisoryError("model_advisory_unavailable", 503)
    projected = project_remediation_evidence(
        connection, principal.organization_id, finding_id=request.finding_id,
        asset_id=request.asset_id, snapshot_id=request.snapshot_id,
    )
    if projected["status"] != "ready":
        if request.operation == "validate":
            raise ModelAdvisoryError("stale_model_advisory", 412)
        code = projected["status"]
        raise ModelAdvisoryError(code, {"stale_snapshot": 412, "evidence_gap": 409, "inaccessible_selection": 404}[code])

    model_input = _bounded_model_input(projected["model_input"])
    context = projected["validation_context"]
    allowed_pairs = {(pair["operation_id"], pair["target_ref"]) for pair in model_input["eligible_pairs"]}
    included = {context["finding_ref"], context["asset_ref"], *(ref for _, ref in allowed_pairs)}
    kinds = {alias: context["reference_kinds"][alias] for alias in included}
    identities = {alias: context["reference_ids"][alias] for alias in included}
    digest = sha256(_canonical({
        "binding_version": 1,
        "scope": [principal.installation_id, principal.workspace_id, principal.organization_id, runtime_generation],
        "snapshot_id": request.snapshot_id,
        "graph_schema_version": context["graph_schema_version"],
        "finding_digest": context["finding_digest"],
        "policy_revision": context["policy_revision"],
        "model_input": model_input,
        "reference_ids": identities,
        "reference_kinds": kinds,
        "coverage": {key: value for key, value in context["coverage"].items() if key != "last_counter_interval_at_ms"},
        "counts": {"eligible_pairs": len(allowed_pairs), "limitations": len(model_input["limitation_codes"])},
    })).hexdigest()
    binding = {"runtime_generation": runtime_generation, "evidence_digest": digest}
    if request.operation == "prepare":
        return {"status": "ready", **binding, "model_input": model_input}
    if request.evidence_digest is None or not compare_digest(request.evidence_digest, digest):
        raise ModelAdvisoryError("stale_model_advisory", 412)
    proposal = validate_remediation_proposal(
        request.model_output, reference_kinds=kinds, allowed_pairs=allowed_pairs,
        finding_ref=context["finding_ref"], asset_ref=context["asset_ref"],
    )
    if isinstance(proposal, str):
        raise ModelAdvisoryError("model_output_rejected", 422)
    if isinstance(proposal, ValidatedNoProposal):
        return {"status": "no_proposal", **binding, "reason": proposal.reason}
    return {
        "status": "proposal", **binding, "finding_id": request.finding_id, "asset_id": request.asset_id,
        "snapshot_id": request.snapshot_id, "operation_id": proposal.operation_id,
        "target_id": identities[proposal.target_ref],
        "evidence_refs": [{"kind": ref.kind, "id": identities[ref.ref]} for ref in proposal.evidence_refs],
        "limitation_codes": model_input["limitation_codes"],
    }
