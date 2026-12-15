"""
[INPUT]: A separately pinned review, frozen counter plan, manifest and local observations.
[OUTPUT]: Redacted structural results for a custodian preflight of a device-separated holdout.
[POS]: Binds review references to exact bytes and reuses split validation before any scoring.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

from hashlib import sha256

from .comparative import BLOCKED_EMPIRICAL
from .evaluation_input import (
    EvaluationError, _bounded_int, _decode, _IDENTIFIER, _object, validate_evaluation,
)

HOLDOUT_REVIEW_LIMIT = 4 * 1024
_REFERENCES = (
    "rights_ref", "native_receipts_ref", "independent_labels_ref", "leakage_review_ref", "custodian_access_ref",
)
_FIELDS = " ".join(("schema_version", "manifest_sha256", "plan_sha256", "observations_sha256", *_REFERENCES))


def preflight_holdout(
    manifest_raw: bytes, *, plan_raw: bytes, plan_sha256: str, observations_raw: bytes,
    review_raw: bytes, review_sha256: str,
) -> dict:
    """Verify the frozen references and split. Return digests and counts without scoring."""
    if type(review_raw) is not bytes or len(review_raw) > HOLDOUT_REVIEW_LIMIT:
        raise EvaluationError("invalid_holdout_review")
    if sha256(review_raw).hexdigest() != review_sha256:
        raise EvaluationError("holdout_review_digest_mismatch")
    review = _object(_decode(review_raw, HOLDOUT_REVIEW_LIMIT, "invalid_holdout_review"),
                     _FIELDS, "invalid_holdout_review")
    _bounded_int(review["schema_version"], 1, 1, "invalid_holdout_review_version")
    references = [review[key] for key in _REFERENCES]
    if any(type(ref) is not str or _IDENTIFIER.fullmatch(ref) is None for ref in references):
        raise EvaluationError("invalid_holdout_review_reference")
    if len({ref.casefold() for ref in references}) != len(references):
        raise EvaluationError("duplicate_holdout_review_reference")
    if review["plan_sha256"] != plan_sha256:
        raise EvaluationError("holdout_review_input_mismatch")

    inputs = validate_evaluation(
        manifest_raw, plan_raw=plan_raw, plan_sha256=plan_sha256, observations_raw=observations_raw,
    )
    if inputs.source_kind != "external":
        raise EvaluationError("external_holdout_required")
    if any(review[key] != inputs.plan[key] for key in ("manifest_sha256", "observations_sha256")):
        raise EvaluationError("holdout_review_input_mismatch")
    unseen = len(inputs.plan["holdout_devices"])
    if not unseen:
        raise EvaluationError("unseen_holdout_device_required")
    return {
        "schema_version": 1,
        "state": "holdout_preflight_validated",
        "manifest_sha256": inputs.plan["manifest_sha256"],
        "plan_sha256": plan_sha256,
        "observations_sha256": inputs.plan["observations_sha256"],
        "review_sha256": review_sha256,
        "split_counts": {partition: len(rows) for partition, rows in inputs.partitions.items()},
        "unseen_device_count": unseen,
        "empirical_qualification": BLOCKED_EMPIRICAL,
        "promoted": False,
    }
