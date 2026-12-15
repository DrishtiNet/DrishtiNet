"""
[INPUT]: Accepts retained counter reference memory or canonical bundle bytes.
[OUTPUT]: Provides an immutable JSON bundle and a scorer that loads only those bytes.
[POS]: DN-E05 artifact contract. The digest covers the canonical body; loading is not execution.
[PROTOCOL]: Update this header on change, then check AGENTS.md

The bundle records schema, uniform weights, per-feature epsilon, z cap, reference
counts, and an unqualified fixture policy. It does not contain a threat model,
a pickle stream, or an AI provider configuration that the scorer will call.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass

from ml_engine.adaptive_network.contract import (
    BUNDLE_SCHEMA,
    CONTRACT_ID,
    COUNT_FIELDS,
    EPSILON_TEXT,
    EPSILONS,
    FEATURE_ORDER,
    FIXTURE_ALERT_TEXT,
    FIXTURE_CLEAR_TEXT,
    FIXTURE_K,
    FIXTURE_N,
    FIXTURE_POLICY_NAME,
    MAD_SCALE,
    MAD_SCALE_TEXT,
    MAX_BUNDLE_BYTES,
    MAX_CONTEXTS,
    MAX_REFERENCE,
    MIN_REFERENCE,
    MODEL_ID,
    PROFILE_D,
    UNIFORM_WEIGHTS,
    Z_CAP,
    contract_sha256,
)
from ml_engine.adaptive_network.features import (
    CounterObservation,
    FeatureRejection,
    counter_mapping,
    dump_counter,
    parse_counter_document,
)
from ml_engine.adaptive_network.jsonutil import StrictJSONError, canonical_json, loads_strict, parse_positive_decimal
from ml_engine.adaptive_network.memory import MemoryConfig, ReferenceMemory
from ml_engine.adaptive_network.score import FixturePolicy, PolicyCursor, evaluate

_TOP_FIELDS = frozenset({
    "schema",
    "model_id",
    "profile",
    "feature_contract",
    "feature_order",
    "contract_sha256",
    "weights",
    "epsilon",
    "z_cap",
    "mad_scale",
    "min_reference",
    "max_reference",
    "reference_count",
    "reference_counts_by_feature",
    "contexts",
    "provenance",
    "policy",
    "digest",
})
_CONTEXT_FIELDS = frozenset({
    "endpoint_id",
    "source_contract",
    "credential_revision",
    "scope_revision",
    "sample_count",
    "windows",
})
_WINDOW_FIELDS = frozenset({
    "evidence_id",
    "sequence",
    "interval_start_ms",
    "interval_end_ms",
    "available_at_ms",
    *COUNT_FIELDS,
})
_PROVENANCE = {
    "training": "explicit_approved_reference",
    "calibration_status": "unqualified",
    "shadow": True,
    "ai_provider": None,
    "promotion": "not_requested",
}
_POLICY = {
    "name": FIXTURE_POLICY_NAME,
    "qualified": False,
    "k": FIXTURE_K,
    "n": FIXTURE_N,
    "alert_threshold": FIXTURE_ALERT_TEXT,
    "clear_threshold": FIXTURE_CLEAR_TEXT,
}


class BundleError(ValueError):
    """The reference bundle is missing, altered, or outside the D-profile contract."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True, slots=True)
class LoadedBundle:
    raw: bytes
    digest: str
    contract_sha256: str
    config: MemoryConfig
    policy: FixturePolicy
    observations: tuple[CounterObservation, ...]
    reference_count: int

    @property
    def ai_provider(self) -> None:
        return None


def export_bundle(memory: ReferenceMemory, policy: FixturePolicy | None = None) -> bytes:
    """Serialize retained reference windows. The result is canonical JSON bytes."""
    policy = policy or FixturePolicy()
    if policy != FixturePolicy():
        raise BundleError("unsupported_policy")
    config = memory.config
    if config.epsilon != EPSILONS or config.z_cap != float(Z_CAP) or config.mad_scale != MAD_SCALE:
        raise BundleError("unsupported_contract")
    if config.weights != tuple(float(item) for item in UNIFORM_WEIGHTS):
        raise BundleError("unsupported_contract")
    if config.min_reference != MIN_REFERENCE or config.max_reference != MAX_REFERENCE:
        raise BundleError("unsupported_contract")
    contexts: list[dict[str, object]] = []
    total = 0
    for context in memory.contexts():
        endpoint, source, credential, scope = context
        windows = []
        for evidence_id in memory.evidence_ids(context):
            observation = _observation_for(memory, context, evidence_id)
            windows.append(_window_document(observation))
        total += len(windows)
        contexts.append({
            "endpoint_id": endpoint,
            "source_contract": source,
            "credential_revision": credential,
            "scope_revision": scope,
            "sample_count": len(windows),
            "windows": windows,
        })
    if len(contexts) > MAX_CONTEXTS:
        raise BundleError("unsupported_contract")
    document: dict[str, object] = {
        "schema": BUNDLE_SCHEMA,
        "model_id": MODEL_ID,
        "profile": PROFILE_D,
        "feature_contract": CONTRACT_ID,
        "feature_order": list(FEATURE_ORDER),
        "contract_sha256": contract_sha256(),
        "weights": list(UNIFORM_WEIGHTS),
        "epsilon": [EPSILON_TEXT] * len(FEATURE_ORDER),
        "z_cap": Z_CAP,
        "mad_scale": MAD_SCALE_TEXT,
        "min_reference": MIN_REFERENCE,
        "max_reference": MAX_REFERENCE,
        "reference_count": total,
        "reference_counts_by_feature": [total] * len(FEATURE_ORDER),
        "contexts": contexts,
        "provenance": dict(_PROVENANCE),
        "policy": dict(_POLICY),
        "digest": "",
    }
    return _seal(document)


def load_bundle(raw: bytes, *, expected_digest: str | None = None) -> LoadedBundle:
    """Reject altered, oversized, non-canonical, or non-finite bundles."""
    if type(raw) is not bytes or len(raw) == 0:
        raise BundleError("missing_bundle")
    if len(raw) > MAX_BUNDLE_BYTES:
        raise BundleError("oversize")
    try:
        payload = loads_strict(raw)
    except StrictJSONError as exc:
        raise BundleError("nonfinite_parameter" if exc.reason == "nonfinite" else "invalid_bundle") from None
    if type(payload) is not dict or set(payload) != _TOP_FIELDS:
        raise BundleError("invalid_bundle")
    digest = payload["digest"]
    if type(digest) is not str or len(digest) != 64 or any(character not in "0123456789abcdef" for character in digest):
        raise BundleError("digest_mismatch")
    body = dict(payload)
    body["digest"] = ""
    if hashlib.sha256(canonical_json(body)).hexdigest() != digest or canonical_json(payload) != raw:
        raise BundleError("digest_mismatch")
    if expected_digest is not None and expected_digest != digest:
        raise BundleError("digest_mismatch")
    if payload["schema"] != BUNDLE_SCHEMA or payload["model_id"] != MODEL_ID or payload["profile"] != PROFILE_D:
        raise BundleError("unsupported_schema")
    if payload["feature_contract"] != CONTRACT_ID or payload["feature_order"] != list(FEATURE_ORDER):
        raise BundleError("unsupported_schema")
    if payload["contract_sha256"] != contract_sha256():
        raise BundleError("unsupported_schema")
    _require_scales(payload)
    if payload["provenance"] != _PROVENANCE or payload["policy"] != _POLICY:
        raise BundleError("unsupported_policy")
    if payload["min_reference"] != MIN_REFERENCE or payload["max_reference"] != MAX_REFERENCE:
        raise BundleError("unsupported_contract")
    observations = _require_contexts(payload)
    if payload["reference_count"] != len(observations):
        raise BundleError("invalid_reference")
    if payload["reference_counts_by_feature"] != [len(observations)] * len(FEATURE_ORDER):
        raise BundleError("invalid_reference")
    config = MemoryConfig()
    policy = FixturePolicy()
    return LoadedBundle(raw, digest, contract_sha256(), config, policy, observations, len(observations))


def memory_from_bundle(bundle: LoadedBundle) -> ReferenceMemory:
    """Rebuild reference memory from admitted bundle windows. This does not score."""
    memory = ReferenceMemory(bundle.config)
    for observation in bundle.observations:
        result = memory.admit(observation, approved=True)
        if result.status != "admitted":
            raise BundleError("invalid_reference")
    return memory


def score_with_bundle(
    bundle: LoadedBundle,
    document: bytes | CounterObservation,
    cursor: PolicyCursor | None = None,
    **kwargs: object,
) -> tuple[object, PolicyCursor]:
    """Score with the bundle's reference only. No AI provider is constructed."""
    if bundle.ai_provider is not None:
        raise BundleError("unsupported_policy")
    memory = memory_from_bundle(bundle)
    return evaluate(document, memory, cursor, policy=bundle.policy, model_digest=bundle.digest, **kwargs)


def _seal(document: dict[str, object]) -> bytes:
    body = dict(document)
    body["digest"] = ""
    digest = hashlib.sha256(canonical_json(body)).hexdigest()
    body["digest"] = digest
    raw = canonical_json(body)
    if len(raw) > MAX_BUNDLE_BYTES:
        raise BundleError("oversize")
    return raw


def _require_scales(payload: dict[str, object]) -> None:
    epsilon = payload["epsilon"]
    if type(epsilon) is not list or epsilon != [EPSILON_TEXT] * len(FEATURE_ORDER):
        _reject_scale(epsilon)
    weights = payload["weights"]
    if type(weights) is not list or weights != list(UNIFORM_WEIGHTS):
        _reject_scale(weights)
    if payload["z_cap"] != Z_CAP or payload["mad_scale"] != MAD_SCALE_TEXT:
        _reject_scale(payload["z_cap"] if payload["z_cap"] != Z_CAP else payload["mad_scale"])
    try:
        parsed = tuple(parse_positive_decimal(item) for item in epsilon)
        parse_positive_decimal(payload["mad_scale"])
    except StrictJSONError:
        raise BundleError("nonfinite_parameter") from None
    if parsed != EPSILONS or float(payload["mad_scale"]) != MAD_SCALE:
        raise BundleError("nonfinite_parameter")


def _reject_scale(value: object) -> None:
    if _nonfinite_scale(value):
        raise BundleError("nonfinite_parameter")
    raise BundleError("unsupported_contract")


def _nonfinite_scale(value: object) -> bool:
    if type(value) is list:
        return any(_nonfinite_scale(item) for item in value)
    if type(value) is str:
        try:
            parse_positive_decimal(value)
        except StrictJSONError:
            return True
        return False
    if type(value) is bool or type(value) is not int:
        return True
    return value <= 0


def _require_contexts(payload: dict[str, object]) -> tuple[CounterObservation, ...]:
    contexts = payload["contexts"]
    if type(contexts) is not list or len(contexts) > MAX_CONTEXTS:
        raise BundleError("invalid_reference")
    observations: list[CounterObservation] = []
    seen: set[str] = set()
    for context in contexts:
        if type(context) is not dict or set(context) != _CONTEXT_FIELDS:
            raise BundleError("invalid_reference")
        windows = context["windows"]
        if type(windows) is not list or context["sample_count"] != len(windows) or len(windows) > MAX_REFERENCE:
            raise BundleError("invalid_reference")
        if context["source_contract"] != CONTRACT_ID:
            raise BundleError("unsupported_schema")
        for window in windows:
            observation = _parse_window(context, window)
            if observation.evidence_id in seen:
                raise BundleError("invalid_reference")
            seen.add(observation.evidence_id)
            observations.append(observation)
    return tuple(observations)


def _parse_window(context: dict[str, object], window: object) -> CounterObservation:
    if type(window) is not dict or set(window) != _WINDOW_FIELDS:
        raise BundleError("invalid_reference")
    try:
        start = window["interval_start_ms"]
        end = window["interval_end_ms"]
        if type(start) is not int or type(end) is not int:
            raise BundleError("invalid_reference")
        mapping = counter_mapping(
            endpoint_id=str(context["endpoint_id"]),
            evidence_id=str(window["evidence_id"]),
            sequence=window["sequence"] if type(window["sequence"]) is int else -1,
            interval_start_ms=start,
            duration_ms=end - start,
            credential_revision=str(context["credential_revision"]),
            scope_revision=str(context["scope_revision"]),
            source_contract=str(context["source_contract"]),
            rx_bytes=window["rx_bytes"] if type(window["rx_bytes"]) is int else -1,
            tx_bytes=window["tx_bytes"] if type(window["tx_bytes"]) is int else -1,
            rx_packets=window["rx_packets"] if type(window["rx_packets"]) is int else -1,
            tx_packets=window["tx_packets"] if type(window["tx_packets"]) is int else -1,
            available_at_ms=window["available_at_ms"] if type(window["available_at_ms"]) is int else -1,
        )
        return parse_counter_document(dump_counter(mapping))
    except (FeatureRejection, BundleError):
        raise BundleError("invalid_reference") from None


def _window_document(observation: CounterObservation) -> dict[str, object]:
    return {
        "evidence_id": observation.evidence_id,
        "sequence": observation.sequence,
        "interval_start_ms": observation.interval_start_ms,
        "interval_end_ms": observation.interval_end_ms,
        "available_at_ms": observation.available_at_ms,
        "rx_bytes": observation.rx_bytes,
        "tx_bytes": observation.tx_bytes,
        "rx_packets": observation.rx_packets,
        "tx_packets": observation.tx_packets,
    }


def _observation_for(memory: ReferenceMemory, context: tuple[str, str, str, str], evidence_id: str) -> CounterObservation:
    snapshot_windows = memory.snapshot(context, (1 << 53) - 1)
    if evidence_id not in snapshot_windows.evidence_ids:
        raise BundleError("invalid_reference")
    stored = memory._windows[context]
    for item in stored:
        if item.observation.evidence_id == evidence_id:
            return item.observation
    raise BundleError("invalid_reference")
