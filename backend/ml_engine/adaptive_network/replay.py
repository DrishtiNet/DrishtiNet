"""
[INPUT]: Accepts an explicit counter manifest or the built-in synthetic sequence.
[OUTPUT]: Provides deterministic replay decisions, the manifest sha256, and the model digest.
[POS]: DN-E04 offline replay for the counter-only D profile. It reads no live traffic.
[PROTOCOL]: Update this header on change, then check AGENTS.md

The synthetic sequence has two devices, a benign traffic shift, a coverage gap,
a duplicate delivery, and one late reference attempt. Decisions are fixture
mechanics. They are not a detection-accuracy result and not a promotion claim.
"""
from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path

from ml_engine.adaptive_network.bundle import export_bundle, load_bundle
from ml_engine.adaptive_network.contract import (
    CONTRACT_ID,
    MAX_BUNDLE_BYTES,
    PROFILE_D,
    REPLAY_MANIFEST_SCHEMA,
    REPLAY_REPORT_SCHEMA,
    contract_sha256,
)
from ml_engine.adaptive_network.features import FeatureRejection, counter_mapping, dump_counter, parse_counter_document
from ml_engine.adaptive_network.jsonutil import StrictJSONError, canonical_json, loads_strict
from ml_engine.adaptive_network.memory import ReferenceMemory
from ml_engine.adaptive_network.score import (
    DetectionDecision,
    FixturePolicy,
    PolicyCursor,
    evaluate,
    robust_deviation,
)

DEVICE_A = "11111111-1111-4111-8111-111111111111"
DEVICE_B = "22222222-2222-4222-8222-222222222222"
_DURATION_MS = 5000
_REFERENCE_WINDOWS = 120
_MAX_EVENTS = 10_000
_SCENARIOS = frozenset({"reference", "benign_stable", "benign_shift", "coverage_gap", "duplicate", "late"})
_DISCLAIMER = (
    "Synthetic fixture replay. This output is not a detection-accuracy result, "
    "not a promotion claim, and not live traffic."
)


def synthetic_manifest() -> dict[str, object]:
    """Owned two-device sequence. Counts are invented and carry no security label."""
    events: list[dict[str, object]] = []
    for endpoint, prefix, rx_bytes, tx_bytes, rx_packets, tx_packets in (
        (DEVICE_A, "a", 0, 0, 0, 0),
        (DEVICE_B, "b", 1000, 1000, 10, 10),
    ):
        for index in range(_REFERENCE_WINDOWS):
            events.append(_window_event(
                endpoint, f"{prefix}-{index + 1:04d}", index + 1, index * _DURATION_MS,
                rx_bytes, tx_bytes, rx_packets, tx_packets, "reference", True,
            ))
    events.append(_window_event(
        DEVICE_B, "b-0121", 121, _REFERENCE_WINDOWS * _DURATION_MS, 1000, 1000, 10, 10, "benign_stable", False,
    ))
    events.append(_window_event(
        DEVICE_A, "a-0121", 121, _REFERENCE_WINDOWS * _DURATION_MS, 0, 0, 0, 0, "benign_stable", False,
    ))
    for offset, sequence, evidence_id in ((121, 122, "a-0122"), (122, 123, "a-0123"), (123, 124, "a-0124")):
        events.append(_window_event(
            DEVICE_A, evidence_id, sequence, offset * _DURATION_MS, 0, 5_000_000, 0, 5_000, "benign_shift", False,
        ))
    events.append({
        "kind": "gap",
        "scenario": "coverage_gap",
        "window": counter_mapping(
            endpoint_id=DEVICE_A,
            evidence_id="gap-a-0001",
            sequence=10_001,
            interval_start_ms=124 * _DURATION_MS,
            coverage="unavailable",
            coverage_reasons=["gap"],
        ),
    })
    events.append(_window_event(
        DEVICE_A, "a-0125", 125, 125 * _DURATION_MS, 0, 5_000_000, 0, 5_000, "benign_shift", False,
    ))
    events.append({
        "kind": "duplicate",
        "scenario": "duplicate",
        "evidence_id": "a-0121",
        "endpoint_id": DEVICE_A,
    })
    events.append(_window_event(
        DEVICE_A, "a-0126", 126, 126 * _DURATION_MS, 0, 0, 0, 0, "benign_stable", False,
    ))
    events.append(_window_event(
        DEVICE_A, "a-late", 99_999, 0, 0, 0, 0, 0, "late", True, available_at_ms=_DURATION_MS,
    ))
    return {
        "schema": REPLAY_MANIFEST_SCHEMA,
        "description": "Synthetic two-device counter sequence with a benign shift, a gap, and a duplicate.",
        "label_claim": "none",
        "accuracy_claim": False,
        "live_traffic": False,
        "events": events,
    }


def run_replay(manifest: dict[str, object], *, manifest_sha256: str | None = None) -> dict[str, object]:
    """Predict and score each event before any approved reference update."""
    _validate_manifest(manifest)
    manifest_hash = manifest_sha256 or hashlib.sha256(canonical_json(manifest)).hexdigest()
    memory = ReferenceMemory()
    cursors: dict[tuple[str, str, str, str], PolicyCursor] = {}
    seen: set[str] = set()
    rows: list[dict[str, object]] = []
    for index, event in enumerate(manifest["events"]):
        rows.append(_replay_event(index, event, memory, cursors, seen))
    bundle = load_bundle(export_bundle(memory))
    for row in rows:
        row["model_digest"] = bundle.digest
    evidence_ids = [evidence_id for context in memory.contexts() for evidence_id in memory.evidence_ids(context)]
    by_endpoint: dict[str, int] = {}
    for context in memory.contexts():
        by_endpoint[context[0]] = by_endpoint.get(context[0], 0) + len(memory.evidence_ids(context))
    counts = _counts(rows)
    return {
        "schema": REPLAY_REPORT_SCHEMA,
        "profile": PROFILE_D,
        "feature_contract": CONTRACT_ID,
        "disclaimer": _DISCLAIMER,
        "accuracy_claim": False,
        "live_traffic": False,
        "label_claim": "none",
        "input_manifest_sha256": manifest_hash,
        "model_config_digest": bundle.digest,
        "contract_sha256": contract_sha256(),
        "comparator": {
            "name": "static_global_robust_median_mad",
            "role": "baseline_comparison",
            "accuracy_claim": False,
        },
        "retained_reference": {
            "sample_count": len(evidence_ids),
            "by_endpoint": dict(sorted(by_endpoint.items())),
            "evidence_sha256": hashlib.sha256("\n".join(sorted(evidence_ids)).encode("utf-8")).hexdigest(),
        },
        "counts": counts,
        "decisions": rows,
    }


def main(argv: list[str] | None = None) -> int:
    """Replay the built-in sequence, or a manifest file, and write canonical JSON."""
    parser = argparse.ArgumentParser(prog="python -m ml_engine.adaptive_network.replay")
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.manifest is None:
            report = run_replay(synthetic_manifest())
        else:
            raw = args.manifest.read_bytes()
            if len(raw) > MAX_BUNDLE_BYTES:
                raise FeatureRejection("oversize")
            payload = loads_strict(raw)
            if type(payload) is not dict:
                raise FeatureRejection("invalid_document")
            report = run_replay(payload, manifest_sha256=hashlib.sha256(raw).hexdigest())
    except (FeatureRejection, StrictJSONError, ValueError) as exc:
        sys.stderr.write(f"{getattr(exc, 'reason', 'invalid_replay')}\n")
        return 2
    rendered = canonical_json(report) + b"\n"
    if args.out is None:
        sys.stdout.buffer.write(rendered)
    else:
        args.out.write_bytes(rendered)
    return 0


def _replay_event(
    index: int,
    event: dict[str, object],
    memory: ReferenceMemory,
    cursors: dict[tuple[str, str, str, str], PolicyCursor],
    seen: set[str],
) -> dict[str, object]:
    kind = event["kind"]
    scenario = event["scenario"]
    if kind == "duplicate":
        return _duplicate_row(index, event, cursors)
    if type(event.get("window")) is not dict:
        raise FeatureRejection("invalid_document")
    observation = parse_counter_document(dump_counter(event["window"]))
    if observation.evidence_id in seen:
        return _duplicate_row(index, event, cursors, observation.evidence_id, observation.endpoint_id)
    seen.add(observation.evidence_id)
    cursor = cursors.get(observation.context, PolicyCursor())
    decision, updated = evaluate(observation, memory, cursor, policy=FixturePolicy())
    global_score = _global_score(memory, decision, observation.available_at_ms)
    if kind == "window" and event.get("approved_reference") is True:
        memory.admit(observation, approved=True)
    memory.seal(observation.context, observation.available_at_ms)
    cursors[observation.context] = updated
    return _row(index, kind, str(scenario), decision, global_score)


def _global_score(memory: ReferenceMemory, decision: DetectionDecision, cutoff_ms: int) -> float | None:
    if decision.features is None:
        return None
    rows: list[tuple[float, float, float, float, float]] = []
    for context in memory.contexts():
        rows.extend(memory.snapshot(context, cutoff_ms).values)
    if len(rows) < memory.config.min_reference:
        return None
    scored = robust_deviation(
        decision.features,
        rows,
        weights=memory.config.weights,
        epsilon=memory.config.epsilon,
        z_cap=memory.config.z_cap,
        mad_scale=memory.config.mad_scale,
    )
    if scored is None:
        return None
    return scored.score


def _duplicate_row(
    index: int,
    event: dict[str, object],
    cursors: dict[tuple[str, str, str, str], PolicyCursor],
    evidence_id: str | None = None,
    endpoint_id: str | None = None,
) -> dict[str, object]:
    evidence_id = evidence_id or str(event["evidence_id"])
    endpoint_id = endpoint_id or str(event["endpoint_id"])
    cursor = PolicyCursor()
    for context, candidate in cursors.items():
        if context[0] == endpoint_id:
            cursor = candidate
            break
    decision = DetectionDecision(
        status="abstain",
        score=None,
        coverage_state="unavailable",
        coverage_reasons=("duplicate_evidence",),
        eligible=False,
        above_threshold=None,
        threshold=FixturePolicy().alert_threshold,
        clear_threshold=FixturePolicy().clear_threshold,
        incident_open=cursor.incident_open,
        notification="none",
        persistence_above=sum(cursor.recent_above),
        persistence_window=len(cursor.recent_above),
        persistence_k=FixturePolicy().k,
        persistence_n=FixturePolicy().n,
        contributions=None,
        features=None,
        reference_sample_count=None,
        reference_age_ms=None,
        reasons=("duplicate_evidence",),
        evidence_id=evidence_id,
        endpoint_id=endpoint_id,
        contract_sha256=contract_sha256(),
    )
    return _row(index, "duplicate", str(event["scenario"]), decision, None)


def _row(
    index: int,
    kind: str,
    scenario: str,
    decision: DetectionDecision,
    global_score: float | None,
) -> dict[str, object]:
    row = decision.as_dict()
    row["index"] = index
    row["kind"] = kind
    row["scenario"] = scenario
    row["global_robust_score"] = global_score
    row["security_label"] = None
    return row


def _counts(rows: list[dict[str, object]]) -> dict[str, object]:
    by_status = {"warming": 0, "normal_score": 0, "anomaly_candidate": 0, "abstain": 0, "unavailable": 0}
    devices: set[str] = set()
    duplicate_events = 0
    gap_events = 0
    late_events = 0
    scored_events = 0
    for row in rows:
        status = str(row["status"])
        by_status[status] = by_status.get(status, 0) + 1
        if type(row.get("endpoint_id")) is str:
            devices.add(row["endpoint_id"])
        if row["kind"] == "duplicate":
            duplicate_events += 1
        if row["kind"] == "gap":
            gap_events += 1
        reasons = row["decision"]["reasons"]
        if type(reasons) is list and "late_evidence" in reasons:
            late_events += 1
        if row["score"] is not None:
            scored_events += 1
    return {
        "events": len(rows),
        "by_status": by_status,
        "devices": sorted(devices),
        "duplicate_events": duplicate_events,
        "gap_events": gap_events,
        "late_events": late_events,
        "scored_events": scored_events,
    }


def _validate_manifest(manifest: dict[str, object]) -> None:
    expected = {"schema", "description", "label_claim", "accuracy_claim", "live_traffic", "events"}
    if type(manifest) is not dict or set(manifest) != expected:
        raise FeatureRejection("invalid_document")
    if manifest["schema"] != REPLAY_MANIFEST_SCHEMA or manifest["label_claim"] != "none":
        raise FeatureRejection("unsupported_schema")
    if manifest["accuracy_claim"] is not False or manifest["live_traffic"] is not False:
        raise FeatureRejection("accuracy_claim")
    if type(manifest["description"]) is not str or not 1 <= len(manifest["description"]) <= 500:
        raise FeatureRejection("invalid_field")
    events = manifest["events"]
    if type(events) is not list or not 1 <= len(events) <= _MAX_EVENTS:
        raise FeatureRejection("invalid_document")
    for event in events:
        if type(event) is not dict or event.get("scenario") not in _SCENARIOS:
            raise FeatureRejection("invalid_field")
        kind = event.get("kind")
        if kind == "window" and set(event) != {"kind", "approved_reference", "scenario", "window"}:
            raise FeatureRejection("invalid_document")
        if kind == "gap" and set(event) != {"kind", "scenario", "window"}:
            raise FeatureRejection("invalid_document")
        if kind == "duplicate" and set(event) != {"kind", "scenario", "evidence_id", "endpoint_id"}:
            raise FeatureRejection("invalid_document")
        if kind not in {"window", "gap", "duplicate"}:
            raise FeatureRejection("invalid_document")
        if kind == "window" and type(event.get("approved_reference")) is not bool:
            raise FeatureRejection("invalid_field")


def _window_event(
    endpoint: str,
    evidence_id: str,
    sequence: int,
    start_ms: int,
    rx_bytes: int,
    tx_bytes: int,
    rx_packets: int,
    tx_packets: int,
    scenario: str,
    approved: bool,
    available_at_ms: int | None = None,
) -> dict[str, object]:
    return {
        "kind": "window",
        "approved_reference": approved,
        "scenario": scenario,
        "window": counter_mapping(
            endpoint_id=endpoint,
            evidence_id=evidence_id,
            sequence=sequence,
            interval_start_ms=start_ms,
            rx_bytes=rx_bytes,
            tx_bytes=tx_bytes,
            rx_packets=rx_packets,
            tx_packets=tx_packets,
            available_at_ms=available_at_ms,
        ),
    }


if __name__ == "__main__":
    sys.exit(main())
