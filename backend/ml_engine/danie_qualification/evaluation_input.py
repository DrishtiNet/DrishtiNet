"""Validated inputs for the local DANIE evaluation.

[INPUT]: DN-Q01 manifest, pinned experiment plan, and labeled counter documents with optional synthetic flow fixtures.
[OUTPUT]: Chronological partitions, pinned policies and optional synthetic prediction parameters.
[POS]: Keeps rights declarations, cutoff, identity, and consent explicit before scoring.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import re

from ml_engine.adaptive_network.contract import MAX_REFERENCE
from ml_engine.adaptive_network.features import (
    CounterObservation,
    FeatureRejection,
    dump_counter,
    parse_counter_document,
)
from ml_engine.adaptive_network.jsonutil import StrictJSONError, loads_strict

from .manifest import decode_manifest, validate_manifest

PLAN_LIMIT = 16 * 1024
OBSERVATIONS_LIMIT = 16 * 1024 * 1024
PARTITIONS = ("train", "validation", "calibration", "test")
METHODS = ("D", "global_median_mad", "static_tx_rate", "P", "D+P", "D_approved_update")
FLOW_METHODS = ("G", "D+G", "D+P+G")
_MAX_WINDOWS = 16_384
_MAX_POLICY_CANDIDATES = 16
_DIGEST = re.compile(r"[0-9a-f]{64}")
_IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


class EvaluationError(ValueError):
    """A stable local validation error without contents from the input."""


@dataclass(frozen=True, slots=True)
class LabeledWindow:
    observation: CounterObservation
    scenario: str
    label: bool
    event_id: str | None
    authorized: bool
    reference_approved: bool


@dataclass(frozen=True, slots=True)
class EvaluationInput:
    plan: dict
    partitions: dict[str, tuple[LabeledWindow, ...]]
    known_devices: frozenset[str]
    source_kind: str
    split_id: str
    synthetic_flow: dict | None = None


def utc_from_ms(milliseconds: int) -> datetime:
    return _EPOCH + timedelta(milliseconds=milliseconds)


def _object(value: object, fields: str, code: str) -> dict:
    if type(value) is not dict or value.keys() != set(fields.split()):
        raise EvaluationError(code)
    return value


def _decode(raw: bytes, limit: int, code: str) -> dict:
    if type(raw) is not bytes or len(raw) > limit:
        raise EvaluationError(code)
    try:
        result = loads_strict(raw)
    except StrictJSONError:
        raise EvaluationError(code) from None
    if type(result) is not dict:
        raise EvaluationError(code)
    return result


def _bounded_int(value: object, low: int, high: int, code: str) -> int:
    if type(value) is not int or not low <= value <= high:
        raise EvaluationError(code)
    return value


def _policy(value: object) -> tuple[int, int]:
    policy = _object(value, "alert_bps clear_bps", "invalid_threshold_policy")
    alert = _bounded_int(policy["alert_bps"], 1, 10_000, "invalid_alert_threshold")
    clear = _bounded_int(policy["clear_bps"], 0, alert - 1, "invalid_clear_threshold")
    return alert, clear


def _calibration(value: object, methods: tuple[str, ...]) -> None:
    calibration = _object(
        value,
        "candidates min_benign_decisions min_benign_device_ms min_benign_coverage_bps max_false_alerts_per_benign_hour_milli",
        "invalid_calibration",
    )
    _bounded_int(calibration["min_benign_decisions"], 1, _MAX_WINDOWS, "invalid_calibration_min_decisions")
    _bounded_int(calibration["min_benign_device_ms"], 1, (1 << 63) - 1, "invalid_calibration_min_duration")
    _bounded_int(calibration["min_benign_coverage_bps"], 1, 10_000, "invalid_calibration_min_coverage")
    _bounded_int(calibration["max_false_alerts_per_benign_hour_milli"], 0, (1 << 31) - 1, "invalid_alert_budget")
    candidates = _object(calibration["candidates"], " ".join(methods), "invalid_threshold_methods")
    for grid in candidates.values():
        if type(grid) is not list or not 1 <= len(grid) <= _MAX_POLICY_CANDIDATES:
            raise EvaluationError("invalid_calibration_candidate_count")
        if len({_policy(policy) for policy in grid}) != len(grid):
            raise EvaluationError("duplicate_calibration_policy")


def _plan(raw: bytes, plan_sha256: str) -> dict:
    if type(plan_sha256) is not str or _DIGEST.fullmatch(plan_sha256) is None:
        raise EvaluationError("invalid_frozen_plan_digest")
    if type(raw) is not bytes or len(raw) > PLAN_LIMIT:
        raise EvaluationError("invalid_plan")
    if sha256(raw).hexdigest() != plan_sha256:
        raise EvaluationError("frozen_plan_digest_mismatch")
    value = _decode(raw, PLAN_LIMIT, "invalid_plan")
    version = _bounded_int(value.get("schema_version"), 1, 3, "invalid_plan_version")
    policy_field = "thresholds" if version == 1 else "calibration"
    ewma_field = " ewma" if version == 3 and "ewma" in value else ""
    plan = _object(value, "schema_version manifest_sha256 observations_sha256 min_reference max_reference "
                   f"static_tx_bytes_per_second holdout_devices {policy_field}{ewma_field}", "invalid_plan")
    for digest in ("manifest_sha256", "observations_sha256"):
        if type(plan[digest]) is not str or _DIGEST.fullmatch(plan[digest]) is None:
            raise EvaluationError("invalid_input_digest")
    maximum = _bounded_int(plan["max_reference"], 1, MAX_REFERENCE, "invalid_reference_bound")
    _bounded_int(plan["min_reference"], 1, maximum, "invalid_reference_bound")
    _bounded_int(plan["static_tx_bytes_per_second"], 1, (1 << 63) - 1, "invalid_static_rate")
    if ewma_field:
        ewma = _object(plan["ewma"], "frozen_alpha_bps approved_update_alpha_bps horizon_ms min_fit_residuals",
                       "invalid_ewma_plan")
        _bounded_int(ewma["frozen_alpha_bps"], 1, 10_000, "invalid_ewma_alpha")
        _bounded_int(ewma["approved_update_alpha_bps"], 1, 10_000, "invalid_ewma_alpha")
        _bounded_int(ewma["horizon_ms"], 1000, 60_000, "invalid_ewma_horizon")
        _bounded_int(ewma["min_fit_residuals"], 2, maximum, "invalid_ewma_fit_bound")
    if version == 1:
        thresholds = _object(plan["thresholds"], " ".join(METHODS), "invalid_threshold_methods")
        for policy in thresholds.values():
            _policy(policy)
    else:
        _calibration(plan["calibration"], METHODS + FLOW_METHODS if version == 3 else METHODS)
    holdout = plan["holdout_devices"]
    if (
        type(holdout) is not list
        or len(holdout) > _MAX_WINDOWS
        or any(type(device) is not str or _IDENTIFIER.fullmatch(device) is None for device in holdout)
        or len(set(holdout)) != len(holdout)
    ):
        raise EvaluationError("invalid_holdout_devices")
    return plan


def _window(record: object) -> LabeledWindow:
    row = _object(
        record, "counter scenario label event_id authorized reference_approved", "invalid_window",
    )
    label = row["label"]
    event = row["event_id"]
    scenario = row["scenario"]
    if type(label) is not str or label not in ("benign", "event"):
        raise EvaluationError("invalid_label")
    if type(scenario) is not str or _IDENTIFIER.fullmatch(scenario) is None:
        raise EvaluationError("invalid_scenario")
    if label == "event":
        if type(event) is not str or _IDENTIFIER.fullmatch(event) is None:
            raise EvaluationError("invalid_event_id")
    elif event is not None:
        raise EvaluationError("unexpected_event_id")
    if type(row["authorized"]) is not bool or type(row["reference_approved"]) is not bool:
        raise EvaluationError("invalid_approval")
    try:
        counter = parse_counter_document(dump_counter(row["counter"]))
    except (FeatureRejection, StrictJSONError):
        raise EvaluationError("invalid_counter") from None
    return LabeledWindow(counter, scenario, label == "event", event, row["authorized"], row["reference_approved"])


def _partitions(
    rows: list[LabeledWindow], declaration: dict, devices: set[str], bounds: dict,
) -> dict[str, tuple[LabeledWindow, ...]]:
    start, end = (datetime.fromisoformat(bounds[key]) for key in ("start", "end"))
    by_id: dict[str, LabeledWindow] = {}
    by_device: dict[str, list[LabeledWindow]] = defaultdict(list)
    if len(devices) > 128 or len({row.scenario for row in rows}) > 64:
        raise EvaluationError("too_many_reporting_groups")
    for row in rows:
        counter = row.observation
        if counter.evidence_id in by_id:
            raise EvaluationError("duplicate_observation_id")
        if counter.endpoint_id not in devices:
            raise EvaluationError("undeclared_device")
        try:
            if utc_from_ms(counter.interval_start_ms) < start or utc_from_ms(counter.available_at_ms) > end:
                raise EvaluationError("observation_outside_manifest_time")
        except OverflowError:
            raise EvaluationError("observation_outside_manifest_time") from None
        by_id[counter.evidence_id] = row
        by_device[counter.endpoint_id].append(row)
    if by_device.keys() != devices:
        raise EvaluationError("missing_device_observations")
    for device_rows in by_device.values():
        context_sequence: dict[tuple[str, str, str, str], int] = {}
        previous_end = previous_availability = -1
        for row in sorted(device_rows, key=_chronology):
            counter = row.observation
            if counter.interval_start_ms < previous_end:
                raise EvaluationError("overlapping_device_windows")
            if counter.available_at_ms < previous_availability:
                raise EvaluationError("out_of_order_device_availability")
            last_sequence = context_sequence.get(counter.context)
            if last_sequence is not None and counter.sequence <= last_sequence:
                raise EvaluationError("out_of_order_device_sequence")
            context_sequence[counter.context] = counter.sequence
            previous_end = counter.interval_end_ms
            previous_availability = counter.available_at_ms
    declared = {identifier for partition in PARTITIONS for identifier in declaration[partition + "_ids"]}
    if by_id.keys() != declared:
        raise EvaluationError("partition_membership_mismatch")

    groups = {}
    event_groups: dict[str, tuple[str, str, str]] = {}
    previous_cutoff = -1
    for partition in PARTITIONS:
        group = tuple(sorted((by_id[key] for key in declaration[partition + "_ids"]), key=_chronology))
        if group[0].observation.interval_start_ms < previous_cutoff:
            raise EvaluationError("partition_chronology_violation")
        previous_cutoff = max(row.observation.available_at_ms for row in group)
        for row in group:
            if row.event_id is None:
                continue
            event_group = (partition, row.observation.endpoint_id, row.scenario)
            if event_groups.setdefault(row.event_id, event_group) != event_group:
                raise EvaluationError("event_group_overlap")
        groups[partition] = group
    return groups


def _chronology(row: LabeledWindow) -> tuple[int, str, str]:
    counter = row.observation
    return (counter.interval_start_ms, counter.endpoint_id, counter.evidence_id)


def validate_evaluation(
    manifest_raw: bytes,
    *,
    plan_raw: bytes,
    plan_sha256: str,
    observations_raw: bytes,
) -> EvaluationInput:
    """Bind source bytes, fit partitions, device holdout, and chronological availability."""
    manifest = decode_manifest(manifest_raw)
    metadata = validate_manifest(manifest)
    if metadata.external_dataset and not metadata.independent_labels:
        raise EvaluationError("independent_labels_required")
    plan = _plan(plan_raw, plan_sha256)
    flow_fixture = plan["schema_version"] == 3
    if flow_fixture and metadata.source_kind != "synthetic":
        raise EvaluationError("aligned_experiment_requires_synthetic_fixture")
    if sha256(manifest_raw).hexdigest() != plan["manifest_sha256"]:
        raise EvaluationError("manifest_digest_mismatch")
    if type(observations_raw) is not bytes or len(observations_raw) > OBSERVATIONS_LIMIT:
        raise EvaluationError("invalid_observations")
    if sha256(observations_raw).hexdigest() != plan["observations_sha256"]:
        raise EvaluationError("observations_digest_mismatch")
    decoded = _object(
        _decode(observations_raw, OBSERVATIONS_LIMIT, "invalid_observations"),
        "schema_version windows synthetic_flow" if flow_fixture else "schema_version windows",
        "invalid_observations",
    )
    observation_version = 2 if flow_fixture else 1
    _bounded_int(decoded["schema_version"], observation_version, observation_version, "invalid_observation_version")
    rows = decoded["windows"]
    if type(rows) is not list or not 1 <= len(rows) <= _MAX_WINDOWS:
        raise EvaluationError("invalid_window_count")
    partitions = _partitions(
        [_window(row) for row in rows],
        manifest["nonoverlap_declaration"],
        set(manifest["device_ids"]),
        manifest["time_bounds"],
    )
    development = {
        row.observation.endpoint_id for partition in PARTITIONS[:-1] for row in partitions[partition]
    }
    test_devices = {row.observation.endpoint_id for row in partitions["test"]}
    if test_devices - development != set(plan["holdout_devices"]):
        raise EvaluationError("device_holdout_mismatch")
    companion = None
    if flow_fixture:
        sections = _object(decoded["synthetic_flow"], "calibration test", "invalid_flow_fixture")
        manifest_end = datetime.fromisoformat(manifest["time_bounds"]["end"]) - _EPOCH
        companion = {**sections, "manifest_end_ms": manifest_end // timedelta(milliseconds=1)}
    return EvaluationInput(plan, partitions, frozenset(development), metadata.source_kind, metadata.split_id, companion)
