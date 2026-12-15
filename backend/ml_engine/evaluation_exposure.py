"""Report optional reviewer-attested benign device exposure for v3 evaluation.

[INPUT]: Frozen v3 holdout, reviewed exposure record, and served and last-window scores.
[OUTPUT]: Per-step covered time, paired last-window alert rates and leakage-group intervals.
[POS]: Offline diagnostics only. Reports evidence scope without affecting the promotion gate.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

from collections import Counter, defaultdict
from dataclasses import dataclass
from hashlib import sha256
import json
import os
from pathlib import Path
import re
from stat import S_ISREG

from .evaluation_calibration import apply_isotonic
from .evaluation_manifest import CaptureEntry, EvaluationManifest, TargetTiming
from .evaluation_split import ChronologicalSplitReport, split_report_digest, utc_milliseconds
from .evaluation_uncertainty import leakage_group_draws, paired_device_hour_interval

_PROTOCOL = "forecast_benign_device_exposure_v1"
_PAIRED_PROTOCOL = "forecast_paired_benign_device_time_v1"
_STEPS = 5
_MAX_RECORD_BYTES = 256 * 1024
_MAX_ATTESTED_CAPTURES = 512
_HOUR_MS = 3_600_000
_COVERAGE_STATES = ("complete", "gap", "unknown")
_REFERENCE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
_RECORD_FIELDS = {"schema_version", "protocol", "manifest_sha256", "split_sha256", "evidence_ref",
                  "analysis_cutoff_ms", "threshold_bps", "captures"}
_CAPTURE_FIELDS = {"capture_id", "device_alias", "input_device_evidence_ref", "target_coverage"}
_EXPOSURE_EXCLUSIONS = ("unattested_input_device", "coverage_gap", "coverage_unknown", "target_after_analysis_cutoff",
                        "label_unavailable_at_analysis_cutoff", "non_benign")
_SERVED_EXCLUSIONS = ("served_score_unavailable", "calibration_unavailable")
_PAIRED_EXCLUSIONS = (*_SERVED_EXCLUSIONS, "last_window_score_unavailable", "both_scores_unavailable")


@dataclass(frozen=True, slots=True)
class AttestedCapture:
    device_alias: str
    target_coverage: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class DeviceExposure:
    holdout: tuple[CaptureEntry, ...]
    attestations: dict[str, AttestedCapture]
    record_sha256: str
    analysis_cutoff_ms: int
    thresholds_bps: tuple[int, ...]


@dataclass(frozen=True, slots=True)
class DeviceExposureStep:
    observed_time: dict
    paired_uncertainty: dict


def _read_record(path: Path, expected_sha256: str) -> dict:
    def unique_keys(pairs):
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError("Duplicate device-exposure keys.")
        return result

    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        if not S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("Device exposure requires a regular local file.")
        raw = stream.read(_MAX_RECORD_BYTES + 1)
    if len(raw) > _MAX_RECORD_BYTES or sha256(raw).hexdigest() != expected_sha256:
        raise ValueError("Device exposure does not match the frozen review digest.")
    document = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_keys)
    if type(document) is not dict or document.keys() != _RECORD_FIELDS:
        raise ValueError("Device exposure record fields are invalid.")
    return document


def _reference(value: object) -> str:
    if type(value) is not str or _REFERENCE.fullmatch(value) is None:
        raise ValueError("Device exposure references must be opaque identifiers.")
    return value


def _read_attestations(rows: object, holdout: dict[str, CaptureEntry]) -> dict[str, AttestedCapture]:
    if type(rows) is not list or not 1 <= len(rows) <= min(len(holdout), _MAX_ATTESTED_CAPTURES):
        raise ValueError("Device exposure capture count is invalid.")
    by_capture: dict[str, AttestedCapture] = {}
    groups: dict[str, str] = {}
    intervals: dict[tuple[str, int], list[TargetTiming]] = defaultdict(list)
    for row in rows:
        if type(row) is not dict or row.keys() != _CAPTURE_FIELDS:
            raise ValueError("Device exposure capture fields are invalid.")
        capture_id = _reference(row["capture_id"])
        capture = holdout.get(capture_id)
        if capture is None or capture.timing is None or capture_id in by_capture:
            raise ValueError("Device exposure captures must identify unique frozen holdout entries.")
        alias = _reference(row["device_alias"])
        _reference(row["input_device_evidence_ref"])
        if groups.setdefault(alias, capture.leakage_group_id) != capture.leakage_group_id:
            raise ValueError("One attested device cannot span leakage groups.")
        coverage = row["target_coverage"]
        if (type(coverage) is not list or len(coverage) != _STEPS
                or any(item not in _COVERAGE_STATES for item in coverage)):
            raise ValueError("Device exposure requires five explicit target coverage states.")
        by_capture[capture_id] = AttestedCapture(alias, tuple(coverage))
        for step, target in enumerate(capture.timing.targets):
            intervals[(alias, step)].append(target)

    # Every declared target participates, including a gap, event or unavailable label.
    # Rates are separate by step, so an overlap across different steps never pools time.
    for targets in intervals.values():
        targets.sort(key=lambda target: (target.start_ms, target.end_ms))
        if any(previous.end_ms > current.start_ms for previous, current in zip(targets, targets[1:])):
            raise ValueError("Same-device exposure cannot have overlapping targets for one step.")
    return by_capture


def load_device_exposure(
    path: Path, manifest: EvaluationManifest, split: ChronologicalSplitReport, review: dict,
) -> DeviceExposure:
    """Verify the exact reviewed data before model inference can open the holdout."""
    document = _read_record(path, review["record_sha256"])
    if (type(document["schema_version"]) is not int or document["schema_version"] != 1
            or document["protocol"] != _PROTOCOL or document["manifest_sha256"] != manifest.manifest_sha256
            or document["split_sha256"] != split_report_digest(split)
            or _reference(document["evidence_ref"]) != review["evidence_ref"]):
        raise ValueError("Device exposure does not bind the frozen manifest and holdout.")
    cutoff = document["analysis_cutoff_ms"]
    if not utc_milliseconds(cutoff) or cutoff < split["chronology"]["calibration_cutoff_ms"]:
        raise ValueError("Device exposure cutoff must include the frozen calibration partition.")
    thresholds = document["threshold_bps"]
    if type(thresholds) is not list or len(thresholds) != _STEPS or any(
        type(value) is not int or not 1 <= value <= 10_000 for value in thresholds
    ):
        raise ValueError("Device exposure requires five frozen alert thresholds in basis points.")
    holdout_ids = {row["capture_id"] for row in split["assignments"] if row["split"] == "holdout"}
    holdout = {capture.capture_id: capture for capture in manifest.captures if capture.capture_id in holdout_ids}
    attestations = _read_attestations(document["captures"], holdout)
    return DeviceExposure(tuple(holdout.values()), attestations, review["record_sha256"], cutoff, tuple(thresholds))


def report_device_exposure(
    exposure: DeviceExposure, steps: dict, served_scores: dict[str, tuple[float, ...]],
    last_window_scores: dict[str, tuple[float, ...]], *, seed: str,
) -> dict[str, DeviceExposureStep]:
    """Count one threshold breach per complete benign target and variant."""
    groups = sorted({capture.leakage_group_id for capture in exposure.holdout
                     if capture.capture_id in exposure.attestations})
    draws, draw_sha256 = leakage_group_draws(seed, len(groups))
    reports = {}
    for model_step, metrics in steps.items():
        index = int(model_step) - 1
        threshold_bps = exposure.thresholds_bps[index]
        mapping = metrics["calibration_mapping"]
        threshold = threshold_bps / 10_000
        excluded = Counter(dict.fromkeys((*_EXPOSURE_EXCLUSIONS, *_SERVED_EXCLUSIONS), 0))
        paired_excluded = Counter(dict.fromkeys(_PAIRED_EXCLUSIONS, 0))
        covered_ms = benign_ms = eligible_ms = eligible_targets = alerts = 0
        paired_ms = paired_served_alerts = paired_last_window_alerts = 0
        paired_targets: list[tuple[str, int, int]] = []
        durations_by_group: Counter[str] = Counter()
        net_alerts_by_group: Counter[str] = Counter()
        eligible_devices: set[str] = set()
        paired_devices: set[str] = set()
        for capture in exposure.holdout:
            attestation = exposure.attestations.get(capture.capture_id)
            if attestation is None:
                excluded["unattested_input_device"] += 1
                continue
            target = capture.timing.targets[index]
            coverage = attestation.target_coverage[index]
            if coverage != "complete":
                excluded[f"coverage_{coverage}"] += 1
                continue
            if target.end_ms > exposure.analysis_cutoff_ms:
                excluded["target_after_analysis_cutoff"] += 1
                continue
            duration_ms = target.end_ms - target.start_ms
            covered_ms += duration_ms
            if target.label_available_at_ms > exposure.analysis_cutoff_ms:
                excluded["label_unavailable_at_analysis_cutoff"] += 1
                continue
            if capture.observations[index] != 0:
                excluded["non_benign"] += 1
                continue
            benign_ms += duration_ms
            scores = served_scores.get(capture.capture_id)
            last_window = last_window_scores.get(capture.capture_id)
            if scores is None:
                excluded["served_score_unavailable"] += 1
                missing = "both_scores_unavailable" if last_window is None else "served_score_unavailable"
                paired_excluded[missing] += 1
                continue
            if last_window is None:
                paired_excluded["last_window_score_unavailable"] += 1
            elif mapping is None:
                paired_excluded["calibration_unavailable"] += 1
            if mapping is None:
                excluded["calibration_unavailable"] += 1
                continue
            eligible_ms += duration_ms
            eligible_targets += 1
            eligible_devices.add(attestation.device_alias)
            served_alert = apply_isotonic(mapping, scores[index]) >= threshold
            alerts += served_alert
            if last_window is None:
                continue
            paired_ms += duration_ms
            paired_devices.add(attestation.device_alias)
            paired_targets.append((capture.capture_id, target.start_ms, target.end_ms))
            paired_served_alerts += served_alert
            last_window_alert = apply_isotonic(mapping, last_window[index]) >= threshold
            paired_last_window_alerts += last_window_alert
            durations_by_group[capture.leakage_group_id] += duration_ms
            net_alerts_by_group[capture.leakage_group_id] += served_alert - last_window_alert
        absent = "calibration_unavailable" if mapping is None else "no_eligible_benign_exposure"
        paired_absent = "calibration_unavailable" if mapping is None else "no_paired_benign_exposure"
        cohort = json.dumps(sorted(paired_targets), separators=(",", ":")).encode("ascii") if paired_targets else None
        observed_time = {
            "protocol": _PROTOCOL, "provenance": "reviewer_attested", "record_sha256": exposure.record_sha256,
            "analysis_cutoff_ms": exposure.analysis_cutoff_ms, "threshold_bps": threshold_bps,
            "calibration_evidence_ref": metrics["calibration_evidence_ref"],
            "state": "available" if eligible_ms else "unavailable",
            "reason": None if eligible_ms else absent,
            "holdout_targets": len(exposure.holdout), "exclusions_by_reason": dict(excluded),
            "covered_device_ms": covered_ms, "labeled_benign_device_ms": benign_ms,
            "eligible_benign_device_ms": eligible_ms, "eligible_benign_targets": eligible_targets,
            "eligible_benign_devices": len(eligible_devices),
            "false_alerts": alerts if eligible_ms else None,
            "false_alerts_per_benign_device_hour": alerts * _HOUR_MS / eligible_ms if eligible_ms else None,
            "paired_last_window": {
                "protocol": _PAIRED_PROTOCOL,
                "operating_point": "frozen_served_calibration_and_threshold",
                "state": "available" if paired_ms else "unavailable",
                "reason": None if paired_ms else paired_absent,
                "cohort_sha256": sha256(cohort).hexdigest() if cohort is not None else None,
                "exclusions_by_reason": {**{reason: excluded[reason] for reason in _EXPOSURE_EXCLUSIONS},
                                         **paired_excluded},
                "eligible_benign_device_ms": paired_ms, "eligible_benign_targets": len(paired_targets),
                "eligible_benign_devices": len(paired_devices),
                "served_false_alerts": paired_served_alerts if paired_ms else None,
                "last_window_false_alerts": paired_last_window_alerts if paired_ms else None,
                "served_false_alerts_per_benign_device_hour": paired_served_alerts * _HOUR_MS / paired_ms
                if paired_ms else None,
                "last_window_false_alerts_per_benign_device_hour": paired_last_window_alerts * _HOUR_MS / paired_ms
                if paired_ms else None,
                "served_minus_last_window_false_alerts_per_benign_device_hour": (
                    (paired_served_alerts - paired_last_window_alerts) * _HOUR_MS / paired_ms if paired_ms else None
                ),
            },
        }
        comparison = observed_time["paired_last_window"]
        interval = paired_device_hour_interval(
            [(durations_by_group[group], net_alerts_by_group[group]) for group in groups], draws, draw_sha256,
            estimate=comparison["served_minus_last_window_false_alerts_per_benign_device_hour"],
            cohort_sha256=comparison["cohort_sha256"], reason=comparison["reason"],
        )
        reports[model_step] = DeviceExposureStep(observed_time, interval)
    return reports
