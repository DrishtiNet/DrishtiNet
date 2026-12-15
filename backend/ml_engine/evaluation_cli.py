"""
[INPUT]: Uses verified local captures, a frozen review record, the pinned checkpoint and the served CPU adapter.
[OUTPUT]: Writes split plans, per-step metrics, runtime identity, and optional v3 paired device exposure diagnostics.
[POS]: The source and packaged offline evaluator. It does not open a workspace or listener.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import sys
from collections import Counter
from dataclasses import asdict
from pathlib import Path
from stat import S_ISREG
from statistics import median, quantiles

from .artifact_integrity import BASELINE_PATH, BASELINE_SHA256, read_verified_baseline
from .evaluation_calibration import apply_isotonic, fit_isotonic
from .evaluation_exposure import DeviceExposure, load_device_exposure, report_device_exposure
from .evaluation_gate import acceptance_thresholds_valid, evaluate_promotion
from .evaluation_manifest import EvaluationManifest, load_evaluation_manifest
from .evaluation_metrics import compute_step_metrics
from .evaluation_multiclass import compute_multiclass_metrics
from .evaluation_split import (
    ChronologicalSplitReport, SplitReport, split_captures, split_chronologically, split_report_digest,
)
from .evaluation_uncertainty import HoldoutCapture, paired_uncertainty
from .forecast_contract import MAX_FORECAST_CSV_ROWS, MAX_TEMPORAL_WINDOWS, TEMPORAL_FEATURE_ORDER, make_model_contract
from .inference_budget import InferenceBudgetError, measure_inference
from .mitre_mapper.mapper import CLASS_NAMES
from .production_forecast import ProductionForecastUnavailable, forecast_local, verified_baseline
from .utils.config import ForecastConfig

_STEPS = range(1, 6)
_ABSTAINED_STEPS = (None,) * len(_STEPS)
_REVIEW_FIELDS = {
    "schema_version", "manifest_sha256", "seed", "package_sha256", "dataset_rights",
    "training_overlap_review", "packaged_qualification", "acceptance_thresholds",
}
_REFERENCE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+\-]{0,95}")
_MAX_ENGINE_BYTES = 256 * 1024 * 1024


class _EvaluationArguments(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        self.exit(2, "Invalid offline evaluation arguments. See --help.\n")


def _digest(value: object) -> str:
    encoded = json.dumps(value, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("ascii")
    return hashlib.sha256(encoded).hexdigest()


def _packaged_engine_hash() -> str:
    path = Path(sys.executable).resolve(strict=True)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as engine:
        initial = os.fstat(engine.fileno())
        if not S_ISREG(initial.st_mode) or not 0 < initial.st_size <= _MAX_ENGINE_BYTES:
            raise ValueError("Invalid packaged engine")
        digest = hashlib.sha256()
        bytes_left = initial.st_size
        while bytes_left:
            chunk = engine.read(min(bytes_left, 1024 * 1024))
            if not chunk:
                raise ValueError("Packaged engine size changed")
            digest.update(chunk)
            bytes_left -= len(chunk)
        final = os.fstat(engine.fileno())
        if (final.st_size, final.st_mtime_ns, final.st_ctime_ns) != (
            initial.st_size, initial.st_mtime_ns, initial.st_ctime_ns,
        ):
            raise ValueError("Packaged engine changed")
    return digest.hexdigest()


def _execution_identity() -> dict:
    import numpy
    import torch

    versions = {"numpy": str(numpy.__version__), "torch": str(torch.__version__)}
    if not all(_VERSION.fullmatch(version) for version in versions.values()):
        raise ValueError("Invalid numerical dependency identity")
    return {
        "schema_version": 1,
        "python": {"implementation": platform.python_implementation(), "version": platform.python_version()},
        "platform": {"system": platform.system(), "release": platform.release(), "architecture": platform.machine()},
        "numeric_libraries": versions,
        "forecast_config_sha256": _digest(asdict(ForecastConfig())),
        "feature_order_sha256": _digest(TEMPORAL_FEATURE_ORDER),
        "packaged_engine_sha256": _packaged_engine_hash() if getattr(sys, "frozen", False) else None,
    }


def _bounded_review(
    path: Path, manifest_sha256: str, seed: int, *, chronological_split_sha256: str | None = None,
    requires_device_exposure: bool = False,
) -> dict:
    def unique(pairs):
        result = dict(pairs)
        if len(pairs) != len(result):
            raise ValueError
        return result

    def reject_constant(_):
        raise ValueError

    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        if not S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError
        raw = stream.read(16_385)
    if len(raw) > 16_384:
        raise ValueError
    evidence = json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=reject_constant)
    chronological = chronological_split_sha256 is not None
    fields = _REVIEW_FIELDS | ({"chronology_review"} if chronological else set())
    if requires_device_exposure:
        fields.add("device_exposure_review")
    if (
        not isinstance(evidence, dict)
        or set(evidence) != fields
        or type(evidence["schema_version"]) is not int
        or evidence["schema_version"] != (2 if chronological else 1)
        or evidence["manifest_sha256"] != manifest_sha256
        or type(evidence["seed"]) is not int
        or evidence["seed"] != seed
        or not isinstance(evidence["package_sha256"], str)
        or not _SHA256.fullmatch(evidence["package_sha256"])
    ):
        raise ValueError
    for field, flag in (
        ("dataset_rights", "approved"),
        ("training_overlap_review", "overlap_found"),
        ("packaged_qualification", "approved"),
    ):
        item = evidence[field]
        if (
            not isinstance(item, dict) or set(item) != {flag, "evidence_ref"}
            or type(item[flag]) is not bool or not _opaque_reference(item["evidence_ref"])
        ):
            raise ValueError
    thresholds = evidence["acceptance_thresholds"]
    if not isinstance(thresholds, dict) or not _opaque_reference(thresholds.get("declaration_ref")):
        raise ValueError
    if chronological:
        item = evidence["chronology_review"]
        if (type(item) is not dict or item.keys() != {"approved", "evidence_ref", "split_sha256"}
                or item["approved"] is not True or not _opaque_reference(item["evidence_ref"])
                or item["split_sha256"] != chronological_split_sha256
                or evidence["dataset_rights"]["approved"] is not True
                or evidence["training_overlap_review"]["overlap_found"] is not False
                or not acceptance_thresholds_valid(thresholds)):
            raise ValueError
    if requires_device_exposure:
        attestation = evidence["device_exposure_review"]
        if (type(attestation) is not dict or attestation.keys() != {"approved", "evidence_ref", "record_sha256"}
                or attestation["approved"] is not True or not _opaque_reference(attestation["evidence_ref"])
                or type(attestation["record_sha256"]) is not str
                or not _SHA256.fullmatch(attestation["record_sha256"])):
            raise ValueError
    return evidence


def _opaque_reference(value: object) -> bool:
    return isinstance(value, str) and _REFERENCE.fullmatch(value) is not None


def _served_scores(path: Path) -> tuple[tuple[float, ...], tuple[str | None, ...], dict, dict]:
    result, measured = measure_inference(lambda: forecast_local(csv_path=path))
    if "error" in result:
        raise ValueError
    steps = result["rollout_steps"]
    if [row["step"] for row in steps] != list(_STEPS):
        raise ValueError
    scores = tuple(row["threat_score"] for row in steps)
    if any(not 0 <= score <= 1 for score in scores):
        raise ValueError
    classes = (row.get("predicted_class") for row in steps)
    decisions = tuple(label if isinstance(label, str) and label in CLASS_NAMES else None for label in classes)
    return scores, decisions, asdict(measured), result["input_coverage"]


def _ablated_scores(path: Path) -> tuple[tuple[float, ...], tuple[str | None, ...]]:
    import torch

    from .engine import non_normal_score
    from .evaluation_baselines import last_window_input

    with verified_baseline() as engine, torch.device("cpu"):
        sequence, _ = engine.temporal_input(csv_path=str(path))
        rollout = engine.ensemble.rollout(
            last_window_input(sequence), k=engine.cfg.k_steps, gamma=engine.cfg.confidence_decay,
        )
    if [row["step"] for row in rollout] != list(_STEPS):
        raise ValueError
    scores = tuple(non_normal_score(row["class_scores"]) for row in rollout)
    indices = (row.get("predicted_class") for row in rollout)
    decisions = tuple(
        CLASS_NAMES[index] if type(index) is int and 0 <= index < len(CLASS_NAMES) else None
        for index in indices
    )
    return scores, decisions


def _step_reports(calibration: list, holdout: list, prevalence: dict[int, float], split_sha256: str) -> dict:
    result = {}
    for step in _STEPS:
        index = step - 1
        targets = [labels[index] for labels, _, _ in holdout]
        full_scores = [full[index] for _, full, _ in holdout]
        calibration_targets = [labels[index] for labels, _ in calibration]
        calibration_scores = [full[index] for _, full in calibration]
        try:
            mapping = fit_isotonic(calibration_scores, calibration_targets)
        except ValueError:
            mapping = None
        result[str(step)] = {
            "raw": compute_step_metrics(full_scores, targets),
            "calibrated": compute_step_metrics(
                [apply_isotonic(mapping, score) for score in full_scores], targets,
            ) if mapping is not None else None,
            "calibration_evidence_ref": _digest({"split_sha256": split_sha256, "step": step, "mapping": mapping})
            if mapping is not None else None,
            "calibration_mapping": mapping,
            "calibration_scored_count": len(calibration),
            "baseline": compute_step_metrics([prevalence[step]] * len(targets), targets),
            "ablation": compute_step_metrics([ablation[index] for _, _, ablation in holdout], targets),
        }
    return result


def _report_multiclass(steps: dict, holdout: list) -> None:
    for step in _STEPS:
        index = step - 1
        targets = [labels[index] for labels, _, _ in holdout]
        steps[str(step)]["multiclass"] = {
            "served": compute_multiclass_metrics(
                CLASS_NAMES, targets, (full[index] for _, full, _ in holdout), benign_label="NORMAL",
            ),
            "ablation": compute_multiclass_metrics(
                CLASS_NAMES, targets, (ablation[index] for _, _, ablation in holdout), benign_label="NORMAL",
            ),
        }


def _resources(measurements: list[dict], coverages: list[dict]) -> dict:
    values = [row["wall_seconds"] for row in measurements]
    return {
        "hardware": f"{platform.machine()} {platform.system()} {platform.release()}",
        "batch_size": 1,
        "sample_count": len(values),
        "first_wall_seconds": values[0] if values else None,
        "warm_p50_wall_seconds": median(values[1:]) if len(values) > 1 else None,
        "warm_p95_wall_seconds": quantiles(values[1:], n=20, method="inclusive")[-1] if len(values) > 2 else None,
        "wall_seconds": max(values, default=None),
        "cpu_seconds": max((row["cpu_seconds"] for row in measurements), default=None),
        "peak_rss_bytes": max((row["peak_rss_bytes"] for row in measurements), default=None),
        "max_observed_flows": max((row["observed_flows"] for row in coverages), default=None),
        "max_flow_windows": max((row["flow_windows"] for row in coverages), default=None),
        "intraop_thread_cap": 4,
        "parallel_forecasts": 1,
        "csv_row_cap": MAX_FORECAST_CSV_ROWS,
        "window_cap": MAX_TEMPORAL_WINDOWS,
    }


def _run_cohorts(
    manifest: EvaluationManifest, split: SplitReport | ChronologicalSplitReport, *,
    device_exposure: DeviceExposure | None = None,
) -> tuple[dict, dict, dict]:
    from .evaluation_baselines import development_prevalence

    entries = {capture.capture_id: capture for capture in manifest.captures}
    development = []
    calibration = []
    holdout = []
    class_holdout = []
    chronological = manifest.schema_version == 3
    chronological_holdout: list[HoldoutCapture] = []
    measurements: list[dict] = []
    coverages: list[dict] = []
    assigned = Counter(row["split"] for row in split["assignments"])
    failures: Counter[str] = Counter()
    for assignment in split["assignments"]:
        partition = assignment["split"]
        capture = entries[assignment["capture_id"]]
        if partition == "development":
            development.append(capture.observations)
            continue
        class_targets = capture.class_observations if partition == "holdout" else None
        full, full_classes = None, _ABSTAINED_STEPS
        with manifest.verified_csv(capture) as path:
            try:
                full, full_classes, measured, coverage = _served_scores(path)
            except (InferenceBudgetError, KeyError, TypeError, ValueError):
                failures[f"{partition}_full_unavailable"] += 1
                if class_targets is None:
                    continue
            else:
                measurements.append(measured)
                coverages.append(coverage)
            if partition == "calibration":
                calibration.append((capture.observations, full))
                continue
            ablation, ablation_classes = None, _ABSTAINED_STEPS
            try:
                ablation, ablation_classes = _ablated_scores(path)
            except (ProductionForecastUnavailable, RuntimeError, ValueError):
                failures["holdout_ablation_unavailable"] += 1
            if full is not None and ablation is not None:
                holdout.append((capture.observations, full, ablation))
            if class_targets is not None:
                class_holdout.append((class_targets, full_classes, ablation_classes))
                if chronological:
                    chronological_holdout.append(HoldoutCapture(
                        capture.capture_id, capture.leakage_group_id, capture.observations,
                        class_targets, full, ablation, full_classes, ablation_classes,
                    ))
    coverage = {
        "assigned": dict(assigned),
        "calibration_scored": len(calibration),
        "holdout_paired": len(holdout),
        "failures": dict(failures),
    }
    prevalence = development_prevalence(development)
    split_sha256 = split_report_digest(split)
    steps = _step_reports(calibration, holdout, prevalence, split_sha256)
    if manifest.schema_version >= 2:
        _report_multiclass(steps, class_holdout)
    if chronological:
        for step, report in paired_uncertainty(chronological_holdout, steps, prevalence, seed=split_sha256).items():
            steps[step]["paired_uncertainty"] = report
    if device_exposure is not None:
        served = {row.capture_id: row.served_scores for row in chronological_holdout if row.served_scores is not None}
        last_window = {row.capture_id: row.ablation_scores for row in chronological_holdout if row.ablation_scores is not None}
        for step, report in report_device_exposure(device_exposure, steps, served, last_window, seed=split_sha256).items():
            steps[step]["observed_device_time"] = report.observed_time
            steps[step]["paired_uncertainty"] = {
                **steps[step]["paired_uncertainty"], "device_hour_false_alert_rate": report.paired_uncertainty,
            }
    return steps, _resources(measurements, coverages), coverage


def main(argv: list[str] | None = None) -> int:
    parser = _EvaluationArguments(prog="drishtinet-engine --evaluate-forecast")
    parser.add_argument("manifest", type=Path)
    parser.add_argument("--seed", type=int, required=True)
    parser.add_argument("--plan", action="store_true", help="Verify the inputs and emit the split without scoring.")
    parser.add_argument("--review", type=Path, help="Use a frozen local qualification record.")
    parser.add_argument("--device-exposure", type=Path, help="Measure reviewed device-time with a sealed v3 holdout.")
    args = parser.parse_args(argv)
    try:
        manifest = load_evaluation_manifest(args.manifest)
        chronological = manifest.chronology is not None
        if args.device_exposure is not None and (not chronological or args.plan):
            raise ValueError("Device exposure requires a chronological holdout scoring run.")
        split: SplitReport | ChronologicalSplitReport
        if chronological:
            entries = []
            for entry in manifest.captures:
                if entry.timing is None:
                    raise ValueError("Chronological capture timing is missing.")
                entries.append((entry.capture_id, entry.leakage_group_id, entry.timing.input_start_ms,
                                entry.timing.last_label_available_at_ms))
            split = split_chronologically(entries, args.seed, manifest.chronology)
        else:
            split = split_captures(((entry.capture_id, entry.leakage_group_id) for entry in manifest.captures), args.seed)
        split_sha256 = split_report_digest(split)
        report = {
            "schema_version": 2 if chronological else 1,
            "dataset_id": manifest.dataset_id,
            "manifest_sha256": manifest.manifest_sha256,
            "artifact_sha256": BASELINE_SHA256,
            "feature_schema": make_model_contract(BASELINE_SHA256, topology_available=False)["feature_schema"],
            "split": split,
            "split_sha256": split_sha256,
        }
        if not args.plan:
            if chronological and args.review is None:
                raise ValueError("Chronological holdout scoring requires a frozen timing review.")
            evidence = _bounded_review(
                args.review, manifest.manifest_sha256, args.seed,
                chronological_split_sha256=split_sha256 if chronological else None,
                requires_device_exposure=args.device_exposure is not None,
            ) if args.review else {}
            exposure = load_device_exposure(
                args.device_exposure, manifest, split, evidence["device_exposure_review"],
            ) if args.device_exposure is not None else None
            # Check the artifact before labeling a run with its digest. The first measured
            # forecast still loads the model, and every forecast rechecks the checkpoint.
            read_verified_baseline(BASELINE_PATH).close()
            identity = _execution_identity()
            steps, resources, coverage = _run_cohorts(manifest, split, device_exposure=exposure)
            report.update(
                runtime="packaged_cpu" if getattr(sys, "frozen", False) else "source_cpu",
                execution_identity=identity, execution_identity_sha256=_digest(identity),
                steps=steps, resources=resources, coverage=coverage,
                package_sha256=evidence.get("package_sha256"),
                dataset_rights=evidence.get("dataset_rights"),
                training_overlap_review=evidence.get("training_overlap_review"),
                packaged_qualification=evidence.get("packaged_qualification"),
            )
            if chronological:
                report["chronology_review"] = evidence.get("chronology_review")
            thresholds = evidence.get("acceptance_thresholds")
            if thresholds is not None:
                report["acceptance_thresholds_sha256"] = _digest(thresholds)
            report["promotion"] = evaluate_promotion(report, acceptance_thresholds=thresholds)
        print(json.dumps(report, indent=2, sort_keys=True, allow_nan=False))
    except (OSError, ValueError, RecursionError, RuntimeError, ImportError):
        print("Offline forecast evaluation could not be completed.", file=sys.stderr)
        return 1
    return int("promotion" in report and report["promotion"]["status"] == "blocked")


if __name__ == "__main__":
    raise SystemExit(main())
