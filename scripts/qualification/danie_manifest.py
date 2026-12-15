"""Validate a DANIE manifest or run a pinned, local counter experiment.

[INPUT]: Local manifest, with pinned plan and observations for evaluation and a pinned review for holdout preflight.
[OUTPUT]: Exit 0 prints offline diagnostics or redacted preflight results. Exit 1 rejects invalid input.
  A manifest-only run reports blocked_empirical and exits 2. All modes leave promotion disabled.
[POS]: Stdlib CLI for DN-Q01 and DN-Q02. Scoring stays in the qualification package,
  which uses the standard library only.
[PROTOCOL]: Update this header on change, then check AGENTS.md

Usage: python3 scripts/qualification/danie_manifest.py MANIFEST.json
       [--inputs DIRECTORY | --evaluate PLAN.json OBSERVATIONS.json --plan-sha256 DIGEST [--measure]
        | --holdout-preflight PLAN.json OBSERVATIONS.json REVIEW.json --plan-sha256 DIGEST --review-sha256 DIGEST]
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

_BACKEND = Path(__file__).resolve().parents[2] / "backend"
if str(_BACKEND) not in sys.path:
    sys.path.insert(0, str(_BACKEND))

from ml_engine.danie_qualification.comparative import (  # noqa: E402
    BLOCKED_EMPIRICAL,
    EMPIRICAL_RESULT_BLOCKED,
    run_comparison,
)
from ml_engine.danie_qualification.evaluation import run_evaluation  # noqa: E402
from ml_engine.danie_qualification.evaluation_input import (  # noqa: E402
    OBSERVATIONS_LIMIT,
    PLAN_LIMIT,
    EvaluationError,
)
from ml_engine.danie_qualification.holdout_review import HOLDOUT_REVIEW_LIMIT, preflight_holdout  # noqa: E402
from ml_engine.danie_qualification.manifest import ManifestError, decode_manifest  # noqa: E402


def _arguments(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("manifest", type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--inputs", type=Path)
    mode.add_argument("--evaluate", type=Path, nargs=2, metavar=("PLAN", "OBSERVATIONS"))
    mode.add_argument("--holdout-preflight", type=Path, nargs=3, metavar=("PLAN", "OBSERVATIONS", "REVIEW"))
    parser.add_argument("--plan-sha256")
    parser.add_argument("--review-sha256")
    parser.add_argument("--measure", action="store_true")
    args = parser.parse_args(argv)
    if (args.evaluate is not None or args.holdout_preflight is not None) and args.plan_sha256 is None:
        parser.error("--evaluate and --holdout-preflight require --plan-sha256")
    if args.holdout_preflight is not None and args.review_sha256 is None:
        parser.error("--holdout-preflight requires --review-sha256")
    if args.holdout_preflight is None and args.review_sha256 is not None:
        parser.error("--review-sha256 requires --holdout-preflight")
    if args.evaluate is None and args.measure:
        parser.error("--measure requires --evaluate")
    if args.evaluate is None and args.holdout_preflight is None and args.plan_sha256 is not None:
        parser.error("--plan-sha256 requires --evaluate or --holdout-preflight")
    return args


def _source_revision() -> str | None:
    try:
        result = subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=_BACKEND.parent, capture_output=True, timeout=2, check=True,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    value = result.stdout.strip()
    return value.decode("ascii") if re.fullmatch(rb"[0-9a-f]{40}|[0-9a-f]{64}", value) else None


def _read(path: Path, limit: int, code: str) -> bytes:
    try:
        with path.open("rb") as payload:
            raw = payload.read(limit + 1)
    except OSError:
        raise EvaluationError(code + "_unreadable") from None
    if len(raw) > limit:
        raise EvaluationError(code + "_too_large")
    return raw


def main(argv: list[str] | None = None) -> int:
    try:
        args = _arguments(argv)
    except SystemExit as error:
        return int(error.code)
    try:
        manifest = _read(args.manifest, 64 * 1024, "manifest")
    except EvaluationError as error:
        print(f"manifest invalid: {error}", file=sys.stderr)
        return 1
    if args.holdout_preflight is not None:
        try:
            plan_path, observations_path, review_path = args.holdout_preflight
            result = preflight_holdout(
                manifest,
                plan_raw=_read(plan_path, PLAN_LIMIT, "plan"),
                plan_sha256=args.plan_sha256,
                observations_raw=_read(observations_path, OBSERVATIONS_LIMIT, "observations"),
                review_raw=_read(review_path, HOLDOUT_REVIEW_LIMIT, "holdout_review"),
                review_sha256=args.review_sha256,
            )
        except (EvaluationError, ManifestError) as error:
            print(f"holdout preflight invalid: {error}", file=sys.stderr)
            return 1
        print(json.dumps(result, sort_keys=True, separators=(",", ":"), allow_nan=False))
        return 0
    if args.evaluate is not None:
        try:
            plan_path, observations_path = args.evaluate
            result = run_evaluation(
                manifest,
                plan_raw=_read(plan_path, PLAN_LIMIT, "plan"),
                plan_sha256=args.plan_sha256,
                observations_raw=_read(observations_path, OBSERVATIONS_LIMIT, "observations"),
                source_revision=_source_revision(),
                measure=args.measure,
            )
        except (EvaluationError, ManifestError) as error:
            print(f"evaluation invalid: {error}", file=sys.stderr)
            return 1
        print(json.dumps(result, sort_keys=True, separators=(",", ":"), allow_nan=False))
        return 0
    try:
        result = run_comparison(decode_manifest(manifest), inputs_dir=args.inputs)
    except ManifestError as error:
        print(f"manifest invalid: {error.code}", file=sys.stderr)
        return 1
    if result.get("state") != BLOCKED_EMPIRICAL or result.get("promoted") is not False:
        print("empirical result is blocked", file=sys.stderr)
        return 2
    if result.get("accuracy") is not None:
        print("empirical result is blocked", file=sys.stderr)
        return 2
    print(BLOCKED_EMPIRICAL)
    print(EMPIRICAL_RESULT_BLOCKED)
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 2


if __name__ == "__main__":
    sys.exit(main())
