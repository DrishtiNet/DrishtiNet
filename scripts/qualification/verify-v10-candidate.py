"""Verify one internal macOS candidate and its schema-scoped smoke record.

[INPUT]: Uses the builder app, DMG, SHA256.txt, BUNDLE-INVENTORY.json and a
redacted stdin record. Reuses the release inventory and artifact readers.
[OUTPUT]: Emits verified digests and schema-scoped smoke or installed lifecycle outcomes for maintainer review.
[POS]: Binds L09 internal smoke to the candidate before release qualification.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

import argparse
from collections import Counter
from hashlib import file_digest
import json
import os
from pathlib import Path
import re
import subprocess
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts.qualification.qualification_record import (
    MAX_EVIDENCE_IDS,
    MAX_RECORD_BYTES,
    SHA256,
    RecordError,
    is_opaque_id,
    require_object,
    unique_object,
)
from scripts.release.inventory_macos_bundle import inventory_bundle
from scripts.release.release_manifest import (
    ManifestError,
    _fingerprint,
    _open_directory,
    read_bounded_file,
)


APP_NAME = "DrishtiNet.app"
DMG_NAME = re.compile(r"DrishtiNet_[A-Za-z0-9.+-]+_aarch64\.internal-ad-hoc\.dmg")
TARGET_OS = re.compile(r"macos-[0-9]{1,3}(?:\.[0-9]{1,3}){0,2}-[A-Za-z0-9]{1,16}")
HISTORICAL_SCHEMA = 10
MAX_WORKSPACE_SCHEMA = 2**31 - 1


def required_observations(
    workspace_schema: int, *, installed_lifecycle: bool = False,
) -> dict[str, dict[str, bool | int]]:
    if type(workspace_schema) is not int or not 1 <= workspace_schema <= MAX_WORKSPACE_SCHEMA:
        raise RecordError("workspace schema must be a positive SQLite user_version")
    readiness = "schema_v10_readiness" if workspace_schema == HISTORICAL_SCHEMA else "schema_readiness"
    checks: dict[str, dict[str, bool | int]] = {
        readiness: {"authenticated_ready": True, "workspace_schema": workspace_schema},
        "installed_launch": {"installed_app_matches_inventory": True, "workspace_ready": True},
        "reopen": {
            "replacement_processes": True,
            "same_workspace": True,
            "workspace_ready": True,
            "workspace_schema": workspace_schema,
        },
    }
    if installed_lifecycle:
        checks["installed_launch"].update(isolated_workspace=True, account_free=True, off_host_network_denied=True)
        checks["csv_import"] = {"cancel_left_state_unchanged": True, "fixture_forecast_saved": True}
        checks["report_export"] = {
            "cancel_wrote_nothing": True, "offline_report_matches_forecast": True, "raw_inputs_omitted": True,
        }
        checks["recovery"] = {
            "separate_copy_matches_backup": True, "live_workspace_retained": True, "denial_published_nothing": True,
        }
        checks["reopen"]["saved_forecast_retained"] = True
        checks["shutdown"] = {
            "owned_processes_exited": True, "engine_listener_closed": True, "activation_socket_closed": True,
        }
    return checks


def load_json(raw: bytes, label: str) -> object:
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)
    except (ValueError, RecursionError):
        raise RecordError(f"{label} must be UTF-8 JSON with unique keys") from None


def read_checksums(dmg: Path) -> tuple[str, str]:
    raw = read_bounded_file(dmg.parent, "SHA256.txt", 4096)
    expected = rf"([0-9a-f]{{64}})  {re.escape(APP_NAME)} \(tar stream\)\n"
    expected += rf"([0-9a-f]{{64}})  {re.escape(dmg.name)}\n"
    match = re.fullmatch(expected.encode("ascii"), raw)
    if match is None:
        raise ManifestError("SHA256.txt must name the exact app tar stream and DMG")
    return match[1].decode("ascii"), match[2].decode("ascii")


def app_tar_sha256(app: Path) -> str:
    env = {key: os.environ[key] for key in ("LANG", "LC_ALL", "LC_CTYPE") if key in os.environ}
    env["COPYFILE_DISABLE"] = "1"
    with subprocess.Popen(
        ["/usr/bin/tar", "-cf", "-", app.name],
        cwd=app.parent,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    ) as process:
        assert process.stdout is not None
        digest = file_digest(process.stdout, "sha256").hexdigest()
        if process.wait() != 0:
            raise ManifestError("could not reproduce the app tar-stream hash")
        return digest


def verify_artifacts(app: Path, dmg: Path) -> tuple[str, str]:
    if app.name != APP_NAME or DMG_NAME.fullmatch(dmg.name) is None:
        raise ManifestError("provide DrishtiNet.app and its internal Apple Silicon DMG")
    expected_app, expected_dmg = read_checksums(dmg)
    with _open_directory(dmg.parent) as directory_fd:
        _, actual_dmg = _fingerprint(directory_fd, dmg.name)
    if actual_dmg != expected_dmg:
        raise ManifestError("DMG SHA-256 does not match SHA256.txt")

    raw_inventory = read_bounded_file(dmg.parent, "BUNDLE-INVENTORY.json", 32 * 1024 * 1024)
    reference = load_json(raw_inventory, "BUNDLE-INVENTORY.json")
    if not isinstance(reference, dict) or reference.get("artifact_sha256") != actual_dmg:
        raise ManifestError("BUNDLE-INVENTORY.json must identify the verified DMG SHA-256")
    try:
        actual_inventory = inventory_bundle(app, actual_dmg)
        # Sort JSON keys while preserving value types and the builder's entry order.
        inventory_matches = json.dumps(reference, sort_keys=True) == json.dumps(
            actual_inventory, sort_keys=True
        )
    except (OSError, ValueError, RuntimeError):
        raise ManifestError("could not compare the app bundle inventory") from None
    if not inventory_matches:
        raise ManifestError("app files or symlinks do not match BUNDLE-INVENTORY.json")

    actual_app = app_tar_sha256(app)
    if actual_app != expected_app:
        raise ManifestError("app tar-stream SHA-256 does not match SHA256.txt")
    return actual_dmg, actual_app


def validate_record(
    raw: bytes, candidate_sha256: str, *, workspace_schema: int = HISTORICAL_SCHEMA, installed_lifecycle: bool = False,
) -> tuple[str, dict[str, str]]:
    if len(raw) > MAX_RECORD_BYTES:
        raise RecordError("record exceeds 64 KiB")
    record = require_object(
        load_json(raw, "record"),
        ("schema_version", "candidate_sha256", "target_os", "checks"),
        "record",
    )
    if type(record["schema_version"]) is not int or record["schema_version"] != 1:
        raise RecordError("schema_version must be integer 1")
    candidate = record["candidate_sha256"]
    if (
        not isinstance(candidate, str)
        or not SHA256.fullmatch(candidate)
        or candidate.lower() != candidate_sha256
    ):
        raise RecordError("record candidate_sha256 must match the verified DMG SHA-256")
    target_os = record["target_os"]
    if not isinstance(target_os, str) or not TARGET_OS.fullmatch(target_os):
        raise RecordError("target_os must be a macOS release and build token")

    observations_by_check = required_observations(workspace_schema, installed_lifecycle=installed_lifecycle)
    checks = require_object(record["checks"], tuple(observations_by_check), "checks")
    outcomes = {}
    references = {}
    for check_id, required in observations_by_check.items():
        check = require_object(checks[check_id], ("outcome", "observations", "evidence_ids"), check_id)
        outcome = check["outcome"]
        if outcome not in ("pass", "fail", "blocked", "not_run"):
            raise RecordError(f"{check_id} has an invalid outcome")
        observations = check["observations"]
        if not isinstance(observations, dict) or any(
            name not in required or type(value) is not type(required[name])
            for name, value in observations.items()
        ):
            raise RecordError(f"{check_id} observations must use the documented field names and types")
        if outcome == "pass" and observations != required:
            raise RecordError(f"{check_id} pass requires every documented observation")

        evidence_ids = check["evidence_ids"]
        if (
            not isinstance(evidence_ids, list)
            or len(evidence_ids) > MAX_EVIDENCE_IDS
            or not all(is_opaque_id(ref) for ref in evidence_ids)
            or len(evidence_ids) != len(set(evidence_ids))
        ):
            raise RecordError(f"{check_id} evidence_ids must contain up to 32 distinct opaque IDs")
        outcomes[check_id] = outcome
        references[check_id] = evidence_ids

    ref_counts = Counter(ref for evidence_ids in references.values() for ref in evidence_ids)
    for check_id, outcome in outcomes.items():
        if outcome in ("pass", "fail") and not any(ref_counts[ref] == 1 for ref in references[check_id]):
            raise RecordError(f"{check_id} {outcome} requires a check-specific evidence ID")
    return target_os, outcomes


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0], allow_abbrev=False)
    parser.add_argument("--app", required=True, type=Path)
    parser.add_argument("--dmg", required=True, type=Path)
    parser.add_argument("--workspace-schema", type=int, help="expected build schema (legacy smoke defaults to 10)")
    parser.add_argument("--installed-lifecycle", action="store_true",
                        help="also require isolated CSV import, report export, recovery and shutdown evidence")
    args = parser.parse_args()
    try:
        if args.workspace_schema is None:
            if args.installed_lifecycle:
                raise RecordError("--installed-lifecycle requires an explicit --workspace-schema")
            args.workspace_schema = HISTORICAL_SCHEMA
        record = sys.stdin.buffer.read(MAX_RECORD_BYTES + 1)
        candidate_sha256, tar_sha256 = verify_artifacts(args.app, args.dmg)
        target_os, outcomes = validate_record(
            record, candidate_sha256, workspace_schema=args.workspace_schema, installed_lifecycle=args.installed_lifecycle,
        )
    except (ManifestError, RecordError, OSError) as error:
        message = str(error)
        if isinstance(error, OSError):
            message = "could not read local inputs or stream the app tar"
        print(json.dumps({"decision": "invalid", "error": message}))
        return 2

    eligible = all(outcome == "pass" for outcome in outcomes.values())
    historical = args.workspace_schema == HISTORICAL_SCHEMA and not args.installed_lifecycle
    scope = "internal_macos_v10" if historical else "internal_macos"
    print(json.dumps({
        "scope": "internal_macos_installed_lifecycle" if args.installed_lifecycle else scope,
        **({} if historical else {"workspace_schema": args.workspace_schema}),
        "decision": "eligible_for_maintainer_review" if eligible else "blocked",
        "candidate_sha256": candidate_sha256,
        "app_tar_sha256": tar_sha256,
        "target_os": target_os,
        "outcomes": outcomes,
    }))
    return 0 if eligible else 1


if __name__ == "__main__":
    raise SystemExit(main())
