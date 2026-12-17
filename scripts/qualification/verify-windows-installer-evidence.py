"""Validate a redacted Windows installer handoff for W02 and W06.

[INPUT]: Run with an explicit local DrishtiNet_0.1.0_x64-setup.exe path and
  the WebView2 builder handoff with matching installer size and digest.
  Older artifacts can supply the artifact ID and SHA-256 separately.

  python3 scripts/qualification/verify-windows-installer-evidence.py \
    --installer /path/to/DrishtiNet_0.1.0_x64-setup.exe \
    --webview2-handoff /path/to/WEBVIEW2-HANDOFF.json \
    --workspace-schema REVISION < record.json

  Stdin is one UTF-8 JSON object of at most 64 KiB. Record fields:

  - schema_version: integer 1.
  - source_commit: full 40-digit hexadecimal Git commit ID.
  - packaged_changes_id: null for a clean build, or an opaque evidence ID.
  - installer_filename: the documented NSIS filename above.
  - expected_installer_sha256, observed_installer_sha256: builder and tester
    digests, respectively. Both must match the supplied installer bytes.
  - workspace_schema: positive workspace revision from the candidate handoff.
    The tester compares the launch diagnostics with this revision.
  - webview2: mode (offlineInstaller), architecture (x64), artifact_id,
    and sha256. The ID and digest must match the builder's CLI inputs.
  - windows: edition, version, build, and architecture (x64). The first
    three are short tokens using ASCII letters, digits, dots, underscores
    and hyphens. All hexadecimal values are case insensitive.
  - run_at: UTC timestamp in YYYY-MM-DDTHH:MM:SSZ format.
  - network_isolation_id: opaque evidence ID for the redacted description
    of how off-host networking was denied and loopback retained.
  - checks: install, launch, reopen, and uninstall. Each contains outcome
    (pending, pass, blocked, or fail), observations (boolean fields listed
    in REQUIRED_OBSERVATIONS), evidence_ids (up to 32 opaque IDs), and
    blocker_id (an opaque ID for blocked, null otherwise). Pass requires
    every observation to be true. Pass and fail require case evidence.
    Use pending for unrun cases. After a failed install, leave the later
    cases pending. Evidence IDs are distinct within and across cases.
  - limitations: each ID in LIMITATIONS exactly once. These identify the
    Windows qualification and platform claims outside this handoff.

  Opaque IDs contain 1–64 ASCII letters, digits, underscores or hyphens
  and start with a letter or digit. Keep observed results and redacted
  errors in the reviewer-accessible evidence index. Unknown fields and
  duplicate JSON keys are invalid.

[OUTPUT]: JSON decision, fixed scope, and case outcomes for valid records.
  Exit 0 is eligible_for_maintainer_review. Exit 1 is pending or blocked.
  Exit 2 is invalid input or invocation. Invalid records report blocked.
[POS]: W02/W06 record gate for the Windows x64 per-user NSIS tester. The
  maintainer authenticates the builder's WebView2 identity and reviews the
  underlying observations separately from this check of their record.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

import argparse
from datetime import datetime
import hashlib
import json
from pathlib import Path
import re
import sys


MAX_RECORD_BYTES = 64 * 1024
MAX_EVIDENCE_IDS = 32
INSTALLER_FILENAME = "DrishtiNet_0.1.0_x64-setup.exe"
SCOPE = ("W02", "W06")
OPAQUE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")
RELEASE_TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
COMMIT_ID = re.compile(r"[0-9A-Fa-f]{40}")
SHA256 = re.compile(r"[0-9A-Fa-f]{64}")
UTC_TIMESTAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
OUTCOMES = ("pending", "pass", "blocked", "fail")
LIMITATIONS = (
    "acl_and_file_admission",
    "duplicate_launch_activation",
    "forced_quit_engine_cleanup",
    "interrupted_sqlite_publication",
    "feature_parity_beyond_tester",
    "other_platforms_and_architectures",
    "commercial_distribution",
)
REQUIRED_OBSERVATIONS = {
    "install": (
        "clean_workspace",
        "no_development_runtimes",
        "native_x64_host",
        "disposable_standard_user",
        "off_host_network_denied_loopback_available",
        "current_user_install_completed",
        "no_elevation_or_prerequisite_download",
        "webview2_available",
    ),
    "launch": (
        "same_user_still_offline",
        "engine_ready",
        "workspace_opened_account_free",
        "no_hosted_backend_or_separate_runtime",
        "inventory_empty",
        "graph_empty",
        "readonly_diagnostics_desktop_release_offline_matches_workspace_schema",
        "diagnostics_no_interval_or_session",
        "engine_exited_after_normal_quit",
    ),
    "reopen": (
        "same_user_still_offline",
        "existing_primary_workspace_retained",
        "inventory_graph_and_diagnostics_match",
        "engine_exited_after_normal_quit",
    ),
    "uninstall": (
        "same_user_still_offline",
        "uninstall_completed_without_elevation",
        "app_files_and_registration_removed",
        "app_engine_absent",
    ),
}


class RecordError(ValueError):
    """Invalid input described without quoting record values."""


def unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise RecordError("duplicate JSON key")
    return result


def require_object(value: object, fields: tuple[str, ...], label: str) -> dict[str, object]:
    if not isinstance(value, dict) or value.keys() != set(fields):
        raise RecordError(f"{label} must contain exactly {', '.join(fields)}")
    return value


def matches(value: object, pattern: re.Pattern[str]) -> bool:
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def installer_digest(path: Path, *, expected_size: int | None = None) -> str:
    if path.name != INSTALLER_FILENAME:
        raise RecordError(f"--installer must name {INSTALLER_FILENAME}")
    digest = hashlib.sha256()
    try:
        if not path.is_file():
            raise RecordError("--installer must be a readable regular file")
        size = 0
        with path.open("rb") as installer:
            for block in iter(lambda: installer.read(1024 * 1024), b""):
                size += len(block)
                digest.update(block)
        if expected_size is not None and size != expected_size:
            raise RecordError("builder handoff does not match the supplied installer size")
    except (OSError, ValueError) as error:
        if isinstance(error, RecordError):
            raise
        raise RecordError("could not read the supplied installer") from None
    return digest.hexdigest()


def _read_builder_handoff(path: Path) -> tuple[str, str, str, int]:
    try:
        with path.open("rb") as source:
            content = source.read(MAX_RECORD_BYTES + 1)
        if len(content) > MAX_RECORD_BYTES:
            raise RecordError("builder handoff exceeds 64 KiB")
        object_ = json.loads(content.decode("utf-8"), object_pairs_hook=unique_object)
    except RecordError:
        raise
    except (OSError, ValueError, RecursionError):
        raise RecordError("builder handoff must be readable UTF-8 JSON") from None
    handoff = require_object(object_, (
        "schema_version", "evidence_kind", "installer", "nsis_script_sha256", "webview2", "webview2_input_size_bytes",
    ), "builder handoff")
    installer = require_object(handoff["installer"], ("filename", "size_bytes", "sha256"), "handoff installer")
    webview2 = require_object(handoff["webview2"], ("mode", "architecture", "artifact_id", "sha256"), "handoff WebView2")
    if (
        type(handoff["schema_version"]) is not int or handoff["schema_version"] != 1
        or handoff["evidence_kind"] != "nsis_builder_input" or not matches(handoff["nsis_script_sha256"], SHA256)
        or installer["filename"] != INSTALLER_FILENAME or not matches(installer["sha256"], SHA256)
        or not matches(webview2["artifact_id"], OPAQUE_ID) or not matches(webview2["sha256"], SHA256)
        or webview2["mode"] != "offlineInstaller" or webview2["architecture"] != "x64"
        or any(type(size) is not int or size < 2 for size in (installer["size_bytes"], handoff["webview2_input_size_bytes"]))
    ):
        raise RecordError("invalid exact offline WebView2 builder handoff")
    return installer["sha256"].lower(), webview2["artifact_id"], webview2["sha256"].lower(), installer["size_bytes"]


def load_builder_handoff(path: Path) -> tuple[str, str, str]:
    """Keep the three-field interface used by native build verification."""
    return _read_builder_handoff(path)[:3]


def validate_identity(record: dict[str, object], args: argparse.Namespace) -> None:
    if record["installer_filename"] != INSTALLER_FILENAME:
        raise RecordError("installer_filename must match the documented NSIS candidate")
    for field in ("expected_installer_sha256", "observed_installer_sha256"):
        if not matches(record[field], SHA256):
            raise RecordError(f"{field} must have 64 hexadecimal characters")
    digest = installer_digest(args.installer, expected_size=getattr(args, "webview2_setup_size", None))
    expected_builder_digest = getattr(args, "webview2_setup_sha256", None)
    if expected_builder_digest is not None and digest != expected_builder_digest:
        raise RecordError("builder handoff does not match the supplied installer")
    for field in ("expected_installer_sha256", "observed_installer_sha256"):
        if record[field].lower() != digest:
            raise RecordError(f"{field} does not match the supplied installer")

    webview2 = require_object(
        record["webview2"], ("mode", "architecture", "artifact_id", "sha256"), "webview2"
    )
    if webview2["mode"] != "offlineInstaller" or webview2["architecture"] != "x64":
        raise RecordError("webview2 must identify the x64 offlineInstaller artifact")
    if webview2["artifact_id"] != args.webview2_artifact_id:
        raise RecordError("webview2 artifact_id does not match the builder's artifact ID")
    if not matches(webview2["sha256"], SHA256) or webview2["sha256"].lower() != args.webview2_sha256.lower():
        raise RecordError("webview2 sha256 does not match the builder's artifact digest")


def validate_run(record: dict[str, object]) -> None:
    if not matches(record["source_commit"], COMMIT_ID):
        raise RecordError("source_commit must have 40 hexadecimal characters")
    changes_id = record["packaged_changes_id"]
    if changes_id is not None and not matches(changes_id, OPAQUE_ID):
        raise RecordError("packaged_changes_id must be null or an opaque ID")
    if not matches(record["network_isolation_id"], OPAQUE_ID):
        raise RecordError("network_isolation_id must be an opaque ID")

    windows = require_object(record["windows"], ("edition", "version", "build", "architecture"), "windows")
    if windows["architecture"] != "x64":
        raise RecordError("windows architecture must be x64")
    if not all(matches(windows[field], RELEASE_TOKEN) for field in ("edition", "version", "build")):
        raise RecordError("windows edition, version and build must be release tokens")

    run_at = record["run_at"]
    if not matches(run_at, UTC_TIMESTAMP):
        raise RecordError("run_at must be a UTC timestamp")
    try:
        datetime.strptime(run_at, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        raise RecordError("run_at must be a valid UTC timestamp") from None


def validate_checks(value: object) -> dict[str, str]:
    checks = require_object(value, tuple(REQUIRED_OBSERVATIONS), "checks")
    outcomes = {}
    seen_evidence_ids = set()
    for name, required in REQUIRED_OBSERVATIONS.items():
        case = require_object(checks[name], ("outcome", "observations", "evidence_ids", "blocker_id"), name)
        outcome = case["outcome"]
        if outcome not in OUTCOMES:
            raise RecordError(f"{name} has an invalid outcome")
        if outcomes.get("install") == "fail" and outcome != "pending":
            raise RecordError(f"{name} must be pending after a failed install")

        blocker_id = case["blocker_id"]
        if outcome == "blocked" and not matches(blocker_id, OPAQUE_ID):
            raise RecordError(f"{name} blocked outcome requires an opaque blocker_id")
        if outcome != "blocked" and blocker_id is not None:
            raise RecordError(f"{name} blocker_id must be null for {outcome}")

        observations = case["observations"]
        if not isinstance(observations, dict) or any(
            field not in required or type(observed) is not bool for field, observed in observations.items()
        ):
            raise RecordError(f"{name} observations must use the documented boolean fields")
        if outcome == "pass" and not all(observations.get(field) is True for field in required):
            raise RecordError(f"{name} pass requires all documented observations to be true")

        evidence_ids = case["evidence_ids"]
        if (
            not isinstance(evidence_ids, list)
            or len(evidence_ids) > MAX_EVIDENCE_IDS
            or not all(matches(ref, OPAQUE_ID) for ref in evidence_ids)
        ):
            raise RecordError(f"{name} evidence_ids must contain up to 32 opaque IDs")
        if outcome in ("pass", "fail") and not evidence_ids:
            raise RecordError(f"{name} {outcome} requires case evidence")
        for ref in evidence_ids:
            if ref in seen_evidence_ids:
                raise RecordError(f"{name} evidence IDs must be distinct across the cases")
            seen_evidence_ids.add(ref)

        outcomes[name] = outcome
    return outcomes


def validate_record(raw: bytes, args: argparse.Namespace) -> dict[str, str]:
    if len(raw) > MAX_RECORD_BYTES:
        raise RecordError("record exceeds 64 KiB")
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)
    except RecordError:
        raise
    except (ValueError, RecursionError):
        raise RecordError("record must be valid UTF-8 JSON") from None

    record = require_object(
        value,
        (
            "schema_version", "source_commit", "packaged_changes_id", "installer_filename",
            "expected_installer_sha256", "observed_installer_sha256", "workspace_schema", "webview2", "windows",
            "run_at", "network_isolation_id", "checks", "limitations",
        ),
        "record",
    )
    version = record["schema_version"]
    if type(version) is not int or version != 1:
        raise RecordError("schema_version must be integer 1")
    if type(record["workspace_schema"]) is not int or record["workspace_schema"] != args.workspace_schema:
        raise RecordError("workspace_schema must match the candidate revision")
    limitations = record["limitations"]
    if (
        not isinstance(limitations, list)
        or len(limitations) != len(LIMITATIONS)
        or not all(isinstance(item, str) for item in limitations)
        or set(limitations) != set(LIMITATIONS)
    ):
        raise RecordError(f"limitations must list each of {', '.join(LIMITATIONS)} exactly once")

    validate_run(record)
    outcomes = validate_checks(record["checks"])
    validate_identity(record, args)
    return outcomes


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0], allow_abbrev=False)
    parser.add_argument("--installer", required=True, type=Path)
    parser.add_argument("--webview2-handoff", type=Path)
    parser.add_argument("--webview2-artifact-id")
    parser.add_argument("--webview2-sha256")
    parser.add_argument("--workspace-schema", required=True, type=int)
    args = parser.parse_args()
    if args.webview2_handoff is None:
        if not matches(args.webview2_artifact_id, OPAQUE_ID):
            parser.error("--webview2-artifact-id must be an opaque ID")
        if not matches(args.webview2_sha256, SHA256):
            parser.error("--webview2-sha256 must have 64 hexadecimal characters")
    elif args.webview2_artifact_id is not None or args.webview2_sha256 is not None:
        parser.error("Supply a builder handoff or individual WebView2 fields")
    if not 1 <= args.workspace_schema <= 2**31 - 1:
        parser.error("--workspace-schema must be a positive SQLite revision")

    try:
        if args.webview2_handoff is not None:
            (
                args.webview2_setup_sha256, args.webview2_artifact_id,
                args.webview2_sha256, args.webview2_setup_size,
            ) = _read_builder_handoff(args.webview2_handoff)
        outcomes = validate_record(sys.stdin.buffer.read(MAX_RECORD_BYTES + 1), args)
    except (RecordError, OSError) as error:
        message = str(error) if isinstance(error, RecordError) else "could not read stdin"
        print(json.dumps({"decision": "blocked", "scope": SCOPE, "error": message}))
        return 2

    if all(outcome == "pass" for outcome in outcomes.values()):
        decision = "eligible_for_maintainer_review"
    elif any(outcome in ("blocked", "fail") for outcome in outcomes.values()):
        decision = "blocked"
    else:
        decision = "pending"
    print(json.dumps({"decision": decision, "scope": SCOPE, "outcomes": outcomes}))
    return 0 if decision == "eligible_for_maintainer_review" else 1


if __name__ == "__main__":
    sys.exit(main())
