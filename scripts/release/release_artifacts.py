"""
[INPUT]: Uses local release files, candidate-bound CycloneDX records and independently provisioned verification inputs.
[OUTPUT]: Emits new manifest bytes after validating the installer and SBOM binding. Verifies historical release and rollback evidence.
[POS]: Owns L20 manifest authoring and offline verification. Authoring checks the CycloneDX subject against the exact installer fingerprint.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

import argparse
import json
import platform
import re
import sys
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from typing import cast

if __package__:
    from .manifest_signature import ManifestSignatureError, verify_manifest_signature
    from .release_manifest import (
        ManifestError, _reject_constant, _unique_object, generate_manifest, read_bounded_file, read_manifest,
        verify_manifest,
    )
else:
    from manifest_signature import ManifestSignatureError, verify_manifest_signature
    from release_manifest import (
        ManifestError, _reject_constant, _unique_object, generate_manifest, read_bounded_file, read_manifest,
        verify_manifest,
    )

MAX_SBOM_BYTES = 16 * 1024 * 1024


@dataclass(frozen=True, slots=True)
class ReleaseApproval:
    """Expected release values approved independently of the selected media."""

    release_id: str
    version: str
    workspace_schema: int
    bundle_identifier: str
    team_id: str


@dataclass(frozen=True, slots=True)
class RollbackInstallerEvidence:
    """Signed L20 release identity, installer fingerprint, and workspace schema.

    Gatekeeper, notarization, signed app identity, and prior-bundle replay
    qualification require separate evidence.
    """

    release_id: str
    byte_count: int
    sha256: str
    workspace_schema: int


def _version_tuple(value: str) -> tuple[int, ...]:
    if not re.fullmatch(r"[0-9]{1,3}(?:\.[0-9]{1,3}){0,2}", value):
        raise ManifestError("macOS version is unavailable")
    parts = tuple(int(part) for part in value.split("."))
    return parts + (0,) * (3 - len(parts))


def verify_release(
    directory: Path,
    *,
    trusted_root: Path,
    approval: ReleaseApproval,
    manifest: str = "release-manifest.json",
    signature: str = "release-manifest.sig",
) -> dict[str, object]:
    """Apply the L20 offline checks using independently provisioned inputs."""
    raw_manifest = read_manifest(directory, manifest)
    signature_bytes = read_bounded_file(directory, signature, 64)
    public_root = read_bounded_file(trusted_root.parent, trusted_root.name, 32)
    if trusted_root.parent.resolve().is_relative_to(directory.resolve()):
        raise ManifestError("provision the verification root separately from the release directory")

    authenticated = verify_manifest_signature(raw_manifest, signature_bytes, public_root)
    result = verify_manifest(authenticated, directory)
    if (
        result["release_id"] != approval.release_id
        or result["version"] != approval.version
        or result["team_id"] != approval.team_id
        or result["bundle_identifier"] != approval.bundle_identifier
        or type(approval.workspace_schema) is not int
        or result["workspace_schema"] != approval.workspace_schema
    ):
        raise ManifestError("release identity or target workspace schema does not match the approved values")
    if platform.system() != "Darwin" or platform.machine() != "arm64":
        raise ManifestError("the release requires native Apple Silicon macOS")
    if _version_tuple(platform.mac_ver()[0]) < _version_tuple(cast(str, result["min_macos"])):
        raise ManifestError("installed macOS is below the minimum declared version")
    return result


def verify_rollback_installer(
    directory: Path,
    *,
    trusted_root: Path,
    approval: ReleaseApproval,
    manifest: str = "release-manifest.json",
    signature: str = "release-manifest.sig",
) -> RollbackInstallerEvidence:
    """Derive prior installer evidence from a release that passes L20 verification."""
    result = verify_release(
        directory, trusted_root=trusted_root, approval=approval, manifest=manifest, signature=signature,
    )
    artifacts = cast(list[dict[str, object]], result["artifacts"])
    installer = next(artifact for artifact in artifacts if artifact["role"] == "installer")
    if not cast(str, installer["filename"]).lower().endswith(".dmg"):
        raise ManifestError("rollback installer must be a macOS disk image")
    return RollbackInstallerEvidence(
        release_id=cast(str, result["release_id"]),
        byte_count=cast(int, installer["size_bytes"]),
        sha256=cast(str, installer["sha256"]),
        workspace_schema=cast(int, result["workspace_schema"]),
    )


def _validate_candidate_sbom(directory: Path, generated_manifest: bytes) -> None:
    artifacts = {entry["role"]: entry for entry in json.loads(generated_manifest)["artifacts"]}
    installer = artifacts["installer"]
    sbom_artifact = artifacts["sbom"]
    raw = read_bounded_file(directory, sbom_artifact["filename"], MAX_SBOM_BYTES)
    if len(raw) != sbom_artifact["size_bytes"] or sha256(raw).hexdigest() != sbom_artifact["sha256"]:
        raise ManifestError("release SBOM changed after hashing")

    try:
        document = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object, parse_constant=_reject_constant)
    except (ValueError, RecursionError):
        raise ManifestError("release SBOM must be UTF-8 JSON with unique keys and finite values") from None
    if not isinstance(document, dict) or document.get("bomFormat") != "CycloneDX":
        raise ManifestError("release SBOM must be a CycloneDX document")
    spec_version = document.get("specVersion")
    version = document.get("version")
    components = document.get("components")
    if (
        not isinstance(spec_version, str) or not re.fullmatch(r"1\.[0-9]{1,3}", spec_version)
        or type(version) is not int or version < 1
        or not isinstance(components, list) or not components
        or any(
            not isinstance(component, dict)
            or not isinstance(component.get("type"), str) or not component["type"].strip()
            or not isinstance(component.get("name"), str) or not component["name"].strip()
            for component in components
        )
    ):
        raise ManifestError("release SBOM must contain a version and component inventory")

    metadata = document.get("metadata")
    root = metadata.get("component") if isinstance(metadata, dict) else None
    hashes = root.get("hashes") if isinstance(root, dict) else None
    digest = installer["sha256"]
    if (
        not isinstance(root, dict) or root.get("type") != "file" or root.get("bom-ref") != f"urn:sha256:{digest}"
        or not isinstance(hashes, list)
        or any(
            not isinstance(item, dict)
            or not isinstance(item.get("alg"), str) or not isinstance(item.get("content"), str)
            for item in hashes
        )
        or [item["content"] for item in hashes if item["alg"] == "SHA-256"] != [digest]
    ):
        raise ManifestError("release SBOM root must identify the exact installer SHA-256")


def main() -> int:
    parser = argparse.ArgumentParser(description="Prepare or verify the local L20 release files.", allow_abbrev=False)
    commands = parser.add_subparsers(dest="operation", required=True)
    generate = commands.add_parser("generate", allow_abbrev=False)
    verify = commands.add_parser("verify", allow_abbrev=False)
    for command in (generate, verify):
        command.add_argument("directory", type=Path)
        command.add_argument("--release-id", required=True)
        command.add_argument("--version", required=True)
        command.add_argument("--workspace-schema", required=True, type=int)
        command.add_argument("--team-id", required=True)
        command.add_argument("--bundle-id", required=True)
    generate.add_argument("--min-macos", required=True)
    generate.add_argument("--source-revision", required=True)
    for role in ("installer", "sbom", "release-notes"):
        generate.add_argument("--" + role, required=True)
    verify.add_argument("--manifest", default="release-manifest.json")
    verify.add_argument("--signature", default="release-manifest.sig")
    verify.add_argument("--trusted-root", required=True, type=Path)
    args = parser.parse_args()

    try:
        if args.operation == "verify":
            result = verify_release(
                args.directory,
                trusted_root=args.trusted_root,
                approval=ReleaseApproval(
                    release_id=args.release_id,
                    version=args.version,
                    workspace_schema=args.workspace_schema,
                    bundle_identifier=args.bundle_id,
                    team_id=args.team_id,
                ),
                manifest=args.manifest,
                signature=args.signature,
            )
            print(json.dumps(result, ensure_ascii=True, sort_keys=True))
        else:
            raw = generate_manifest(
                args.directory,
                {"installer": args.installer, "sbom": args.sbom, "release_notes": args.release_notes},
                release_id=args.release_id, version=args.version, workspace_schema=args.workspace_schema,
                team_id=args.team_id, bundle_identifier=args.bundle_id,
                min_macos=args.min_macos, source_revision=args.source_revision,
            )
            _validate_candidate_sbom(args.directory, raw)
            sys.stdout.buffer.write(raw)
    except (ManifestError, ManifestSignatureError) as error:
        print(f"release_artifacts: {error}", file=sys.stderr)
        return 1
    except (OSError, RuntimeError):
        print("release_artifacts: local verification or output failed", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
