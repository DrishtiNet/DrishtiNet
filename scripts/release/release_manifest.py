"""Generate and verify v1 manifests for macOS Apple Silicon releases.

[INPUT]: An explicit release directory, local artifact basenames, and release
metadata for generation. Verification consumes the exact manifest bytes the
caller authenticated. Directory paths must contain no symlinks or traversal.
[OUTPUT]: ``generate_manifest`` returns UTF-8 JSON bytes ready for signing.
``read_manifest`` enforces a 64 KiB limit before returning bytes for authentication.
``verify_manifest`` returns the decoded manifest after checking all artifacts.
Invalid input and read failures raise ``ManifestError`` with redacted messages.
[POS]: L20 artifact integrity boundary. The release caller authenticates the
manifest, checks release identity and compatibility, and publishes artifacts.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

import hashlib
import json
import os
import re
import stat
import unicodedata
from collections.abc import Iterable, Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path
from typing import BinaryIO, TypeGuard


MAX_MANIFEST_BYTES = 64 * 1024
PLATFORM = "macos-aarch64"
ARTIFACT_ROLES = ("installer", "sbom", "release_notes")
_HASH_CHUNK_BYTES = 1024 * 1024
_DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
_FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
_SHA256 = re.compile(r"[0-9a-f]{64}")
_TEAM_ID = re.compile(r"[A-Z0-9]{10}")
_BUNDLE_ID = re.compile(r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")
_MACOS_VERSION = re.compile(r"[0-9]{1,3}(?:\.[0-9]{1,3}){0,2}")
_TEXT_FIELDS = (
    "release_id",
    "version",
    "min_macos",
    "source_revision",
    "team_id",
    "bundle_identifier",
)
_MANIFEST_FIELDS = {*_TEXT_FIELDS, "schema_version", "platform", "workspace_schema", "artifacts"}
_ARTIFACT_FIELDS = {"role", "filename", "size_bytes", "sha256"}


class ManifestError(ValueError):
    """A release manifest or file error without input values or local paths."""


def _is_text(value: object) -> TypeGuard[str]:
    return isinstance(value, str) and bool(value.strip()) and all(
        unicodedata.category(character) not in ("Cc", "Cs") for character in value
    )


def _require_filename(value: object) -> str:
    if (
        not _is_text(value)
        or value in (".", "..")
        or any(separator in value for separator in ("/", "\\", ":"))
    ):
        raise ManifestError("filename must be a basename")
    return value


def _require_unique_filenames(filenames: Iterable[str]) -> None:
    seen = set()
    for filename in filenames:
        # A macOS volume can alias names by case or Unicode normalization.
        key = unicodedata.normalize("NFC", filename.casefold())
        if key in seen:
            raise ManifestError("duplicate artifact filename")
        seen.add(key)


def _validate_metadata(manifest: Mapping[str, object]) -> None:
    schema_version = manifest["schema_version"]
    if type(schema_version) is not int or schema_version != 1:
        raise ManifestError("schema_version must be integer 1")
    if manifest["platform"] != PLATFORM:
        raise ManifestError("platform must be macos-aarch64")
    workspace_schema = manifest["workspace_schema"]
    if type(workspace_schema) is not int or workspace_schema < 1:
        raise ManifestError("workspace_schema must be a positive integer")
    for field in _TEXT_FIELDS:
        if not _is_text(manifest[field]):
            raise ManifestError(f"{field} must be a nonempty string without control characters")
    for field, pattern in (("team_id", _TEAM_ID), ("bundle_identifier", _BUNDLE_ID), ("min_macos", _MACOS_VERSION)):
        if not pattern.fullmatch(manifest[field]):
            raise ManifestError(f"{field} has an invalid value")


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ManifestError("duplicate JSON key")
    return result


def _reject_constant(_: str) -> None:
    raise ManifestError("nonfinite JSON number")


def _parse_manifest(raw: bytes) -> tuple[dict[str, object], list[tuple[str, int, str]]]:
    if not isinstance(raw, bytes):
        raise ManifestError("manifest must be bytes")
    if len(raw) > MAX_MANIFEST_BYTES:
        raise ManifestError("manifest exceeds 64 KiB")
    try:
        manifest = json.loads(
            raw.decode("utf-8"), object_pairs_hook=_unique_object, parse_constant=_reject_constant
        )
    except ManifestError:
        raise
    except (ValueError, RecursionError):
        raise ManifestError("manifest must be valid UTF-8 JSON") from None

    if not isinstance(manifest, dict) or manifest.keys() != _MANIFEST_FIELDS:
        raise ManifestError("manifest fields do not match the v1 schema")
    _validate_metadata(manifest)

    artifacts = manifest["artifacts"]
    if not isinstance(artifacts, list) or len(artifacts) != len(ARTIFACT_ROLES):
        raise ManifestError("manifest must contain exactly three artifacts")
    roles = set()
    fingerprints = []
    for artifact in artifacts:
        if not isinstance(artifact, dict) or artifact.keys() != _ARTIFACT_FIELDS:
            raise ManifestError("artifact fields do not match the v1 schema")
        role = artifact["role"]
        if not isinstance(role, str) or role not in ARTIFACT_ROLES or role in roles:
            raise ManifestError("invalid or duplicate artifact role")
        roles.add(role)
        filename = _require_filename(artifact["filename"])
        size = artifact["size_bytes"]
        if type(size) is not int or size < 1:
            raise ManifestError("artifact size_bytes must be a positive integer")
        digest = artifact["sha256"]
        if not isinstance(digest, str) or _SHA256.fullmatch(digest) is None:
            raise ManifestError("artifact sha256 must be 64 lowercase hexadecimal characters")
        fingerprints.append((filename, size, digest))
    _require_unique_filenames(filename for filename, _, _ in fingerprints)
    return manifest, fingerprints


@contextmanager
def _open_directory(directory: str | Path) -> Iterator[int]:
    fd = None
    try:
        try:
            path = Path(directory)
            if ".." in path.parts:
                raise ManifestError("release directory contains traversal")
            fd = os.open(path.anchor or ".", _DIRECTORY_FLAGS)
            components = path.parts[1:] if path.anchor else path.parts
            for component in components:
                child_fd = os.open(component, _DIRECTORY_FLAGS, dir_fd=fd)
                os.close(fd)
                fd = child_fd
        except ManifestError:
            raise
        except (OSError, TypeError, ValueError):
            raise ManifestError("could not open release directory") from None
        yield fd
    finally:
        if fd is not None:
            os.close(fd)


@contextmanager
def _open_file(directory_fd: int, filename: str) -> Iterator[tuple[BinaryIO, os.stat_result]]:
    try:
        # Open without blocking on a FIFO before checking the file type.
        fd = os.open(filename, _FILE_FLAGS, dir_fd=directory_fd)
        with os.fdopen(fd, "rb") as source:
            file_stat = os.fstat(source.fileno())
            if not stat.S_ISREG(file_stat.st_mode):
                raise ManifestError("release file must be a regular file")
            yield source, file_stat
    except OSError:
        raise ManifestError("could not read release file") from None


def _fingerprint(
    directory_fd: int, filename: str, expected_size: int | None = None
) -> tuple[int, str]:
    with _open_file(directory_fd, filename) as (source, before):
        if expected_size is not None and before.st_size != expected_size:
            raise ManifestError("artifact size does not match the release manifest")
        if before.st_size < 1:
            raise ManifestError("artifact must contain bytes")
        digest = hashlib.sha256()
        size = 0
        while chunk := source.read(_HASH_CHUNK_BYTES):
            size += len(chunk)
            if size > before.st_size:
                raise ManifestError("artifact changed while reading")
            digest.update(chunk)
        after = os.stat(filename, dir_fd=directory_fd, follow_symlinks=False)
        if (
            size != before.st_size
            or after.st_size != before.st_size
            or (after.st_dev, after.st_ino) != (before.st_dev, before.st_ino)
            or (after.st_mtime_ns, after.st_ctime_ns) != (before.st_mtime_ns, before.st_ctime_ns)
        ):
            raise ManifestError("artifact changed while reading")
        return size, digest.hexdigest()


def read_bounded_file(directory: str | Path, filename: str, limit: int) -> bytes:
    """Read a regular local file through the symlink-free release directory."""
    name = _require_filename(filename)
    with _open_directory(directory) as directory_fd, _open_file(directory_fd, name) as (source, info):
        if info.st_size > limit:
            raise ManifestError("release file exceeds its size limit")
        raw = source.read(limit + 1)
    if len(raw) > limit:
        raise ManifestError("release file exceeds its size limit")
    return raw


def read_manifest(directory: str | Path, filename: str) -> bytes:
    """Read at most 64 KiB of manifest bytes for authentication."""
    return read_bounded_file(directory, filename, MAX_MANIFEST_BYTES)


def generate_manifest(
    artifact_dir: str | Path,
    artifact_files: Mapping[str, str],
    *,
    release_id: str,
    version: str,
    min_macos: str,
    workspace_schema: int,
    source_revision: str,
    team_id: str,
    bundle_identifier: str,
) -> bytes:
    """Hash the three explicit role-to-basename entries and return JSON bytes."""
    if not isinstance(artifact_files, Mapping) or artifact_files.keys() != set(ARTIFACT_ROLES):
        raise ManifestError("provide one filename for each artifact role")
    filenames = {role: _require_filename(artifact_files[role]) for role in ARTIFACT_ROLES}
    _require_unique_filenames(filenames.values())

    manifest: dict[str, object] = {
        "schema_version": 1,
        "release_id": release_id,
        "version": version,
        "platform": PLATFORM,
        "min_macos": min_macos,
        "workspace_schema": workspace_schema,
        "source_revision": source_revision,
        "team_id": team_id,
        "bundle_identifier": bundle_identifier,
    }
    _validate_metadata(manifest)

    artifacts = []
    with _open_directory(artifact_dir) as directory_fd:
        for role, filename in filenames.items():
            size, digest = _fingerprint(directory_fd, filename)
            artifacts.append({"role": role, "filename": filename, "size_bytes": size, "sha256": digest})
    manifest["artifacts"] = artifacts
    raw = json.dumps(
        manifest, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    if len(raw) > MAX_MANIFEST_BYTES:
        raise ManifestError("manifest exceeds 64 KiB")
    return raw


def verify_manifest(authenticated_manifest_bytes: bytes, artifact_dir: str | Path) -> dict[str, object]:
    """Verify local artifacts against caller-authenticated bytes and return metadata."""
    manifest, fingerprints = _parse_manifest(authenticated_manifest_bytes)
    with _open_directory(artifact_dir) as directory_fd:
        for filename, size, digest in fingerprints:
            _, actual_digest = _fingerprint(directory_fd, filename, expected_size=size)
            if actual_digest != digest:
                raise ManifestError("artifact SHA-256 does not match the release manifest")
    return manifest
