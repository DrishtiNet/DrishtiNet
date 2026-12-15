"""
[INPUT]: Uses a local JSON manifest, local CSV captures, and the classifier vocabulary from mitre_mapper.mapper.
[OUTPUT]: Provides verified capture labels, versioned split policies and v3 cutoff and availability evidence.
[POS]: Binds offline evaluation inputs to the staged CSV bytes. Declared rights and timing sources require reviewer confirmation.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import csv
import hashlib
import json
import os
import re
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import BinaryIO

from .evaluation_split import ChronologyPolicy, chronology_policy, utc_milliseconds
from .forecast_contract import MAX_FORECAST_CSV_ROWS
from .mitre_mapper.mapper import CLASS_NAMES


_FORECAST_STEPS = 5
_MAX_MANIFEST_BYTES = 4 * 1024 * 1024
_MAX_CAPTURE_BYTES = 100 * 1024 * 1024  # Offline import limit in 12_IPC_API_CONTRACTS.md.
_READ_CHUNK_BYTES = 1024 * 1024
_IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
_SHA256 = re.compile(r"[A-Fa-f0-9]{64}")
_UTC_CSV = re.compile(r"(?:0|[1-9][0-9]{0,14})")
_MANIFEST_FIELDS = {"schema_version", "dataset_id", "source_provenance", "permitted_evaluation_use", "captures"}
_CAPTURE_FIELDS = {"capture_id", "leakage_group_id", "csv_path", "sha256", "byte_size", "observations"}
_CLASS_CAPTURE_FIELDS = _CAPTURE_FIELDS | {"class_observations"}
_CAPTURE_FIELDS_BY_VERSION = {1: _CAPTURE_FIELDS, 2: _CLASS_CAPTURE_FIELDS, 3: _CLASS_CAPTURE_FIELDS | {"timing"}}
_TIMING_FIELDS = {"input_start_ms", "input_end_ms", "input_available_at_ms", "cutoff_ms", "evidence_ref", "targets"}
_TARGET_FIELDS = {"start_ms", "end_ms", "label_available_at_ms"}
_TIMED_CSV_COLUMNS = ("observed_start_ms", "observed_end_ms", "available_at_ms")


class EvaluationManifestError(ValueError):
    """The offline manifest or fixture failed validation. Messages omit input values and paths."""


@dataclass(frozen=True)
class TargetTiming:
    start_ms: int
    end_ms: int
    label_available_at_ms: int


@dataclass(frozen=True)
class CaptureTiming:
    input_start_ms: int
    input_end_ms: int
    input_available_at_ms: int
    cutoff_ms: int
    evidence_ref: str
    targets: tuple[TargetTiming, ...]

    @property
    def last_label_available_at_ms(self) -> int:
        return max(window.label_available_at_ms for window in self.targets)


@dataclass(frozen=True)
class CaptureEntry:
    capture_id: str
    leakage_group_id: str
    csv_path: str = field(repr=False)
    sha256: str
    byte_size: int
    observations: tuple[int, ...]
    class_observations: tuple[str, ...] | None = None
    timing: CaptureTiming | None = None


@dataclass(frozen=True)
class EvaluationManifest:
    schema_version: int
    dataset_id: str
    source_provenance: str = field(repr=False)
    permitted_evaluation_use: str = field(repr=False)
    captures: tuple[CaptureEntry, ...]
    manifest_sha256: str
    _directory: Path = field(repr=False)
    _directory_identity: tuple[int, int] = field(repr=False)
    chronology: ChronologyPolicy | None = None

    @contextmanager
    def verified_csv(self, capture: CaptureEntry) -> Iterator[Path]:
        """Yield a private CSV snapshot for one capture and remove it on exit."""
        if capture not in self.captures:
            raise EvaluationManifestError("Capture is not part of the evaluation manifest.")
        try:
            temporary = TemporaryDirectory()
        except OSError:
            raise EvaluationManifestError("Evaluation capture could not be staged.") from None
        try:
            snapshot = Path(temporary.name) / "capture.csv"
            try:
                with _open_directory(self._directory) as directory_fd:
                    if _directory_identity(directory_fd) != self._directory_identity:
                        raise EvaluationManifestError("Evaluation manifest directory changed.")
                    with snapshot.open("wb") as output:
                        _verify_capture(directory_fd, capture, output)
            except (OSError, UnicodeError):
                raise EvaluationManifestError("Evaluation capture could not be staged.") from None
            yield snapshot
        finally:
            try:
                temporary.cleanup()
            except OSError:
                raise EvaluationManifestError("Staged evaluation capture could not be removed.") from None


@contextmanager
def _open_directory(path: Path) -> Iterator[int]:
    if os.open not in os.supports_dir_fd or not all(
        hasattr(os, flag) for flag in ("O_DIRECTORY", "O_NOFOLLOW", "O_NONBLOCK")
    ):
        raise EvaluationManifestError("Secure local evaluation file access is unavailable.")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open(path.anchor, flags)
    try:
        for part in path.parts[1:]:
            if part == "..":
                raise EvaluationManifestError("Evaluation input directories must use canonical paths.")
            child_fd = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child_fd
        yield fd
    finally:
        os.close(fd)


def _directory_identity(fd: int) -> tuple[int, int]:
    info = os.fstat(fd)
    return info.st_dev, info.st_ino


@contextmanager
def _open_regular_file(directory_fd: int, name: str) -> Iterator[tuple[BinaryIO, int]]:
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory_fd)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise EvaluationManifestError("Evaluation inputs must be regular local files.")
        with os.fdopen(fd, "rb", closefd=False) as source:
            yield source, info.st_size
    finally:
        os.close(fd)


@contextmanager
def _open_capture(directory_fd: int, csv_path: str) -> Iterator[tuple[BinaryIO, int]]:
    parts = csv_path.split("/")
    fd = os.dup(directory_fd)
    try:
        for directory in parts[:-1]:
            child_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child_fd
        with _open_regular_file(fd, parts[-1]) as capture:
            yield capture
    finally:
        os.close(fd)


def _verify_capture(directory_fd: int, entry: CaptureEntry, output: BinaryIO | None = None) -> None:
    try:
        with _open_capture(directory_fd, entry.csv_path) as (source, size):
            if size != entry.byte_size:
                raise EvaluationManifestError("Evaluation capture size does not match the manifest.")
            digest = hashlib.sha256()
            remaining = entry.byte_size
            while remaining:
                chunk = source.read(min(remaining, _READ_CHUNK_BYTES))
                if not chunk:
                    raise EvaluationManifestError("Evaluation capture size does not match the manifest.")
                remaining -= len(chunk)
                digest.update(chunk)
                if output is not None:
                    output.write(chunk)
            if source.read(1):
                raise EvaluationManifestError("Evaluation capture size does not match the manifest.")
            if digest.hexdigest() != entry.sha256:
                raise EvaluationManifestError("Evaluation capture digest does not match the manifest.")
    except (OSError, UnicodeError):
        raise EvaluationManifestError("Evaluation capture could not be read or staged.") from None


def _json_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise EvaluationManifestError("Evaluation manifest contains duplicate JSON fields.")
    return result


def _reject_json_constant(_: str) -> None:
    raise EvaluationManifestError("Evaluation manifest contains an invalid JSON constant.")


def _identifier(value: object) -> str:
    if not isinstance(value, str) or not _IDENTIFIER.fullmatch(value):
        raise EvaluationManifestError("Evaluation manifest contains an invalid identifier.")
    return value


def _capture_timing(value: object) -> CaptureTiming:
    if type(value) is not dict or value.keys() != _TIMING_FIELDS:
        raise EvaluationManifestError("Capture timing fields are invalid.")
    start, end, available, cutoff = (
        value[key] for key in ("input_start_ms", "input_end_ms", "input_available_at_ms", "cutoff_ms")
    )
    if not (all(utc_milliseconds(item) for item in (start, end, available, cutoff))
            and start <= end <= available <= cutoff):
        raise EvaluationManifestError("Capture input timing must be available by its cutoff.")
    targets = value["targets"]
    if type(targets) is not list or len(targets) != _FORECAST_STEPS:
        raise EvaluationManifestError("Capture timing requires five ordered target windows.")
    previous_end = cutoff
    windows = []
    for target in targets:
        if type(target) is not dict or target.keys() != _TARGET_FIELDS:
            raise EvaluationManifestError("Target timing fields are invalid.")
        first, last, label_at = (target[key] for key in ("start_ms", "end_ms", "label_available_at_ms"))
        if not (all(utc_milliseconds(item) for item in (first, last, label_at))
                and cutoff < first and previous_end <= first < last <= label_at):
            raise EvaluationManifestError("Targets must be ordered, disjoint and observed after the cutoff.")
        previous_end = last
        windows.append(TargetTiming(first, last, label_at))
    return CaptureTiming(start, end, available, cutoff, _identifier(value["evidence_ref"]), tuple(windows))


def _verify_timed_csv(snapshot: Path, timing: CaptureTiming) -> None:
    first_start = previous_start = latest_end = latest_available = None
    try:
        with snapshot.open(newline="", encoding="utf-8") as stream:
            rows = csv.reader(stream, strict=True)
            header = tuple(field.strip() for field in next(rows, ()))
            if len(set(header)) != len(header) or not set(_TIMED_CSV_COLUMNS) <= set(header):
                raise EvaluationManifestError("Chronological CSV timing columns are invalid.")
            indexes = tuple(header.index(column) for column in _TIMED_CSV_COLUMNS)
            for number, row in enumerate((row for row in rows if row), start=1):
                if number > MAX_FORECAST_CSV_ROWS or len(row) != len(header):
                    raise EvaluationManifestError("Chronological CSV row shape or count is invalid.")
                fields = tuple(row[index] for index in indexes)
                if any(_UTC_CSV.fullmatch(value) is None for value in fields):
                    raise EvaluationManifestError("Chronological CSV row contains an invalid UTC time.")
                start, end, available = map(int, fields)
                if not 0 <= start <= end <= available <= timing.cutoff_ms:
                    raise EvaluationManifestError("Chronological CSV row is unavailable at the cutoff.")
                if previous_start is not None and start < previous_start:
                    raise EvaluationManifestError("Chronological CSV rows are not ordered.")
                first_start = start if first_start is None else first_start
                previous_start = start
                latest_end = end if latest_end is None else max(latest_end, end)
                latest_available = available if latest_available is None else max(latest_available, available)
    except (OSError, UnicodeError, csv.Error):
        raise EvaluationManifestError("Chronological CSV could not be read.") from None
    expected = (timing.input_start_ms, timing.input_end_ms, timing.input_available_at_ms)
    if (first_start, latest_end, latest_available) != expected:
        raise EvaluationManifestError("Chronological CSV time range does not match the manifest.")


def _parse_capture(value: object, version: int) -> CaptureEntry:
    if not isinstance(value, dict) or value.keys() != _CAPTURE_FIELDS_BY_VERSION[version]:
        raise EvaluationManifestError("Evaluation capture fields are invalid.")

    csv_path = value["csv_path"]
    if (
        not isinstance(csv_path, str)
        or not csv_path.isprintable()
        or not csv_path.lower().endswith(".csv")
        or "\\" in csv_path
        or ":" in csv_path
        or any(part in {"", ".", ".."} for part in csv_path.split("/"))
    ):
        raise EvaluationManifestError("Evaluation capture path must be a relative CSV path.")

    digest = value["sha256"]
    if not isinstance(digest, str) or not _SHA256.fullmatch(digest):
        raise EvaluationManifestError("Evaluation capture SHA-256 is invalid.")
    size = value["byte_size"]
    if type(size) is not int or not 1 <= size <= _MAX_CAPTURE_BYTES:
        raise EvaluationManifestError("Evaluation capture size must be between 1 byte and 100 MiB.")
    observations = value["observations"]
    if (
        not isinstance(observations, list)
        or len(observations) != _FORECAST_STEPS
        or any(type(label) is not int or label not in (0, 1) for label in observations)
    ):
        raise EvaluationManifestError("Evaluation capture requires five ordered binary integer observations.")

    class_observations = None
    if version >= 2:
        labels = value["class_observations"]
        if not isinstance(labels, list) or len(labels) != _FORECAST_STEPS:
            raise EvaluationManifestError("Evaluation capture requires five ordered class observations.")
        if any(not isinstance(label, str) or label not in CLASS_NAMES for label in labels):
            raise EvaluationManifestError("Evaluation capture contains an unknown class observation.")
        if any(binary != int(label != "NORMAL") for binary, label in zip(observations, labels)):
            raise EvaluationManifestError("Evaluation capture class observations disagree with binary observations.")
        class_observations = tuple(labels)

    return CaptureEntry(
        capture_id=_identifier(value["capture_id"]),
        leakage_group_id=_identifier(value["leakage_group_id"]),
        csv_path=csv_path,
        sha256=digest.lower(),
        byte_size=size,
        observations=tuple(observations),
        class_observations=class_observations,
        timing=_capture_timing(value["timing"]) if version == 3 else None,
    )


def load_evaluation_manifest(path: str | Path) -> EvaluationManifest:
    """Load v1–v3 and verify every local CSV. A reviewer confirms provenance."""
    try:
        manifest_path = Path(path).absolute()
        with _open_directory(manifest_path.parent) as directory_fd:
            identity = _directory_identity(directory_fd)
            with _open_regular_file(directory_fd, manifest_path.name) as (source, size):
                if size > _MAX_MANIFEST_BYTES:
                    raise EvaluationManifestError("Evaluation manifest exceeds 4 MiB.")
                raw = source.read(_MAX_MANIFEST_BYTES + 1)
            if len(raw) > _MAX_MANIFEST_BYTES:
                raise EvaluationManifestError("Evaluation manifest exceeds 4 MiB.")
            try:
                manifest = json.loads(
                    raw.decode("utf-8"), object_pairs_hook=_json_object, parse_constant=_reject_json_constant,
                )
            except EvaluationManifestError:
                raise
            except (ValueError, RecursionError):
                raise EvaluationManifestError("Evaluation manifest must contain valid UTF-8 JSON.") from None

            if not isinstance(manifest, dict):
                raise EvaluationManifestError("Evaluation manifest fields are invalid.")
            version = manifest.get("schema_version")
            chronological = type(version) is int and version == 3
            expected = _MANIFEST_FIELDS | {"chronology"} if chronological else _MANIFEST_FIELDS
            if manifest.keys() != expected:
                raise EvaluationManifestError("Evaluation manifest fields are invalid.")
            if type(version) is not int or version not in _CAPTURE_FIELDS_BY_VERSION:
                raise EvaluationManifestError("Evaluation manifest schema version is unsupported.")
            try:
                chronology = chronology_policy(manifest["chronology"]) if chronological else None
            except ValueError as error:
                raise EvaluationManifestError(str(error)) from None
            dataset_id = _identifier(manifest["dataset_id"])
            provenance = manifest["source_provenance"]
            permitted_use = manifest["permitted_evaluation_use"]
            if any(not isinstance(value, str) or not value.strip() for value in (provenance, permitted_use)):
                raise EvaluationManifestError("Evaluation manifest requires source provenance and declared permitted use.")
            entries = manifest["captures"]
            if not isinstance(entries, list) or not entries:
                raise EvaluationManifestError("Evaluation manifest requires at least one capture.")
            captures = tuple(_parse_capture(entry, version) for entry in entries)
            if len({entry.capture_id for entry in captures}) != len(captures):
                raise EvaluationManifestError("Evaluation manifest contains duplicate capture identifiers.")
            if len({entry.sha256 for entry in captures}) != len(captures):
                raise EvaluationManifestError("Evaluation manifest contains duplicate capture digests.")
            for entry in captures:
                if entry.timing is None:
                    _verify_capture(directory_fd, entry)
    except EvaluationManifestError:
        raise
    except (OSError, ValueError):
        raise EvaluationManifestError("Evaluation manifest could not be opened or read.") from None

    result = EvaluationManifest(
        version, dataset_id, provenance, permitted_use, captures, hashlib.sha256(raw).hexdigest(),
        manifest_path.parent, identity, chronology,
    )
    for entry in result.captures:
        if entry.timing is not None:
            with result.verified_csv(entry) as snapshot:
                _verify_timed_csv(snapshot, entry.timing)
    return result
