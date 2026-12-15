"""Validate a DANIE qualification manifest.

[INPUT]: A JSON object supplied by the caller. No dataset is downloaded.
[OUTPUT]: A QualificationManifest or ManifestError. Validation does not score events.
[POS]: DN-Q01 fixture contract for rights, source, time, devices, labels, split, and nonoverlap.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime

_MAX_MANIFEST_BYTES = 64 * 1024
_MAX_TEXT = 500
_MAX_IDS = 4096
_IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_FIELDS = (
    "schema_version",
    "rights",
    "source",
    "time_bounds",
    "device_ids",
    "label_availability",
    "split_id",
    "nonoverlap_declaration",
)
_RIGHTS_FIELDS = ("authorization", "statement")
_SOURCE_FIELDS = ("kind", "provenance")
_TIME_FIELDS = ("start", "end")
_LABEL_FIELDS = ("independent", "description")
_PARTITION_FIELDS = (
    "declared",
    "train_ids",
    "validation_ids",
    "calibration_ids",
    "test_ids",
)
_SOURCE_KINDS = ("synthetic", "external")


class ManifestError(ValueError):
    """A manifest contract failure. The message is a stable code, not input data."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True)
class QualificationManifest:
    """Fields the comparative runner may read. It does not carry metrics."""

    schema_version: int
    source_kind: str
    split_id: str
    independent_labels: bool

    @property
    def external_dataset(self) -> bool:
        return self.source_kind == "external"


def _pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    keys = [key for key, _ in pairs]
    if len(keys) != len(set(keys)):
        raise ManifestError("duplicate_key")
    return dict(pairs)


def decode_manifest(raw: bytes) -> dict[str, object]:
    """Decode one UTF-8 JSON object. Duplicate keys are rejected."""
    if type(raw) is not bytes:
        raise ManifestError("invalid_manifest")
    if len(raw) > _MAX_MANIFEST_BYTES:
        raise ManifestError("manifest_too_large")
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs)
    except ManifestError:
        raise
    except (ValueError, RecursionError):
        raise ManifestError("invalid_json") from None
    if type(value) is not dict:
        raise ManifestError("invalid_manifest")
    return value


def _text(value: object, code: str) -> str:
    if type(value) is not str or not value.strip() or len(value) > _MAX_TEXT:
        raise ManifestError(code)
    return value


def _identifier(value: object, code: str) -> str:
    if type(value) is not str or _IDENTIFIER.fullmatch(value) is None:
        raise ManifestError(code)
    return value


def _id_list(value: object, code: str) -> tuple[str, ...]:
    if type(value) is not list or not value or len(value) > _MAX_IDS:
        raise ManifestError(code)
    identifiers = tuple(_identifier(item, code) for item in value)
    if len(set(identifiers)) != len(identifiers):
        raise ManifestError(code)
    return identifiers


def _exact_object(value: object, fields: tuple[str, ...], code: str) -> Mapping[str, object]:
    if type(value) is not dict or set(value) != set(fields):
        raise ManifestError(code)
    return value


def _aware_time(value: object) -> datetime:
    if type(value) is not str:
        raise ManifestError("invalid_time_bounds")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        raise ManifestError("invalid_time_bounds") from None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ManifestError("invalid_time_bounds")
    return parsed


def validate_manifest(document: Mapping[str, object]) -> QualificationManifest:
    """Require the DN-Q01 fields. Missing rights or overlapping train/test ids fail."""
    if type(document) is not dict:
        raise ManifestError("invalid_manifest")
    if "rights" not in document or document["rights"] is None:
        raise ManifestError("missing_rights")
    missing = [field for field in _FIELDS if field not in document]
    if missing:
        raise ManifestError("missing_" + missing[0])
    if set(document) != set(_FIELDS):
        raise ManifestError("unexpected_field")

    version = document["schema_version"]
    if type(version) is not int or version != 1:
        raise ManifestError("invalid_schema_version")

    rights = _exact_object(document["rights"], _RIGHTS_FIELDS, "invalid_rights")
    _text(rights["authorization"], "invalid_rights")
    _text(rights["statement"], "invalid_rights")

    source = _exact_object(document["source"], _SOURCE_FIELDS, "invalid_source")
    kind = source["kind"]
    if kind not in _SOURCE_KINDS:
        raise ManifestError("invalid_source")
    _text(source["provenance"], "invalid_source")

    bounds = _exact_object(document["time_bounds"], _TIME_FIELDS, "invalid_time_bounds")
    start = _aware_time(bounds["start"])
    end = _aware_time(bounds["end"])
    if not start < end:
        raise ManifestError("invalid_time_bounds")

    _id_list(document["device_ids"], "invalid_device_ids")

    labels = _exact_object(document["label_availability"], _LABEL_FIELDS, "invalid_label_availability")
    independent = labels["independent"]
    if type(independent) is not bool:
        raise ManifestError("invalid_label_availability")
    _text(labels["description"], "invalid_label_availability")

    split_id = _identifier(document["split_id"], "invalid_split_id")
    declaration = _exact_object(
        document["nonoverlap_declaration"], _PARTITION_FIELDS, "invalid_nonoverlap_declaration",
    )
    if type(declaration["declared"]) is not bool:
        raise ManifestError("invalid_nonoverlap_declaration")
    if declaration["declared"] is not True:
        raise ManifestError("nonoverlap_not_declared")
    train_ids = _id_list(declaration["train_ids"], "invalid_train_ids")
    validation_ids = _id_list(declaration["validation_ids"], "invalid_validation_ids")
    calibration_ids = _id_list(declaration["calibration_ids"], "invalid_calibration_ids")
    test_ids = _id_list(declaration["test_ids"], "invalid_test_ids")
    if set(train_ids) & set(test_ids):
        raise ManifestError("overlapping_train_test_ids")
    combined = train_ids + validation_ids + calibration_ids + test_ids
    if len(set(combined)) != len(combined):
        raise ManifestError("overlapping_partition_ids")

    return QualificationManifest(
        schema_version=version,
        source_kind=kind,
        split_id=split_id,
        independent_labels=independent,
    )
