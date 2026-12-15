"""
[INPUT]: Uses workspace-owned asset IDs, timestamped software observations, and an already verified IntelPack envelope.
[OUTPUT]: Validates supported npm selectors and projects bounded advisory IDs with software evidence provenance.
[POS]: Joins stored software to package ranges authenticated by the offline pack's signed source digest.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import json
import re
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from hashlib import sha256
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, ValidationError

from .evidence_graph_contract import MAX_EVIDENCE_GRAPH_NODES
from .intel_pack_contract import IntelPack, decode_intel_pack
from .intel_pack_signature import VerifiedIntelPack
from .intel_pack_status import project_intel_pack_status

SOFTWARE_PACKAGE_RANGES_SOURCE_ID = "software-package-ranges-v1"
MAX_PACKAGE_RANGE_SOURCE_BYTES = 1024 * 1024
_MAX_OBSERVATIONS = 1_000
_MAX_ASSOCIATIONS = 200
_MAX_TIME_MS = (1 << 63) - 1
_TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,127}")
_PACKAGE = re.compile(r"[A-Za-z0-9@/._+:-]{1,214}")
_NPM_PACKAGE = re.compile(r"(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*")
_VERSION_PART = r"(0|[1-9][0-9]{0,8})"
_NPM_RELEASE = re.compile(rf"{_VERSION_PART}\.{_VERSION_PART}\.{_VERSION_PART}")
_Release = tuple[int, int, int]
_Applicability = Literal["range_match", "version_unknown"]


@dataclass(frozen=True)
class SoftwareObservation:
    workspace_id: str
    asset_id: str
    ecosystem: str
    package_name: str
    version: str | None
    source: str
    observed_at_ms: int


class _PackageRange(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", hide_input_in_errors=True)

    cve_id: Annotated[str, Field(max_length=32)]
    ecosystem: Annotated[str, Field(max_length=128)]
    package_name: Annotated[str, Field(max_length=214)]
    lower: Annotated[str, Field(max_length=128)] | None = None
    upper: Annotated[str, Field(max_length=128)] | None = None
    lower_inclusive: bool = True
    upper_inclusive: bool = False


_RANGE_SOURCE = TypeAdapter(Annotated[list[_PackageRange], Field(max_length=4_096)])


@dataclass(frozen=True)
class _Bounds:
    lower: _Release | None
    upper: _Release | None
    lower_inclusive: bool
    upper_inclusive: bool

    def contains(self, version: _Release) -> bool:
        if self.lower is not None and (version < self.lower or (version == self.lower and not self.lower_inclusive)):
            return False
        return self.upper is None or version < self.upper or (version == self.upper and self.upper_inclusive)


def _npm_release(value: object) -> _Release | None:
    if not isinstance(value, str) or len(value) > 29:
        return None
    match = _NPM_RELEASE.fullmatch(value)
    if match is None:
        return None
    major, minor, patch = match.groups()
    return int(major), int(minor), int(patch)


def is_supported_npm_observation(package_name: object, version: object) -> bool:
    return (
        isinstance(package_name, str) and len(package_name) <= 214
        and _NPM_PACKAGE.fullmatch(package_name) is not None
        and (version is None or _npm_release(version) is not None)
    )


def _admit_bounds(record: _PackageRange) -> _Bounds | None:
    lower, upper = _npm_release(record.lower), _npm_release(record.upper)
    if (record.lower is not None and lower is None) or (record.upper is not None and upper is None):
        return None
    if lower is None and upper is None:
        return None
    if lower is not None and upper is not None and (
        lower > upper or (lower == upper and not (record.lower_inclusive and record.upper_inclusive))
    ):
        return None
    return _Bounds(lower, upper, record.lower_inclusive, record.upper_inclusive)


def _unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate_range_field")
    return fields


def _read_ranges(pack: IntelPack, source: bytes) -> dict[str, dict[str, list[_Bounds | None]]]:
    signed_digest = next((entry.sha256 for entry in pack.sources
                          if entry.source_id == SOFTWARE_PACKAGE_RANGES_SOURCE_ID), None)
    if type(source) is not bytes or len(source) > MAX_PACKAGE_RANGE_SOURCE_BYTES or sha256(source).hexdigest() != signed_digest:
        raise ValueError("unbound_package_ranges")
    try:
        records = _RANGE_SOURCE.validate_python(json.loads(source.decode("utf-8"), object_pairs_hook=_unique_fields))
    except (ValidationError, ValueError, RecursionError):
        pass
    else:
        advisory_ids = {advisory.cve_id for advisory in pack.advisories}
        index: dict[str, dict[str, list[_Bounds | None]]] = {}
        for record in records:
            if record.cve_id not in advisory_ids:
                break
            if record.ecosystem == "npm" and _NPM_PACKAGE.fullmatch(record.package_name):
                index.setdefault(record.package_name, {}).setdefault(record.cve_id, []).append(_admit_bounds(record))
        else:
            return index
    raise ValueError("invalid_package_ranges")


def _valid_time(value: object) -> bool:
    return type(value) is int and 0 <= value <= _MAX_TIME_MS


def _valid_id(value: object) -> bool:
    return isinstance(value, str) and 0 < len(value) <= 128 and value.isprintable()


def _collect_observations(
    observations: Sequence[SoftwareObservation], *, workspace_id: str, asset_ids: set[str], cutoff: int,
) -> dict[tuple[str, str, str], dict[str, tuple[int, set[str | None]]]]:
    groups = defaultdict(dict)
    for observation in observations:
        if observation.workspace_id != workspace_id or observation.asset_id not in asset_ids:
            raise ValueError("foreign_software_observation")
        if not (
            _valid_time(observation.observed_at_ms) and _TOKEN.fullmatch(observation.source)
            and _TOKEN.fullmatch(observation.ecosystem) and _PACKAGE.fullmatch(observation.package_name)
        ):
            raise ValueError("invalid_software_observation")
        if observation.observed_at_ms > cutoff:
            continue
        key = (observation.asset_id, observation.ecosystem, observation.package_name)
        sources = groups[key]
        latest = sources.get(observation.source)
        if latest is None or latest[0] < observation.observed_at_ms:
            latest = sources[observation.source] = (observation.observed_at_ms, set())
        if latest[0] == observation.observed_at_ms:
            supported = observation.ecosystem == "npm" and _NPM_PACKAGE.fullmatch(observation.package_name)
            version = observation.version if supported and _npm_release(observation.version) is not None else None
            latest[1].add(version)
    return groups


def _applicability(version: _Release | None, bounds: list[_Bounds | None]) -> _Applicability | None:
    if version is None:
        return "version_unknown"
    if any(interval is not None and interval.contains(version) for interval in bounds):
        return "range_match"
    return "version_unknown" if None in bounds else None


def project_software_advisories(
    *,
    workspace_id: str,
    asset_ids: Sequence[str],
    observations: Sequence[SoftwareObservation],
    observation_cutoff_ms: int,
    now: datetime,
    verified_pack: VerifiedIntelPack | None,
    package_range_source: bytes | None = None,
) -> dict:
    """Project software evidence and advisory states for caller-owned asset IDs.

    Supply the active verified pack for this workspace. The optional UTF-8 JSON
    source must match the signed SOFTWARE_PACKAGE_RANGES_SOURCE_ID digest. Each
    array entry has cve_id, ecosystem, package_name, and at least one of lower
    and upper. Lower_inclusive defaults to true and upper_inclusive to false.
    This version admits npm release triplets for both endpoints and observations.

    The latest observations per source at or before the inclusive cutoff must
    agree on an admitted version. The result groups evidence and advisories by
    asset, ecosystem, and package name. Empty evidence or advisory lists establish
    no vulnerability status. Matches against a stale pack are historical evidence.
    """
    if not _valid_id(workspace_id) or not _valid_time(observation_cutoff_ms):
        raise ValueError("invalid_software_projection_scope")
    if len(asset_ids) > MAX_EVIDENCE_GRAPH_NODES or len(observations) > _MAX_OBSERVATIONS:
        raise ValueError("software_projection_limit")
    if not all(_valid_id(asset_id) for asset_id in asset_ids):
        raise ValueError("invalid_software_projection_scope")
    groups = _collect_observations(
        observations, workspace_id=workspace_id, asset_ids=set(asset_ids), cutoff=observation_cutoff_ms,
    )

    provenance = None
    ranges = {}
    if verified_pack is None:
        if package_range_source is not None:
            raise ValueError("unbound_package_ranges")
    else:
        pack = decode_intel_pack(verified_pack.payload)
        status = project_intel_pack_status(
            {
                "pack_id": pack.pack_id, "revision": pack.revision,
                "created_at": pack.created_at, "expires_at": pack.expires_at,
                "signing_key_id": verified_pack.key_id, "advisory_count": len(pack.advisories),
            },
            now=now, verified=True,
        )["status"]
        if package_range_source is not None:
            ranges = _read_ranges(pack, package_range_source)
        provenance = {
            "pack_id": pack.pack_id,
            "revision": pack.revision,
            "signing_key_id": verified_pack.key_id,
            "payload_sha256": verified_pack.payload_sha256,
            "status": status,
            "range_source_sha256": sha256(package_range_source).hexdigest() if package_range_source is not None else None,
        }
        if status not in ("fresh", "stale"):
            ranges = {}

    software = []
    remaining = _MAX_ASSOCIATIONS
    truncated = False
    for (asset_id, ecosystem, package_name), sources in sorted(groups.items()):
        evidence = [
            {"source": source, "observed_at_ms": timestamp, "version": version}
            for source, (timestamp, versions) in sorted(sources.items())
            for version in sorted(versions, key=lambda value: value or "")
        ]
        versions = {item["version"] for item in evidence}
        version = next(iter(versions)) if len(versions) == 1 else None
        release = _npm_release(version)
        advisories = []
        if ecosystem == "npm" and not truncated:
            for cve_id, intervals in sorted(ranges.get(package_name, {}).items()):
                applicability = _applicability(release, intervals)
                if applicability is None:
                    continue
                if remaining == 0:
                    truncated = True
                    break
                advisories.append({"cve_id": cve_id, "applicability": applicability})
                remaining -= 1
        software.append({
            "asset_id": asset_id, "ecosystem": ecosystem, "package_name": package_name,
            "version": version, "evidence": evidence, "advisories": advisories,
        })
    return {
        "workspace_id": workspace_id, "observation_cutoff_ms": observation_cutoff_ms,
        "pack": provenance, "software": software, "truncated": truncated,
    }
