"""
[INPUT]: Takes approved local NVD CVE 2.0 JSON, optional CISA KEV JSON, and operator-supplied pack metadata.
[OUTPUT]: Provides normalize_intel_pack and IntelPackNormalizationError for unsigned v1 advisory payloads.
[POS]: Projects source bytes into the IntelPack import contract with SHA-256 provenance and conservative version evidence.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import json
import re
from hashlib import sha256
from html import unescape
from typing import Any, Literal, NoReturn
from unicodedata import normalize

from pydantic import ValidationError

from app.local_runtime.intel_pack_contract import IntelPack, MAX_INTEL_PACK_BYTES

MAX_NVD_BYTES = 64 * 1024 * 1024
MAX_KEV_BYTES = 8 * 1024 * 1024
_MAX_SUMMARY_BYTES = 600
_MAX_CPE_LENGTH = 2048
_MAX_ADVISORIES = 50_000
_INVALID_NVD = "intel_pack_invalid_nvd"
_INVALID_KEV = "intel_pack_invalid_kev"
_CVE_ID = re.compile(r"CVE-[0-9]{4}-[0-9]{4,23}")
_CPE_COMPONENT = re.compile(r"(?:\\[^\r\n]|[^:\\\r\n])+")
_PRODUCT = re.compile(r"[a-z0-9][a-z0-9._+-]*")
_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+~:-]{0,127}")
_WILDCARD_COMPONENT = re.compile(r"(?:^|[._+~:-])x(?:$|[._+~:-])", re.IGNORECASE)
_VERSION_PLACEHOLDERS = {
    "all", "any", "current", "latest", "n.a", "n.a.", "na", "none",
    "not-applicable", "not-available", "not_applicable", "not_available",
    "null", "undefined", "unavailable", "unknown", "unspecified", "unverified",
}
_NON_ADVISORY_TEXT = re.compile(
    r"[<>`]|://|\bwww\.|\b(?:poc|proof[\s-]+of[\s-]+concept|payloads?)\b"
    r"|\b(?:exploit\s+(?:code|example|script)|(?:following|sample|example)\s+commands?)\b"
    r"|\b(?:run|execute|enter|issue)\s+(?:the\s+)?(?:following\s+)?command\b"
    r"|\b(?:curl|wget|powershell|cmd\.exe|bash|sudo)\s+[-/]"
    r"|\$\(|\\x[0-9a-f]{2}|%[0-9a-f]{2}",
    re.IGNORECASE,
)


class IntelPackNormalizationError(ValueError):
    """Report a fixed normalization code without including source content."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


def _unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields: dict[str, object] = {}
    for key, value in pairs:
        if key in fields:
            raise ValueError()
        fields[key] = value
    return fields


def _reject_constant(_: str) -> NoReturn:
    raise ValueError()


def _array(value: object, code: str) -> list[Any]:
    if not isinstance(value, list):
        raise IntelPackNormalizationError(code)
    return value


def _object(value: object, code: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise IntelPackNormalizationError(code)
    return value


def _read_source(raw: bytes, max_bytes: int, source: Literal["nvd", "kev"]) -> dict[str, Any]:
    code = f"intel_pack_invalid_{source}"
    if not isinstance(raw, bytes):
        raise IntelPackNormalizationError(code)
    if len(raw) > max_bytes:
        raise IntelPackNormalizationError(f"intel_pack_{source}_too_large")

    try:
        document = json.loads(
            raw.decode("utf-8"), object_pairs_hook=_unique_fields, parse_constant=_reject_constant
        )
    except (ValueError, RecursionError):
        # Decoder exceptions can retain the source bytes.
        pass
    else:
        return _object(document, code)
    raise IntelPackNormalizationError(code)


def _cve_id(value: object, code: str) -> str:
    if not isinstance(value, str) or _CVE_ID.fullmatch(value) is None:
        raise IntelPackNormalizationError(code)
    return value


def _summary(cve: dict[str, Any]) -> str:
    for item in _array(cve.get("descriptions", []), _INVALID_NVD):
        description = _object(item, _INVALID_NVD)
        lang, value = description.get("lang"), description.get("value")
        if not isinstance(lang, str) or not isinstance(value, str):
            raise IntelPackNormalizationError(_INVALID_NVD)
        if lang.lower() != "en":
            continue

        decoded = unescape(value)
        printable = "".join(
            " " if char.isspace() else char
            for char in decoded
            if char.isspace() or char.isprintable()
        )
        summary = " ".join(printable.split())
        if summary and _NON_ADVISORY_TEXT.search(normalize("NFKC", summary)) is None:
            return summary.encode("utf-8")[:_MAX_SUMMARY_BYTES].decode("utf-8", errors="ignore").rstrip()
    return "Summary unavailable."


def _literal(value: str) -> str:
    return re.sub(r"\\([._+~:-])", r"\1", value)


def _cpe_product_version(criteria: object) -> tuple[str, str | None] | None:
    if not isinstance(criteria, str) or len(criteria) > _MAX_CPE_LENGTH:
        return None
    fields = _CPE_COMPONENT.findall(criteria)
    if len(fields) != 13 or ":".join(fields) != criteria:
        return None
    scheme, binding, part, vendor, product, version, *qualifiers = fields
    if (scheme, binding) != ("cpe", "2.3") or part not in {"a", "h", "o", "*"}:
        return None
    if not vendor.isascii() or not product.isascii():
        return None

    vendor, product = _literal(vendor).lower(), _literal(product).lower()
    product_id = f"{vendor}:{product}"
    if len(product_id) > 128 or not (_PRODUCT.fullmatch(vendor) and _PRODUCT.fullmatch(product)):
        return None

    version = _literal(version)
    if (
        part == "*"
        or any(field != "*" for field in qualifiers)
        or _VERSION.fullmatch(version) is None
        or version.lower() in _VERSION_PLACEHOLDERS
        or _WILDCARD_COMPONENT.search(version)
    ):
        return product_id, None
    return product_id, version


def _unconditional(expression: dict[str, Any], item_key: str, item_count: int) -> bool:
    operator = expression.get("operator")
    negate = expression.get("negate", False)
    if ("operator" in expression and operator not in ("AND", "OR")) or type(negate) is not bool:
        raise IntelPackNormalizationError(_INVALID_NVD)
    return (
        not negate
        and (operator == "OR" or (operator is None and item_count == 1))
        and expression.keys() <= {"operator", "negate", item_key}
    )


def _affected_products(cve: dict[str, Any]) -> list[dict[str, object]]:
    products: dict[str, set[str]] = {}
    for item in _array(cve.get("configurations", []), _INVALID_NVD):
        config = _object(item, _INVALID_NVD)
        nodes = _array(config.get("nodes"), _INVALID_NVD)
        unconditional_config = _unconditional(config, "nodes", len(nodes))
        for item_node in nodes:
            node = _object(item_node, _INVALID_NVD)
            matches = _array(node.get("cpeMatch"), _INVALID_NVD)
            unconditional_node = _unconditional(node, "cpeMatch", len(matches))
            for item_match in matches:
                match = _object(item_match, _INVALID_NVD)
                vulnerable = match.get("vulnerable")
                if type(vulnerable) is not bool:
                    raise IntelPackNormalizationError(_INVALID_NVD)
                if not vulnerable:
                    continue
                product_version = _cpe_product_version(match.get("criteria"))
                if product_version is None:
                    continue
                product_id, version = product_version
                versions = products.setdefault(product_id, set())
                # Bounds and additional predicates cannot be represented as a bare version.
                if (
                    version is not None
                    and unconditional_config
                    and unconditional_node
                    and match.keys() <= {"vulnerable", "criteria", "matchCriteriaId"}
                ):
                    versions.add(version)

    return [
        {"product_id": product_id, "exact_versions": sorted(versions)}
        for product_id, versions in sorted(products.items())
    ]


def _encode_pack(payload: dict[str, object]) -> bytes:
    try:
        IntelPack.model_validate(payload)
    except (ValidationError, UnicodeError):
        pass
    else:
        encoder = json.JSONEncoder(ensure_ascii=False, separators=(",", ":"), sort_keys=True)
        encoded = bytearray()
        for chunk in encoder.iterencode(payload):
            data = chunk.encode("utf-8")
            if len(encoded) + len(data) > MAX_INTEL_PACK_BYTES:
                raise IntelPackNormalizationError("intel_pack_too_large")
            encoded.extend(data)
        return bytes(encoded)
    raise IntelPackNormalizationError("intel_pack_invalid_payload")


def normalize_intel_pack(
    nvd_json: bytes,
    kev_json: bytes | None = None,
    *,
    pack_id: str,
    revision: int,
    created_at: str,
    expires_at: str,
) -> bytes:
    """Build a compact v1 payload from local, uncompressed UTF-8 source JSON.

    NVD supplies vulnerabilities[].cve records. CISA KEV supplies
    vulnerabilities[].cveID entries. Pass canonical UTC timestamps ending in Z.
    """
    nvd = _read_source(nvd_json, MAX_NVD_BYTES, "nvd")
    if "version" in nvd and nvd["version"] != "2.0":
        raise IntelPackNormalizationError(_INVALID_NVD)
    records = _array(nvd.get("vulnerabilities"), _INVALID_NVD)

    sources = [{"source_id": "nvd", "sha256": sha256(nvd_json).hexdigest()}]
    kev_ids: set[str] = set()
    if kev_json is not None:
        kev = _read_source(kev_json, MAX_KEV_BYTES, "kev")
        for item in _array(kev.get("vulnerabilities"), _INVALID_KEV):
            kev_ids.add(_cve_id(_object(item, _INVALID_KEV).get("cveID"), _INVALID_KEV))
        sources.append({"source_id": "cisa-kev", "sha256": sha256(kev_json).hexdigest()})

    advisories: list[dict[str, object]] = []
    seen_ids: set[str] = set()
    for item in records:
        cve = _object(_object(item, _INVALID_NVD).get("cve"), _INVALID_NVD)
        cve_id = _cve_id(cve.get("id"), _INVALID_NVD)
        status = cve.get("vulnStatus", "")
        if cve_id in seen_ids or not isinstance(status, str):
            raise IntelPackNormalizationError(_INVALID_NVD)
        seen_ids.add(cve_id)
        if status.strip().lower() == "rejected":
            continue
        if len(advisories) == _MAX_ADVISORIES:
            raise IntelPackNormalizationError("intel_pack_too_large")
        advisories.append({
            "cve_id": cve_id,
            "summary": _summary(cve),
            "known_exploited": True if cve_id in kev_ids else None,
            "affected_products": _affected_products(cve),
        })

    return _encode_pack({
        "schema_version": 1,
        "pack_id": pack_id,
        "revision": revision,
        "created_at": created_at,
        "expires_at": expires_at,
        "sources": sorted(sources, key=lambda source: source["source_id"]),
        "advisories": sorted(advisories, key=lambda advisory: str(advisory["cve_id"])),
    })
