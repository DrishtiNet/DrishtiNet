"""
[INPUT]: Receives a caller-supplied UTF-8 JSON host configuration snapshot as bytes.
[OUTPUT]: Returns versioned declared-evidence findings or raises a fixed validation code.
[POS]: Analyzes the snapshot in memory for the offline desktop configuration preview.
[PROTOCOL]: Update this header on change, then check AGENTS.md

V1 accepts one JSON object up to 4 KiB with integer `version` set to 1.
The optional `update_policy` is `automatic`, `manual`, `disabled`, or `unknown`.
The optional `disk_encryption_enabled` and `firewall_enabled` each accept a
JSON boolean or `unknown`. An omitted setting is unknown. Other keys, including
host identifiers and free text, and all duplicate keys are rejected.
"""

import json
from typing import Literal, NoReturn, TypedDict

MAX_CONFIGURATION_SNAPSHOT_BYTES = 4096
_SETTING_KEYS = {"version", "update_policy", "disk_encryption_enabled", "firewall_enabled"}

FindingCode = Literal["host_update_policy", "host_disk_encryption", "host_firewall"]
FindingStatus = Literal["passed", "finding", "unknown"]
SnapshotErrorCode = Literal[
    "invalid_json", "duplicate_key", "invalid_schema", "snapshot_too_large", "unsupported_version"
]


class ConfigurationFinding(TypedDict):
    code: FindingCode
    status: FindingStatus
    evidence: str
    remediation_hint: str | None


class ConfigurationAnalysis(TypedDict):
    version: Literal[1]
    source: Literal["declared_snapshot"]
    findings: list[ConfigurationFinding]


class InvalidConfigurationSnapshot(ValueError):
    def __init__(self, code: SnapshotErrorCode) -> None:
        super().__init__(code)
        self.code = code


_UPDATE_POLICY: dict[str, tuple[FindingStatus, str, str | None]] = {
    "automatic": ("passed", "The snapshot declares automatic updates.", None),
    "manual": (
        "finding",
        "The snapshot declares a manual update policy.",
        "Verify that security updates are applied on a defined schedule.",
    ),
    "disabled": (
        "finding",
        "The snapshot declares that updates are disabled.",
        "Review the update policy and restore regular security updates.",
    ),
    "unknown": ("unknown", "The snapshot leaves the update policy unknown.", None),
}


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise InvalidConfigurationSnapshot("duplicate_key")
    return fields


def _reject_constant(_: str) -> NoReturn:
    raise InvalidConfigurationSnapshot("invalid_json")


def _decode_snapshot(raw: bytes) -> object:
    try:
        return json.loads(
            raw.decode("utf-8"), object_pairs_hook=_unique_object, parse_constant=_reject_constant
        )
    except InvalidConfigurationSnapshot:
        raise
    except (ValueError, RecursionError):
        pass
    raise InvalidConfigurationSnapshot("invalid_json")


def _protection_finding(
    code: FindingCode, label: str, value: object, remediation_hint: str
) -> ConfigurationFinding:
    if value == "unknown":
        return {
            "code": code,
            "status": "unknown",
            "evidence": f"The snapshot leaves the {label} state unknown.",
            "remediation_hint": None,
        }
    if type(value) is not bool:
        raise InvalidConfigurationSnapshot("invalid_schema")
    state = "enabled" if value else "disabled"
    return {
        "code": code,
        "status": "passed" if value else "finding",
        "evidence": f"The snapshot declares that {label} is {state}.",
        "remediation_hint": None if value else remediation_hint,
    }


def analyze_configuration_snapshot(raw: bytes) -> ConfigurationAnalysis:
    """Return three findings based solely on declared values, in fixed order."""
    if type(raw) is not bytes:
        raise InvalidConfigurationSnapshot("invalid_schema")
    if len(raw) > MAX_CONFIGURATION_SNAPSHOT_BYTES:
        raise InvalidConfigurationSnapshot("snapshot_too_large")

    snapshot = _decode_snapshot(raw)
    if not isinstance(snapshot, dict) or snapshot.keys() - _SETTING_KEYS:
        raise InvalidConfigurationSnapshot("invalid_schema")
    if type(snapshot.get("version")) is not int:
        raise InvalidConfigurationSnapshot("invalid_schema")
    if snapshot["version"] != 1:
        raise InvalidConfigurationSnapshot("unsupported_version")

    update_policy = snapshot.get("update_policy", "unknown")
    if not isinstance(update_policy, str) or update_policy not in _UPDATE_POLICY:
        raise InvalidConfigurationSnapshot("invalid_schema")
    status, evidence, hint = _UPDATE_POLICY[update_policy]
    return {
        "version": 1,
        "source": "declared_snapshot",
        "findings": [
            {
                "code": "host_update_policy",
                "status": status,
                "evidence": evidence,
                "remediation_hint": hint,
            },
            _protection_finding(
                "host_disk_encryption",
                "disk encryption",
                snapshot.get("disk_encryption_enabled", "unknown"),
                "Review full-disk encryption and recovery-key procedures before enabling it.",
            ),
            _protection_finding(
                "host_firewall",
                "the host firewall",
                snapshot.get("firewall_enabled", "unknown"),
                "Review the host firewall policy and plan to enable the firewall.",
            ),
        ],
    }
