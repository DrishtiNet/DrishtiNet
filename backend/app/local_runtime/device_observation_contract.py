"""
[INPUT]: Takes decoded native v1 snapshots and follows the Rust IPv4 neighbor parser's address rules.
[OUTPUT]: Provides validation and canonical ordering for bounded cache-only evidence.
[POS]: Supplies evidence before the engine attaches authenticated workspace identity and save time.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

import re
from ipaddress import AddressValueError, IPv4Address

_SOURCE = "ipv4_neighbor_cache"
_SNAPSHOT_ID = re.compile(r"[0-9a-f]{32}")
_MAX_SAFE_TIMESTAMP_MS = 2**53 - 1
_MAX_INTERFACE_INDEX = 65_535
_MAX_OBSERVATIONS = 256
_PAYLOAD_FIELDS = {
    "version", "source", "snapshot_id", "interface_index", "acquired_at_ms", "observed_at_ms",
    "truncated", "observations",
}


class InvalidDeviceObservation(ValueError):
    """The decoded native payload is outside the version 1 cache snapshot contract."""


def _validate_pair(observation: object) -> tuple[IPv4Address, bytes]:
    if type(observation) is not dict or observation.keys() != {"ipv4", "link_address"}:
        raise InvalidDeviceObservation("invalid observation fields")

    address = observation["ipv4"]
    if type(address) is not str or not 7 <= len(address) <= 15:
        raise InvalidDeviceObservation("invalid IPv4 address")
    try:
        ipv4 = IPv4Address(address)
    except AddressValueError:
        ipv4 = None
    if (
        ipv4 is None
        or str(ipv4) != address
        or ipv4.is_unspecified
        or ipv4.is_loopback
        or ipv4.is_multicast
        or address == "255.255.255.255"
    ):
        raise InvalidDeviceObservation("invalid IPv4 address")

    link_address = observation["link_address"]
    if (
        type(link_address) is not list
        or len(link_address) != 6
        or any(type(octet) is not int or not 0 <= octet <= 255 for octet in link_address)
        or not any(link_address)
        or link_address[0] & 1
    ):
        raise InvalidDeviceObservation("invalid link address")
    return ipv4, bytes(link_address)


def validate_device_observation(payload: object) -> dict:
    """Validate one decoded native save payload and return fresh JSON-compatible evidence.

    ``acquired_at_ms`` counts UTC Unix milliseconds. ``observed_at_ms`` is always null.
    An empty list records a successful cache read with zero pairs. Unavailable reads
    have no save payload. Coverage is limited to the selected cache even without truncation.
    """
    if type(payload) is not dict or payload.keys() != _PAYLOAD_FIELDS:
        raise InvalidDeviceObservation("invalid snapshot fields")
    if type(payload["version"]) is not int or payload["version"] != 1:
        raise InvalidDeviceObservation("unsupported snapshot version")
    if type(payload["source"]) is not str or payload["source"] != _SOURCE:
        raise InvalidDeviceObservation("unsupported observation source")

    snapshot_id = payload["snapshot_id"]
    if type(snapshot_id) is not str or not _SNAPSHOT_ID.fullmatch(snapshot_id):
        raise InvalidDeviceObservation("invalid snapshot ID")
    interface_index = payload["interface_index"]
    if type(interface_index) is not int or not 1 <= interface_index <= _MAX_INTERFACE_INDEX:
        raise InvalidDeviceObservation("invalid interface index")
    acquired_at_ms = payload["acquired_at_ms"]
    if type(acquired_at_ms) is not int or not 0 <= acquired_at_ms <= _MAX_SAFE_TIMESTAMP_MS:
        raise InvalidDeviceObservation("invalid acquisition time")
    if payload["observed_at_ms"] is not None:
        raise InvalidDeviceObservation("invalid observation time")

    truncated = payload["truncated"]
    if type(truncated) is not bool:
        raise InvalidDeviceObservation("invalid truncation flag")
    observations = payload["observations"]
    if type(observations) is not list or len(observations) > _MAX_OBSERVATIONS:
        raise InvalidDeviceObservation("invalid observation list")
    pairs = {_validate_pair(observation) for observation in observations}

    return {
        "version": 1,
        "source": _SOURCE,
        "snapshot_id": snapshot_id,
        "interface_index": interface_index,
        "acquired_at_ms": acquired_at_ms,
        "observed_at_ms": None,
        "truncated": truncated,
        "identity_confidence": "cache_only",
        "current_presence": "unknown",
        "coverage": "truncated" if truncated else "partial",
        "observations": [
            {"ipv4": str(ipv4), "link_address": list(link_address)}
            for ipv4, link_address in sorted(pairs)
        ],
    }
