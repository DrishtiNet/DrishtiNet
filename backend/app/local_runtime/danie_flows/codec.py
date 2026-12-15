"""
[INPUT]: Takes scoped directional TCP/UDP metadata, an admission context, and a 32-byte HMAC key.
[OUTPUT]: Encodes and admits danie-flow-v1 frames. Rejects payload-bearing or inconsistent frames.
[POS]: Defines the cross-language length-prefixed envelope used by the source, intake, and profile.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import struct
from dataclasses import dataclass

CONTRACT = "danie-flow-v1"
DOMAIN = b"danie-flow-v1\x00"
MAGIC = b"DNFL"
VERSION = 1
SOURCE_KIND = 1
SOURCE_FLOW = "endpoint_flow_v1"
SOURCE_COUNTER = "endpoint_counter_v1"

MAX_FRAME = 65536
MAX_TUPLES = 256
MAX_LOCALS = 64
MAX_WINDOW_MS = 60_000
MAC_LEN = 32
KEY_ID_LEN = 16
HMAC_KEY_LEN = 32
ID_LEN = 16

COVERAGE_UNAVAILABLE = 0
COVERAGE_COMPLETE = 1
COVERAGE_PARTIAL = 2

REASON_KERNEL_LOSS = 0x01
REASON_TRUNCATED = 0x02
REASON_UNSUPPORTED = 0x04
REASON_TUPLE_OVERFLOW = 0x08
REASON_QUEUE_OVERFLOW = 0x10
REASON_CLOCK_GAP = 0x20
REASON_SOURCE_UNCONFIRMED = 0x40
REASON_COUNTER_OVERFLOW = 0x80

DIRECTION_INBOUND = 1
DIRECTION_OUTBOUND = 2
PROTO_TCP = 6
PROTO_UDP = 17
ETHER_IPV4 = 0x0800
ETHER_IPV6 = 0x86DD

SAMPLE_INTERVAL_MS = 5_000
_U64 = (1 << 64) - 1
_HEADER = struct.Struct(">4sBBBB16s16s16sQQQIBHQQ")
_TUPLE_PREFIX = struct.Struct(">BBBBHHQQQQ")
_FIXED_HEADER = 4 + _HEADER.size


class FlowRejection(Exception):
    """Admission failed. `code` is the stable rejection name. `loss` is set for queue overflow."""

    def __init__(self, code: str, *, loss: int | None = None) -> None:
        self.code = code
        self.loss = loss
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class FlowAddr:
    """One unicast IPv4 or IPv6 address. No payload is attached."""

    family: int
    octets: bytes


@dataclass(frozen=True, slots=True)
class FlowTuple:
    """Admitted directional TCP or UDP metadata for one endpoint pair."""

    source: FlowAddr
    source_port: int
    destination: FlowAddr
    destination_port: int
    protocol: int
    direction: int
    packet_count: int
    observed_bytes: int
    first_ms: int
    last_ms: int


@dataclass(frozen=True, slots=True)
class FlowEnvelope:
    """One half-open observation window of admitted flow metadata."""

    workspace_id: bytes
    endpoint_id: bytes
    key_id: bytes
    policy_revision: int
    engine_generation: int
    sequence: int
    interface_index: int
    local_addresses: tuple[FlowAddr, ...]
    start_ms: int
    end_ms: int
    coverage: int
    reasons: int
    tuples: tuple[FlowTuple, ...]


@dataclass(frozen=True, slots=True)
class DecodedFlow:
    """A frame that passed structural checks. Scope and MAC are checked by `decode`."""

    envelope: FlowEnvelope
    digest: bytes
    frame_sha256: bytes


@dataclass(frozen=True, slots=True)
class AdmitContext:
    """Leased workspace, live generation, and the HMAC keys allowed for `key_id`."""

    workspace_id: bytes
    engine_generation: int
    keys: tuple[tuple[bytes, bytes], ...]


def address_from_text(text: str) -> FlowAddr:
    """Parse a textual IP address and reject non-unicast and IPv4-mapped forms."""
    try:
        parsed = ipaddress.ip_address(text)
    except ValueError as exc:
        raise FlowRejection("malformed") from exc
    if isinstance(parsed, ipaddress.IPv4Address):
        family, octets = 4, parsed.packed
    else:
        family, octets = 6, parsed.packed
    addr = FlowAddr(family, octets)
    if not is_unicast(addr):
        raise FlowRejection("out_of_scope")
    return addr


def is_unicast(addr: FlowAddr) -> bool:
    """Match the live flow window unicast rule: no loopback, multicast, unspecified, or v4-mapped."""
    if addr.family == 4 and len(addr.octets) == 4:
        return addr.octets[0] != 127 and 1 <= addr.octets[0] <= 223
    if addr.family == 6 and len(addr.octets) == 16:
        ip = ipaddress.IPv6Address(addr.octets)
        return not (ip.is_unspecified or ip.is_multicast or ip.is_loopback or ip.ipv4_mapped is not None)
    return False


def tuple_key(item: FlowTuple) -> tuple:
    """Canonical identity of one directional tuple. Direction is included so contradictions do not collapse."""
    return (
        item.source.family,
        item.source.octets,
        item.source_port,
        item.destination.family,
        item.destination.octets,
        item.destination_port,
        item.protocol,
        item.direction,
    )


def encode(envelope: FlowEnvelope, hmac_key: bytes) -> bytes:
    """Admit and sign one envelope. Tuples and local addresses are written in canonical order."""
    normalized = _normalize(envelope)
    _validate_intrinsic(normalized)
    _require_hmac_key(normalized.key_id, hmac_key)
    return _layout(normalized, hmac_key)


def layout_frame(envelope: FlowEnvelope, hmac_key: bytes) -> bytes:
    """Sign caller-supplied order without admission checks.

    Tests use this to build a MAC-valid frame that `decode` must still reject.
    Production callers use `encode`. A zero key id is signed here so decode can
    report `bad_key_id` instead of hiding the frame.
    """
    if len(hmac_key) != HMAC_KEY_LEN or len(envelope.key_id) != KEY_ID_LEN:
        raise FlowRejection("bad_key_id")
    return _layout(envelope, hmac_key)


def decode(frame: bytes, context: AdmitContext) -> DecodedFlow:
    """Admit one frame for the leased workspace and generation."""
    decoded = parse_frame(frame)
    _validate_intrinsic(decoded.envelope)
    _verify_mac(frame, decoded, context)
    _verify_scope(decoded.envelope, context)
    return decoded


def parse_frame(frame: bytes) -> DecodedFlow:
    """Read a frame. Bounds and structure are checked before the MAC."""
    if len(frame) > MAX_FRAME:
        raise FlowRejection("oversized")
    if len(frame) < _FIXED_HEADER + MAC_LEN:
        raise FlowRejection("malformed")
    total = int.from_bytes(frame[:4], "big")
    if total > MAX_FRAME:
        raise FlowRejection("oversized")
    if total != len(frame):
        raise FlowRejection("malformed")
    try:
        (
            magic,
            version,
            source_kind,
            coverage,
            reasons,
            workspace_id,
            endpoint_id,
            key_id,
            policy_revision,
            generation,
            sequence,
            interface_index,
            local_count,
            tuple_count,
            start_ms,
            end_ms,
        ) = _HEADER.unpack_from(frame, 4)
    except struct.error as exc:
        raise FlowRejection("malformed") from exc
    if magic != MAGIC or version != VERSION or source_kind != SOURCE_KIND:
        raise FlowRejection("malformed")
    if tuple_count > MAX_TUPLES:
        raise FlowRejection("oversized")
    if local_count < 1 or local_count > MAX_LOCALS:
        raise FlowRejection("malformed")
    offset = _FIXED_HEADER
    locals: list[FlowAddr] = []
    for _ in range(local_count):
        addr, offset = _read_addr(frame, offset)
        locals.append(addr)
    tuples: list[FlowTuple] = []
    for _ in range(tuple_count):
        item, offset = _read_tuple(frame, offset)
        tuples.append(item)
    if len(frame) - offset != MAC_LEN:
        raise FlowRejection("malformed")
    digest = frame[offset:]
    envelope = FlowEnvelope(
        workspace_id=workspace_id,
        endpoint_id=endpoint_id,
        key_id=key_id,
        policy_revision=policy_revision,
        engine_generation=generation,
        sequence=sequence,
        interface_index=interface_index,
        local_addresses=tuple(locals),
        start_ms=start_ms,
        end_ms=end_ms,
        coverage=coverage,
        reasons=reasons,
        tuples=tuple(tuples),
    )
    return DecodedFlow(envelope=envelope, digest=digest, frame_sha256=hashlib.sha256(frame).digest())


def frame_sha256(frame: bytes) -> bytes:
    """SHA-256 of the exact admitted frame, used as the intake acknowledgement digest."""
    return hashlib.sha256(frame).digest()


def _normalize(envelope: FlowEnvelope) -> FlowEnvelope:
    locals_sorted = tuple(sorted(envelope.local_addresses, key=lambda item: (item.family, item.octets)))
    tuples_sorted = tuple(sorted(envelope.tuples, key=tuple_key))
    return FlowEnvelope(
        workspace_id=envelope.workspace_id,
        endpoint_id=envelope.endpoint_id,
        key_id=envelope.key_id,
        policy_revision=envelope.policy_revision,
        engine_generation=envelope.engine_generation,
        sequence=envelope.sequence,
        interface_index=envelope.interface_index,
        local_addresses=locals_sorted,
        start_ms=envelope.start_ms,
        end_ms=envelope.end_ms,
        coverage=envelope.coverage,
        reasons=envelope.reasons,
        tuples=tuples_sorted,
    )


def _validate_intrinsic(envelope: FlowEnvelope) -> None:
    _id(envelope.workspace_id, allow_zero=False)
    _id(envelope.endpoint_id, allow_zero=False)
    if len(envelope.key_id) != KEY_ID_LEN or envelope.key_id == bytes(KEY_ID_LEN):
        raise FlowRejection("bad_key_id")
    _u64(envelope.policy_revision, minimum=1)
    _u64(envelope.engine_generation, minimum=1)
    _u64(envelope.sequence, minimum=0)
    interface = _u64(envelope.interface_index, minimum=1)
    if interface > 0xFFFFFFFF:
        raise FlowRejection("malformed")
    if isinstance(envelope.coverage, bool) or isinstance(envelope.reasons, bool):
        raise FlowRejection("malformed")
    if envelope.coverage not in (COVERAGE_UNAVAILABLE, COVERAGE_COMPLETE, COVERAGE_PARTIAL):
        raise FlowRejection("invalid_coverage")
    reasons = _u64(envelope.reasons, minimum=0)
    if reasons > 0xFF:
        raise FlowRejection("invalid_coverage")
    if envelope.coverage == COVERAGE_COMPLETE and reasons != 0:
        raise FlowRejection("invalid_coverage")
    if envelope.coverage == COVERAGE_PARTIAL and reasons == 0:
        raise FlowRejection("invalid_coverage")
    if envelope.coverage == COVERAGE_UNAVAILABLE and (reasons != 0 or envelope.tuples):
        raise FlowRejection("invalid_coverage")
    start = _u64(envelope.start_ms, minimum=0)
    end = _u64(envelope.end_ms, minimum=0)
    if end <= start or end - start > MAX_WINDOW_MS:
        raise FlowRejection("bad_time_order")
    if not envelope.local_addresses or len(envelope.local_addresses) > MAX_LOCALS:
        raise FlowRejection("malformed")
    local_keys = []
    local_set = set()
    for addr in envelope.local_addresses:
        _addr_shape(addr)
        if not is_unicast(addr):
            raise FlowRejection("out_of_scope")
        key = (addr.family, addr.octets)
        local_keys.append(key)
        local_set.add(key)
    if local_keys != sorted(local_keys) or len(local_set) != len(local_keys):
        raise FlowRejection("malformed")
    if len(envelope.tuples) > MAX_TUPLES:
        raise FlowRejection("oversized")
    seen = []
    for item in envelope.tuples:
        _validate_tuple(item, local_set, start, end)
        seen.append(tuple_key(item))
    for left, right in zip(seen, seen[1:]):
        if left == right:
            raise FlowRejection("duplicate_tuple")
        if left > right:
            raise FlowRejection("malformed")


def _validate_tuple(item: FlowTuple, local_set: set[tuple[int, bytes]], start: int, end: int) -> None:
    _addr_shape(item.source)
    _addr_shape(item.destination)
    if item.source.family != item.destination.family:
        raise FlowRejection("address_family_mismatch")
    if item.protocol not in (PROTO_TCP, PROTO_UDP) or item.direction not in (DIRECTION_INBOUND, DIRECTION_OUTBOUND):
        raise FlowRejection("malformed")
    for port in (item.source_port, item.destination_port):
        value = _u64(port, minimum=0)
        if value > 0xFFFF:
            raise FlowRejection("malformed")
    packets = _u64(item.packet_count, minimum=1)
    observed = _u64(item.observed_bytes, minimum=1)
    if packets > _U64 or observed > _U64:
        raise FlowRejection("malformed")
    first = _u64(item.first_ms, minimum=0)
    last = _u64(item.last_ms, minimum=0)
    if first > last or first < start or last >= end:
        raise FlowRejection("bad_time_order")
    if not is_unicast(item.source) or not is_unicast(item.destination):
        raise FlowRejection("out_of_scope")
    src = (item.source.family, item.source.octets)
    dst = (item.destination.family, item.destination.octets)
    src_local = src in local_set
    dst_local = dst in local_set
    if src_local == dst_local:
        raise FlowRejection("out_of_scope")
    expected = DIRECTION_OUTBOUND if src_local else DIRECTION_INBOUND
    if item.direction != expected:
        raise FlowRejection("out_of_scope")


def _verify_mac(frame: bytes, decoded: DecodedFlow, context: AdmitContext) -> None:
    key = _lookup_key(decoded.envelope.key_id, context)
    body = frame[:-MAC_LEN]
    expected = hmac.new(key, DOMAIN + body, hashlib.sha256).digest()
    if not hmac.compare_digest(expected, decoded.digest):
        raise FlowRejection("bad_mac")


def _verify_scope(envelope: FlowEnvelope, context: AdmitContext) -> None:
    _id(context.workspace_id, allow_zero=False)
    _u64(context.engine_generation, minimum=1)
    if envelope.workspace_id != context.workspace_id:
        raise FlowRejection("foreign_workspace")
    if envelope.engine_generation != context.engine_generation:
        raise FlowRejection("stale_generation")


def _lookup_key(key_id: bytes, context: AdmitContext) -> bytes:
    if len(key_id) != KEY_ID_LEN or key_id == bytes(KEY_ID_LEN):
        raise FlowRejection("bad_key_id")
    found = None
    for candidate, secret in context.keys:
        if len(candidate) != KEY_ID_LEN or len(secret) != HMAC_KEY_LEN:
            raise FlowRejection("bad_key_id")
        if candidate == key_id:
            found = secret
    if found is None:
        raise FlowRejection("bad_key_id")
    return found


def _layout(envelope: FlowEnvelope, hmac_key: bytes) -> bytes:
    parts = [_HEADER.pack(
        MAGIC,
        VERSION,
        SOURCE_KIND,
        _byte(envelope.coverage),
        _byte(envelope.reasons),
        _fixed(envelope.workspace_id, ID_LEN),
        _fixed(envelope.endpoint_id, ID_LEN),
        _fixed(envelope.key_id, KEY_ID_LEN),
        _pack_u64(envelope.policy_revision),
        _pack_u64(envelope.engine_generation),
        _pack_u64(envelope.sequence),
        _pack_u32(envelope.interface_index),
        _byte(len(envelope.local_addresses)),
        _pack_u16(len(envelope.tuples)),
        _pack_u64(envelope.start_ms),
        _pack_u64(envelope.end_ms),
    )]
    if len(envelope.local_addresses) > MAX_LOCALS or len(envelope.tuples) > MAX_TUPLES:
        raise FlowRejection("oversized") if len(envelope.tuples) > MAX_TUPLES else FlowRejection("malformed")
    for addr in envelope.local_addresses:
        parts.append(_addr_bytes(addr))
    for item in envelope.tuples:
        parts.append(_tuple_bytes(item))
    content = b"".join(parts)
    total = 4 + len(content) + MAC_LEN
    if total > MAX_FRAME:
        raise FlowRejection("oversized")
    body = total.to_bytes(4, "big") + content
    digest = hmac.new(hmac_key, DOMAIN + body, hashlib.sha256).digest()
    return body + digest


def _read_addr(frame: bytes, offset: int) -> tuple[FlowAddr, int]:
    if offset >= len(frame):
        raise FlowRejection("malformed")
    family = frame[offset]
    size = _family_size(family)
    end = offset + 1 + size
    if end > len(frame) - MAC_LEN:
        raise FlowRejection("malformed")
    return FlowAddr(family, frame[offset + 1:end]), end


def _read_tuple(frame: bytes, offset: int) -> tuple[FlowTuple, int]:
    end = offset + _TUPLE_PREFIX.size
    if end > len(frame) - MAC_LEN:
        raise FlowRejection("malformed")
    src_family, dst_family, direction, protocol, src_port, dst_port, packets, observed, first, last = _TUPLE_PREFIX.unpack_from(
        frame, offset
    )
    src_size = _family_size(src_family)
    dst_size = _family_size(dst_family)
    addr_end = end + src_size + dst_size
    if addr_end > len(frame) - MAC_LEN:
        raise FlowRejection("malformed")
    source = FlowAddr(src_family, frame[end:end + src_size])
    destination = FlowAddr(dst_family, frame[end + src_size:addr_end])
    item = FlowTuple(
        source=source,
        source_port=src_port,
        destination=destination,
        destination_port=dst_port,
        protocol=protocol,
        direction=direction,
        packet_count=packets,
        observed_bytes=observed,
        first_ms=first,
        last_ms=last,
    )
    return item, addr_end


def _tuple_bytes(item: FlowTuple) -> bytes:
    prefix = _TUPLE_PREFIX.pack(
        _byte(item.source.family),
        _byte(item.destination.family),
        _byte(item.direction),
        _byte(item.protocol),
        _pack_u16(item.source_port),
        _pack_u16(item.destination_port),
        _pack_u64(item.packet_count),
        _pack_u64(item.observed_bytes),
        _pack_u64(item.first_ms),
        _pack_u64(item.last_ms),
    )
    return prefix + _raw_octets(item.source) + _raw_octets(item.destination)


def _addr_bytes(addr: FlowAddr) -> bytes:
    return bytes((_byte(addr.family),)) + _raw_octets(addr)


def _raw_octets(addr: FlowAddr) -> bytes:
    size = _family_size(addr.family)
    if len(addr.octets) != size:
        raise FlowRejection("malformed")
    return addr.octets


def _family_size(family: int) -> int:
    if family == 4:
        return 4
    if family == 6:
        return 16
    raise FlowRejection("malformed")


def _addr_shape(addr: FlowAddr) -> None:
    if not isinstance(addr, FlowAddr):
        raise FlowRejection("malformed")
    _family_size(addr.family)
    if len(addr.octets) != _family_size(addr.family):
        raise FlowRejection("malformed")


def _require_hmac_key(key_id: bytes, hmac_key: bytes) -> None:
    if len(key_id) != KEY_ID_LEN or key_id == bytes(KEY_ID_LEN) or len(hmac_key) != HMAC_KEY_LEN:
        raise FlowRejection("bad_key_id")


def _id(value: bytes, *, allow_zero: bool) -> None:
    if not isinstance(value, (bytes, bytearray)) or len(value) != ID_LEN:
        raise FlowRejection("malformed")
    if not allow_zero and bytes(value) == bytes(ID_LEN):
        raise FlowRejection("malformed")


def _fixed(value: bytes, size: int) -> bytes:
    if not isinstance(value, (bytes, bytearray)) or len(value) != size:
        raise FlowRejection("malformed")
    return bytes(value)


def _u64(value: int, *, minimum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum or value > _U64:
        raise FlowRejection("malformed")
    return value


def _byte(value: int) -> int:
    number = _u64(value, minimum=0)
    if number > 0xFF:
        raise FlowRejection("malformed")
    return number


def _pack_u16(value: int) -> int:
    number = _u64(value, minimum=0)
    if number > 0xFFFF:
        raise FlowRejection("malformed")
    return number


def _pack_u32(value: int) -> int:
    number = _u64(value, minimum=0)
    if number > 0xFFFFFFFF:
        raise FlowRejection("malformed")
    return number


def _pack_u64(value: int) -> int:
    return _u64(value, minimum=0)
