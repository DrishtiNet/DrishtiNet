"""
[INPUT]: Takes consented scope and fixture frames that contain header metadata only.
[OUTPUT]: Emits one signed danie-flow-v1 window, or counter-only / unavailable / retired with no tuples.
[POS]: Pure stand-in for the endpoint source. It does not open a capture device or install BPF.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

from dataclasses import dataclass

from .codec import (
    COVERAGE_COMPLETE,
    COVERAGE_PARTIAL,
    DIRECTION_INBOUND,
    DIRECTION_OUTBOUND,
    ETHER_IPV4,
    ETHER_IPV6,
    MAX_TUPLES,
    PROTO_TCP,
    PROTO_UDP,
    REASON_COUNTER_OVERFLOW,
    REASON_KERNEL_LOSS,
    REASON_TRUNCATED,
    REASON_TUPLE_OVERFLOW,
    REASON_UNSUPPORTED,
    AdmitContext,
    FlowAddr,
    FlowEnvelope,
    FlowRejection,
    FlowTuple,
    decode,
    encode,
    is_unicast,
)

BPF_QUALIFICATION = "BLOCKED"
_U64 = (1 << 64) - 1


def bpf_qualification() -> str:
    """DN-F05 native BPF qualification is BLOCKED.

    Fixture results are not kernel-filter qualification. This module never
    returns filter bytecode and never widens capture when flow permission is absent.
    """
    return BPF_QUALIFICATION


@dataclass(frozen=True, slots=True)
class FixtureFrame:
    """One synthetic link frame. Addresses are ignored unless the EtherType is IPv4 or IPv6 and headers are complete."""

    timestamp_ms: int
    ether_type: int
    truncated: bool
    headers_complete: bool
    source: FlowAddr | None
    source_port: int
    destination: FlowAddr | None
    destination_port: int
    protocol: int
    observed_bytes: int


@dataclass(frozen=True, slots=True)
class SourceResult:
    """The only capture modes are none and narrow metadata."""

    state: str
    capture_mode: str
    bpf_qualification: str
    frame: bytes | None
    envelope: FlowEnvelope | None
    frames_examined: int
    ignored_unsupported: int
    ignored_out_of_scope: int
    dropped_for_cap: int


class FlowSourceAdapter:
    """Aggregate fixture frames for one consented interface. Retirement and a false permission flag emit nothing."""

    def __init__(
        self,
        *,
        native_flow_permission: bool,
        counter_permission: bool,
        workspace_id: bytes,
        endpoint_id: bytes,
        key_id: bytes,
        hmac_key: bytes,
        policy_revision: int,
        engine_generation: int,
        sequence: int,
        interface_index: int,
        local_addresses: tuple[FlowAddr, ...],
        start_ms: int,
        end_ms: int,
    ) -> None:
        self._permission = native_flow_permission
        self._counter_permission = counter_permission
        self._retired = False
        self._workspace_id = workspace_id
        self._endpoint_id = endpoint_id
        self._key_id = key_id
        self._hmac_key = hmac_key
        self._policy_revision = policy_revision
        self._generation = engine_generation
        self._sequence = sequence
        self._interface_index = interface_index
        self._locals = local_addresses
        self._start_ms = start_ms
        self._end_ms = end_ms

    def retire(self) -> None:
        """Stop emission. Later ingest calls do not read frames."""
        self._retired = True

    def ingest(self, frames: tuple[FixtureFrame, ...], *, source_drops: bool = False) -> SourceResult:
        """Admit directional metadata, or return a non-emitting state."""
        if self._retired:
            return _idle("retired")
        if not self._permission:
            return _idle("counter_only" if self._counter_permission else "unavailable")
        reasons = REASON_KERNEL_LOSS if source_drops else 0
        ignored_unsupported = 0
        ignored_out_of_scope = 0
        dropped_for_cap = 0
        order: list[tuple] = []
        aggregated: dict[tuple, FlowTuple] = {}
        local_set = {(addr.family, addr.octets) for addr in self._locals}
        for frame in frames:
            if isinstance(frame.timestamp_ms, bool) or not isinstance(frame.timestamp_ms, int):
                raise FlowRejection("malformed")
            if frame.timestamp_ms < self._start_ms or frame.timestamp_ms >= self._end_ms:
                continue
            if frame.truncated and not frame.headers_complete:
                reasons |= REASON_TRUNCATED
                continue
            if frame.ether_type not in (ETHER_IPV4, ETHER_IPV6) or not frame.headers_complete:
                reasons |= REASON_UNSUPPORTED
                ignored_unsupported += 1
                continue
            if frame.truncated:
                reasons |= REASON_TRUNCATED
            decision = _admit_frame(frame, local_set)
            if isinstance(decision, _Skip):
                if decision.kind == "unsupported":
                    reasons |= REASON_UNSUPPORTED
                    ignored_unsupported += 1
                else:
                    ignored_out_of_scope += 1
                continue
            key, draft = decision
            current = aggregated.get(key)
            if current is None:
                if len(order) == MAX_TUPLES:
                    reasons |= REASON_TUPLE_OVERFLOW
                    dropped_for_cap += 1
                    continue
                order.append(key)
                aggregated[key] = draft
                continue
            packet_count = current.packet_count + 1
            observed = current.observed_bytes + draft.observed_bytes
            if packet_count > _U64 or observed > _U64:
                reasons |= REASON_COUNTER_OVERFLOW
                continue
            aggregated[key] = FlowTuple(
                source=current.source,
                source_port=current.source_port,
                destination=current.destination,
                destination_port=current.destination_port,
                protocol=current.protocol,
                direction=current.direction,
                packet_count=packet_count,
                observed_bytes=observed,
                first_ms=min(current.first_ms, draft.first_ms),
                last_ms=max(current.last_ms, draft.last_ms),
            )
        coverage = COVERAGE_COMPLETE if reasons == 0 else COVERAGE_PARTIAL
        envelope = FlowEnvelope(
            workspace_id=self._workspace_id,
            endpoint_id=self._endpoint_id,
            key_id=self._key_id,
            policy_revision=self._policy_revision,
            engine_generation=self._generation,
            sequence=self._sequence,
            interface_index=self._interface_index,
            local_addresses=self._locals,
            start_ms=self._start_ms,
            end_ms=self._end_ms,
            coverage=coverage,
            reasons=reasons,
            tuples=tuple(aggregated[key] for key in order),
        )
        signed = encode(envelope, self._hmac_key)
        decoded = decode(
            signed,
            AdmitContext(
                workspace_id=self._workspace_id,
                engine_generation=self._generation,
                keys=((self._key_id, self._hmac_key),),
            ),
        )
        return SourceResult(
            state="emitted",
            capture_mode="narrow_metadata",
            bpf_qualification=BPF_QUALIFICATION,
            frame=signed,
            envelope=decoded.envelope,
            frames_examined=len(frames),
            ignored_unsupported=ignored_unsupported,
            ignored_out_of_scope=ignored_out_of_scope,
            dropped_for_cap=dropped_for_cap,
        )


def _idle(state: str) -> SourceResult:
    return SourceResult(
        state=state,
        capture_mode="none",
        bpf_qualification=BPF_QUALIFICATION,
        frame=None,
        envelope=None,
        frames_examined=0,
        ignored_unsupported=0,
        ignored_out_of_scope=0,
        dropped_for_cap=0,
    )


class _Skip:
    """A frame that must not become a tuple."""

    def __init__(self, kind: str) -> None:
        self.kind = kind


def _admit_frame(frame: FixtureFrame, local_set: set[tuple[int, bytes]]) -> tuple[tuple, FlowTuple] | _Skip:
    """Return one tuple, or a skip. A family mismatch is not rewritten into the other family."""
    if frame.source is None or frame.destination is None or frame.protocol not in (PROTO_TCP, PROTO_UDP):
        return _Skip("unsupported")
    if isinstance(frame.observed_bytes, bool) or not isinstance(frame.observed_bytes, int):
        return _Skip("unsupported")
    if frame.observed_bytes < 1 or frame.observed_bytes > _U64:
        return _Skip("unsupported")
    if frame.source.family != frame.destination.family:
        return _Skip("unsupported")
    expected_family = 4 if frame.ether_type == ETHER_IPV4 else 6
    if frame.source.family != expected_family:
        return _Skip("unsupported")
    if not is_unicast(frame.source) or not is_unicast(frame.destination):
        return _Skip("out_of_scope")
    src = (frame.source.family, frame.source.octets)
    dst = (frame.destination.family, frame.destination.octets)
    src_local = src in local_set
    dst_local = dst in local_set
    if src_local == dst_local:
        return _Skip("out_of_scope")
    direction = DIRECTION_OUTBOUND if src_local else DIRECTION_INBOUND
    item = FlowTuple(
        source=frame.source,
        source_port=frame.source_port,
        destination=frame.destination,
        destination_port=frame.destination_port,
        protocol=frame.protocol,
        direction=direction,
        packet_count=1,
        observed_bytes=frame.observed_bytes,
        first_ms=frame.timestamp_ms,
        last_ms=frame.timestamp_ms,
    )
    return (
        (
            item.source.family,
            item.source.octets,
            item.source_port,
            item.destination.family,
            item.destination.octets,
            item.destination_port,
            item.protocol,
            item.direction,
        ),
        item,
    )
