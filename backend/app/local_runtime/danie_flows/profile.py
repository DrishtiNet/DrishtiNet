"""
[INPUT]: Takes admitted danie-flow-v1 windows and an optional endpoint counter interval.
[OUTPUT]: Returns a masked feature profile and separate per-source totals.
[POS]: DN-F04 flow features. Diversity is withheld when coverage is not complete. Counter totals stay on their own source id.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

from dataclasses import dataclass

from .codec import (
    COVERAGE_COMPLETE,
    COVERAGE_PARTIAL,
    COVERAGE_UNAVAILABLE,
    DIRECTION_INBOUND,
    DIRECTION_OUTBOUND,
    DOMAIN,
    PROTO_TCP,
    PROTO_UDP,
    SOURCE_COUNTER,
    SOURCE_FLOW,
    DecodedFlow,
    FlowEnvelope,
    FlowRejection,
)

_U64 = (1 << 64) - 1

VOLUME_FEATURES = (
    "admitted_tuple_count",
    "admitted_packets",
    "admitted_observed_bytes",
)
DIVERSITY_FEATURES = (
    "unique_remote_endpoints",
    "new_remote_endpoints",
    "tcp_tuples",
    "udp_tuples",
    "inbound_tuples",
    "outbound_tuples",
    "distinct_remote_ports",
)
FEATURE_ORDER = VOLUME_FEATURES + DIVERSITY_FEATURES


def contract_preimage() -> bytes:
    """Frozen feature order bound to the envelope domain. Changing order changes the digest."""
    return DOMAIN + b"|".join(name.encode("ascii") for name in FEATURE_ORDER)


@dataclass(frozen=True, slots=True)
class FlowProfile:
    """Admitted-tuple features. Masked diversity values are None, not zero."""

    source_id: str
    contract: str
    status: str
    diversity_abstained: bool
    admitted_tuple_count: int | None
    admitted_packets: int | None
    admitted_observed_bytes: int | None
    unique_remote_endpoints: int | None
    new_remote_endpoints: int | None
    tcp_tuples: int | None
    udp_tuples: int | None
    inbound_tuples: int | None
    outbound_tuples: int | None
    distinct_remote_ports: int | None
    mask: tuple[bool, ...]


@dataclass(frozen=True, slots=True)
class CounterInterval:
    """Measured interface counters. These are not flow tuples."""

    source_id: str
    packet_count: int
    observed_bytes: int


@dataclass(frozen=True, slots=True)
class SourceRecord:
    """One source total. There is no combined field."""

    source_id: str
    packet_count: int | None
    observed_bytes: int | None


def profile_window(envelope: FlowEnvelope, prior_remotes: set[tuple[int, bytes]]) -> tuple[FlowProfile, set[tuple[int, bytes]]]:
    """Count admitted tuples only. Incomplete coverage abstains diversity and does not update the prior set."""
    if envelope.coverage == COVERAGE_UNAVAILABLE:
        return _masked("unavailable", diversity_abstained=True, volume=False), set(prior_remotes)
    if envelope.coverage not in (COVERAGE_COMPLETE, COVERAGE_PARTIAL):
        raise FlowRejection("invalid_coverage")
    remotes: set[tuple[int, bytes]] = set()
    ports: set[tuple[int, bytes, int]] = set()
    tcp = udp = inbound = outbound = 0
    packets = 0
    observed = 0
    local_set = {(addr.family, addr.octets) for addr in envelope.local_addresses}
    for item in envelope.tuples:
        packets = _add(packets, item.packet_count)
        observed = _add(observed, item.observed_bytes)
        src = (item.source.family, item.source.octets)
        dst = (item.destination.family, item.destination.octets)
        if src in local_set and dst not in local_set:
            remote, remote_port = dst, item.destination_port
        elif dst in local_set and src not in local_set:
            remote, remote_port = src, item.source_port
        else:
            raise FlowRejection("out_of_scope")
        remotes.add(remote)
        ports.add((remote[0], remote[1], remote_port))
        if item.protocol == PROTO_TCP:
            tcp += 1
        elif item.protocol == PROTO_UDP:
            udp += 1
        if item.direction == DIRECTION_INBOUND:
            inbound += 1
        elif item.direction == DIRECTION_OUTBOUND:
            outbound += 1
    volume = (
        len(envelope.tuples),
        packets,
        observed,
    )
    if envelope.coverage != COVERAGE_COMPLETE:
        return (
            FlowProfile(
                source_id=SOURCE_FLOW,
                contract="danie-flow-v1",
                status="abstain_diversity",
                diversity_abstained=True,
                admitted_tuple_count=volume[0],
                admitted_packets=volume[1],
                admitted_observed_bytes=volume[2],
                unique_remote_endpoints=None,
                new_remote_endpoints=None,
                tcp_tuples=None,
                udp_tuples=None,
                inbound_tuples=None,
                outbound_tuples=None,
                distinct_remote_ports=None,
                mask=(True, True, True, False, False, False, False, False, False, False),
            ),
            set(prior_remotes),
        )
    fresh = remotes - prior_remotes
    updated = set(prior_remotes) | remotes
    return (
        FlowProfile(
            source_id=SOURCE_FLOW,
            contract="danie-flow-v1",
            status="complete",
            diversity_abstained=False,
            admitted_tuple_count=volume[0],
            admitted_packets=volume[1],
            admitted_observed_bytes=volume[2],
            unique_remote_endpoints=len(remotes),
            new_remote_endpoints=len(fresh),
            tcp_tuples=tcp,
            udp_tuples=udp,
            inbound_tuples=inbound,
            outbound_tuples=outbound,
            distinct_remote_ports=len(ports),
            mask=tuple(True for _ in FEATURE_ORDER),
        ),
        updated,
    )


def replay(windows: list[DecodedFlow]) -> list[FlowProfile]:
    """Replay committed windows in endpoint and sequence order. Identical windows are not applied twice."""
    priors: dict[bytes, set[tuple[int, bytes]]] = {}
    seen: dict[tuple[bytes, int], bytes] = {}
    profiles: list[FlowProfile] = []
    ordered = sorted(windows, key=lambda item: (item.envelope.endpoint_id, item.envelope.sequence, item.envelope.start_ms, item.digest))
    for item in ordered:
        identity = (item.envelope.endpoint_id, item.envelope.sequence)
        previous = seen.get(identity)
        if previous is not None:
            if previous != item.digest:
                raise FlowRejection("conflict")
            continue
        seen[identity] = item.digest
        prior = priors.get(item.envelope.endpoint_id, set())
        profile, prior = profile_window(item.envelope, prior)
        priors[item.envelope.endpoint_id] = prior
        profiles.append(profile)
    return profiles


def isolate_sources(counter: CounterInterval, flow: FlowProfile) -> tuple[SourceRecord, SourceRecord]:
    """Keep counter and flow totals on separate source ids. This function does not add them."""
    if counter.source_id != SOURCE_COUNTER or flow.source_id != SOURCE_FLOW:
        raise FlowRejection("malformed")
    if isinstance(counter.packet_count, bool) or isinstance(counter.observed_bytes, bool):
        raise FlowRejection("malformed")
    if counter.packet_count < 0 or counter.observed_bytes < 0 or counter.packet_count > _U64 or counter.observed_bytes > _U64:
        raise FlowRejection("malformed")
    return (
        SourceRecord(SOURCE_COUNTER, counter.packet_count, counter.observed_bytes),
        SourceRecord(SOURCE_FLOW, flow.admitted_packets, flow.admitted_observed_bytes),
    )


def _masked(status: str, *, diversity_abstained: bool, volume: bool) -> FlowProfile:
    present = volume
    return FlowProfile(
        source_id=SOURCE_FLOW,
        contract="danie-flow-v1",
        status=status,
        diversity_abstained=diversity_abstained,
        admitted_tuple_count=0 if present else None,
        admitted_packets=0 if present else None,
        admitted_observed_bytes=0 if present else None,
        unique_remote_endpoints=None,
        new_remote_endpoints=None,
        tcp_tuples=None,
        udp_tuples=None,
        inbound_tuples=None,
        outbound_tuples=None,
        distinct_remote_ports=None,
        mask=tuple(present for _ in VOLUME_FEATURES) + tuple(False for _ in DIVERSITY_FEATURES),
    )


def _add(left: int, right: int) -> int:
    total = left + right
    if total > _U64:
        raise FlowRejection("malformed")
    return total
