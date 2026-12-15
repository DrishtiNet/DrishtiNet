//! [INPUT]: Takes scoped directional TCP/UDP metadata and a 32-byte HMAC key.
//! [OUTPUT]: Length-prefixed danie-flow-v1 frames. No payload field is defined.
//! [POS]: Cross-language admission codec shared with backend/app/local_runtime/danie_flows.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use crate::sha256::{hmac_sha256, sha256};

pub const CONTRACT: &str = "danie-flow-v1";
pub const DOMAIN: &[u8] = b"danie-flow-v1\x00";
pub const SOURCE_FLOW: &str = "endpoint_flow_v1";
pub const SOURCE_COUNTER: &str = "endpoint_counter_v1";
pub const MAX_FRAME: usize = 65536;
pub const MAX_TUPLES: usize = 256;
pub const MAX_LOCALS: usize = 64;
pub const MAX_WINDOW_MS: u64 = 60_000;
pub const SAMPLE_INTERVAL_MS: u64 = 5_000;
pub const MAC_LEN: usize = 32;

pub const COVERAGE_UNAVAILABLE: u8 = 0;
pub const COVERAGE_COMPLETE: u8 = 1;
pub const COVERAGE_PARTIAL: u8 = 2;

pub const REASON_KERNEL_LOSS: u8 = 0x01;
pub const REASON_TRUNCATED: u8 = 0x02;
pub const REASON_UNSUPPORTED: u8 = 0x04;
pub const REASON_TUPLE_OVERFLOW: u8 = 0x08;
pub const REASON_QUEUE_OVERFLOW: u8 = 0x10;
pub const REASON_CLOCK_GAP: u8 = 0x20;
pub const REASON_SOURCE_UNCONFIRMED: u8 = 0x40;
pub const REASON_COUNTER_OVERFLOW: u8 = 0x80;

pub const DIRECTION_INBOUND: u8 = 1;
pub const DIRECTION_OUTBOUND: u8 = 2;
pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;
pub const ETHER_IPV4: u16 = 0x0800;
pub const ETHER_IPV6: u16 = 0x86dd;

const MAGIC: &[u8] = b"DNFL";
const VERSION: u8 = 1;
const SOURCE_KIND: u8 = 1;
const FIXED_HEADER: usize = 107;

pub const TUPLE_FIELDS: &[&str] = &[
    "source",
    "source_port",
    "destination",
    "destination_port",
    "protocol",
    "direction",
    "packet_count",
    "observed_bytes",
    "first_ms",
    "last_ms",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlowError {
    Malformed,
    Oversized,
    DuplicateTuple,
    StaleGeneration,
    InvalidCoverage,
    AddressFamilyMismatch,
    ForeignWorkspace,
    BadTimeOrder,
    BadKeyId,
    BadMac,
    OutOfScope,
    Conflict,
    QueueOverflow,
    Revoked,
    UnknownReceipt,
}

impl FlowError {
    pub fn code(self) -> &'static str {
        match self {
            Self::Malformed => "malformed",
            Self::Oversized => "oversized",
            Self::DuplicateTuple => "duplicate_tuple",
            Self::StaleGeneration => "stale_generation",
            Self::InvalidCoverage => "invalid_coverage",
            Self::AddressFamilyMismatch => "address_family_mismatch",
            Self::ForeignWorkspace => "foreign_workspace",
            Self::BadTimeOrder => "bad_time_order",
            Self::BadKeyId => "bad_key_id",
            Self::BadMac => "bad_mac",
            Self::OutOfScope => "out_of_scope",
            Self::Conflict => "conflict",
            Self::QueueOverflow => "queue_overflow",
            Self::Revoked => "revoked",
            Self::UnknownReceipt => "unknown_receipt",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Addr {
    V4([u8; 4]),
    V6([u8; 16]),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FlowTuple {
    pub source: Addr,
    pub source_port: u16,
    pub destination: Addr,
    pub destination_port: u16,
    pub protocol: u8,
    pub direction: u8,
    pub packet_count: u64,
    pub observed_bytes: u64,
    pub first_ms: u64,
    pub last_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlowEnvelope {
    pub workspace_id: [u8; 16],
    pub endpoint_id: [u8; 16],
    pub key_id: [u8; 16],
    pub policy_revision: u64,
    pub engine_generation: u64,
    pub sequence: u64,
    pub interface_index: u32,
    pub local_addresses: Vec<Addr>,
    pub start_ms: u64,
    pub end_ms: u64,
    pub coverage: u8,
    pub reasons: u8,
    pub tuples: Vec<FlowTuple>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedFlow {
    pub envelope: FlowEnvelope,
    pub digest: [u8; 32],
    pub frame_sha256: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmitContext {
    pub workspace_id: [u8; 16],
    pub engine_generation: u64,
    pub keys: Vec<([u8; 16], [u8; 32])>,
}

pub fn encode(envelope: &FlowEnvelope, hmac_key: &[u8; 32]) -> Result<Vec<u8>, FlowError> {
    let normalized = normalize(envelope);
    validate_intrinsic(&normalized)?;
    layout(&normalized, hmac_key)
}

pub fn layout_frame(envelope: &FlowEnvelope, hmac_key: &[u8; 32]) -> Result<Vec<u8>, FlowError> {
    layout(envelope, hmac_key)
}

pub fn decode(frame: &[u8], context: &AdmitContext) -> Result<DecodedFlow, FlowError> {
    let decoded = parse_frame(frame)?;
    validate_intrinsic(&decoded.envelope)?;
    verify_mac(frame, &decoded, context)?;
    verify_scope(&decoded.envelope, context)?;
    Ok(decoded)
}

pub fn parse_frame(frame: &[u8]) -> Result<DecodedFlow, FlowError> {
    if frame.len() > MAX_FRAME {
        return Err(FlowError::Oversized);
    }
    if frame.len() < FIXED_HEADER + MAC_LEN {
        return Err(FlowError::Malformed);
    }
    let total = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
    if total > MAX_FRAME {
        return Err(FlowError::Oversized);
    }
    if total != frame.len() {
        return Err(FlowError::Malformed);
    }
    let mut cur = Cur { buf: frame, i: 4 };
    let magic = cur.take(4)?;
    if magic != MAGIC {
        return Err(FlowError::Malformed);
    }
    let version = cur.u8()?;
    let source_kind = cur.u8()?;
    if version != VERSION || source_kind != SOURCE_KIND {
        return Err(FlowError::Malformed);
    }
    let coverage = cur.u8()?;
    let reasons = cur.u8()?;
    let workspace_id = cur.arr16()?;
    let endpoint_id = cur.arr16()?;
    let key_id = cur.arr16()?;
    let policy_revision = cur.u64()?;
    let engine_generation = cur.u64()?;
    let sequence = cur.u64()?;
    let interface_index = cur.u32()?;
    let local_count = cur.u8()? as usize;
    let tuple_count = cur.u16()? as usize;
    if tuple_count > MAX_TUPLES {
        return Err(FlowError::Oversized);
    }
    if !(1..=MAX_LOCALS).contains(&local_count) {
        return Err(FlowError::Malformed);
    }
    let start_ms = cur.u64()?;
    let end_ms = cur.u64()?;
    let mac_at = frame.len() - MAC_LEN;
    let mut local_addresses = Vec::with_capacity(local_count);
    for _ in 0..local_count {
        local_addresses.push(read_addr(&mut cur, mac_at)?);
    }
    let mut tuples = Vec::with_capacity(tuple_count);
    for _ in 0..tuple_count {
        tuples.push(read_tuple(&mut cur, mac_at)?);
    }
    if cur.i != mac_at {
        return Err(FlowError::Malformed);
    }
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&frame[mac_at..]);
    Ok(DecodedFlow {
        envelope: FlowEnvelope {
            workspace_id,
            endpoint_id,
            key_id,
            policy_revision,
            engine_generation,
            sequence,
            interface_index,
            local_addresses,
            start_ms,
            end_ms,
            coverage,
            reasons,
            tuples,
        },
        digest,
        frame_sha256: sha256(frame),
    })
}

pub fn frame_sha256(frame: &[u8]) -> [u8; 32] {
    sha256(frame)
}

pub fn is_unicast(addr: &Addr) -> bool {
    match addr {
        Addr::V4(octets) => octets[0] != 127 && (1..224).contains(&octets[0]),
        Addr::V6(octets) => {
            let ip = std::net::Ipv6Addr::from(*octets);
            !ip.is_unspecified()
                && !ip.is_multicast()
                && !ip.is_loopback()
                && ip.to_ipv4_mapped().is_none()
        }
    }
}

fn normalize(envelope: &FlowEnvelope) -> FlowEnvelope {
    let mut local_addresses = envelope.local_addresses.clone();
    local_addresses.sort_by_key(addr_sort_key);
    let mut tuples = envelope.tuples.clone();
    tuples.sort_by_key(flow_key);
    FlowEnvelope {
        local_addresses,
        tuples,
        ..envelope.clone()
    }
}

fn validate_intrinsic(envelope: &FlowEnvelope) -> Result<(), FlowError> {
    if envelope.workspace_id == [0; 16] || envelope.endpoint_id == [0; 16] {
        return Err(FlowError::Malformed);
    }
    if envelope.key_id == [0; 16] {
        return Err(FlowError::BadKeyId);
    }
    if envelope.policy_revision == 0
        || envelope.engine_generation == 0
        || envelope.interface_index == 0
    {
        return Err(FlowError::Malformed);
    }
    match envelope.coverage {
        COVERAGE_UNAVAILABLE => {
            if envelope.reasons != 0 || !envelope.tuples.is_empty() {
                return Err(FlowError::InvalidCoverage);
            }
        }
        COVERAGE_COMPLETE => {
            if envelope.reasons != 0 {
                return Err(FlowError::InvalidCoverage);
            }
        }
        COVERAGE_PARTIAL => {
            if envelope.reasons == 0 {
                return Err(FlowError::InvalidCoverage);
            }
        }
        _ => return Err(FlowError::InvalidCoverage),
    }
    let Some(duration) = envelope.end_ms.checked_sub(envelope.start_ms) else {
        return Err(FlowError::BadTimeOrder);
    };
    if duration == 0 || duration > MAX_WINDOW_MS {
        return Err(FlowError::BadTimeOrder);
    }
    if envelope.local_addresses.is_empty() || envelope.local_addresses.len() > MAX_LOCALS {
        return Err(FlowError::Malformed);
    }
    if envelope.tuples.len() > MAX_TUPLES {
        return Err(FlowError::Oversized);
    }
    let mut local_keys = Vec::with_capacity(envelope.local_addresses.len());
    for addr in &envelope.local_addresses {
        if !is_unicast(addr) {
            return Err(FlowError::OutOfScope);
        }
        local_keys.push(addr_sort_key(addr));
    }
    for pair in local_keys.windows(2) {
        if pair[0] >= pair[1] {
            return Err(FlowError::Malformed);
        }
    }
    let local_set = local_keys;
    let mut seen = Vec::with_capacity(envelope.tuples.len());
    for item in &envelope.tuples {
        validate_tuple(item, &local_set, envelope.start_ms, envelope.end_ms)?;
        seen.push(flow_key(item));
    }
    for pair in seen.windows(2) {
        if pair[0] == pair[1] {
            return Err(FlowError::DuplicateTuple);
        }
        if pair[0] > pair[1] {
            return Err(FlowError::Malformed);
        }
    }
    Ok(())
}

fn validate_tuple(
    item: &FlowTuple,
    local_set: &[(u8, [u8; 16])],
    start: u64,
    end: u64,
) -> Result<(), FlowError> {
    if family_of(&item.source) != family_of(&item.destination) {
        return Err(FlowError::AddressFamilyMismatch);
    }
    if !matches!(item.protocol, PROTO_TCP | PROTO_UDP)
        || !matches!(item.direction, DIRECTION_INBOUND | DIRECTION_OUTBOUND)
    {
        return Err(FlowError::Malformed);
    }
    if item.packet_count == 0 || item.observed_bytes == 0 {
        return Err(FlowError::Malformed);
    }
    if item.first_ms > item.last_ms || item.first_ms < start || item.last_ms >= end {
        return Err(FlowError::BadTimeOrder);
    }
    if !is_unicast(&item.source) || !is_unicast(&item.destination) {
        return Err(FlowError::OutOfScope);
    }
    let src_local = local_set.contains(&addr_sort_key(&item.source));
    let dst_local = local_set.contains(&addr_sort_key(&item.destination));
    if src_local == dst_local {
        return Err(FlowError::OutOfScope);
    }
    let expected = if src_local {
        DIRECTION_OUTBOUND
    } else {
        DIRECTION_INBOUND
    };
    if item.direction != expected {
        return Err(FlowError::OutOfScope);
    }
    Ok(())
}

fn verify_mac(frame: &[u8], decoded: &DecodedFlow, context: &AdmitContext) -> Result<(), FlowError> {
    let key = lookup_key(&decoded.envelope.key_id, context)?;
    let expected = sign(&key, &frame[..frame.len() - MAC_LEN]);
    if !mac_eq(&expected, &decoded.digest) {
        return Err(FlowError::BadMac);
    }
    Ok(())
}

fn verify_scope(envelope: &FlowEnvelope, context: &AdmitContext) -> Result<(), FlowError> {
    if context.workspace_id == [0; 16] || context.engine_generation == 0 {
        return Err(FlowError::Malformed);
    }
    if envelope.workspace_id != context.workspace_id {
        return Err(FlowError::ForeignWorkspace);
    }
    if envelope.engine_generation != context.engine_generation {
        return Err(FlowError::StaleGeneration);
    }
    Ok(())
}

fn lookup_key(key_id: &[u8; 16], context: &AdmitContext) -> Result<[u8; 32], FlowError> {
    if *key_id == [0; 16] {
        return Err(FlowError::BadKeyId);
    }
    let mut found = None;
    for (candidate, secret) in &context.keys {
        if *candidate == [0; 16] {
            return Err(FlowError::BadKeyId);
        }
        if candidate == key_id {
            found = Some(*secret);
        }
    }
    found.ok_or(FlowError::BadKeyId)
}

fn layout(envelope: &FlowEnvelope, hmac_key: &[u8; 32]) -> Result<Vec<u8>, FlowError> {
    if envelope.local_addresses.len() > MAX_LOCALS {
        return Err(FlowError::Malformed);
    }
    if envelope.tuples.len() > MAX_TUPLES {
        return Err(FlowError::Oversized);
    }
    let mut content = Vec::new();
    content.extend_from_slice(MAGIC);
    content.push(VERSION);
    content.push(SOURCE_KIND);
    content.push(envelope.coverage);
    content.push(envelope.reasons);
    content.extend_from_slice(&envelope.workspace_id);
    content.extend_from_slice(&envelope.endpoint_id);
    content.extend_from_slice(&envelope.key_id);
    content.extend_from_slice(&envelope.policy_revision.to_be_bytes());
    content.extend_from_slice(&envelope.engine_generation.to_be_bytes());
    content.extend_from_slice(&envelope.sequence.to_be_bytes());
    content.extend_from_slice(&envelope.interface_index.to_be_bytes());
    let local_count = u8::try_from(envelope.local_addresses.len()).map_err(|_| FlowError::Malformed)?;
    let tuple_count = u16::try_from(envelope.tuples.len()).map_err(|_| FlowError::Oversized)?;
    content.push(local_count);
    content.extend_from_slice(&tuple_count.to_be_bytes());
    content.extend_from_slice(&envelope.start_ms.to_be_bytes());
    content.extend_from_slice(&envelope.end_ms.to_be_bytes());
    for addr in &envelope.local_addresses {
        write_addr(&mut content, addr);
    }
    for item in &envelope.tuples {
        write_tuple(&mut content, item);
    }
    let total = 4 + content.len() + MAC_LEN;
    if total > MAX_FRAME {
        return Err(FlowError::Oversized);
    }
    let mut body = Vec::with_capacity(total);
    body.extend_from_slice(&(total as u32).to_be_bytes());
    body.extend_from_slice(&content);
    let mac = sign(hmac_key, &body);
    body.extend_from_slice(&mac);
    Ok(body)
}

fn sign(key: &[u8; 32], body: &[u8]) -> [u8; 32] {
    let mut message = Vec::with_capacity(DOMAIN.len() + body.len());
    message.extend_from_slice(DOMAIN);
    message.extend_from_slice(body);
    hmac_sha256(key, &message)
}

fn write_addr(out: &mut Vec<u8>, addr: &Addr) {
    match addr {
        Addr::V4(octets) => {
            out.push(4);
            out.extend_from_slice(octets);
        }
        Addr::V6(octets) => {
            out.push(6);
            out.extend_from_slice(octets);
        }
    }
}

fn write_tuple(out: &mut Vec<u8>, item: &FlowTuple) {
    out.push(family_of(&item.source));
    out.push(family_of(&item.destination));
    out.push(item.direction);
    out.push(item.protocol);
    out.extend_from_slice(&item.source_port.to_be_bytes());
    out.extend_from_slice(&item.destination_port.to_be_bytes());
    out.extend_from_slice(&item.packet_count.to_be_bytes());
    out.extend_from_slice(&item.observed_bytes.to_be_bytes());
    out.extend_from_slice(&item.first_ms.to_be_bytes());
    out.extend_from_slice(&item.last_ms.to_be_bytes());
    out.extend_from_slice(raw_octets(&item.source));
    out.extend_from_slice(raw_octets(&item.destination));
}

fn read_addr(cur: &mut Cur<'_>, mac_at: usize) -> Result<Addr, FlowError> {
    if cur.i >= mac_at {
        return Err(FlowError::Malformed);
    }
    let family = cur.u8()?;
    let size = match family {
        4 => 4,
        6 => 16,
        _ => return Err(FlowError::Malformed),
    };
    if cur.i + size > mac_at {
        return Err(FlowError::Malformed);
    }
    let raw = cur.take(size)?;
    if family == 4 {
        let mut octets = [0u8; 4];
        octets.copy_from_slice(raw);
        Ok(Addr::V4(octets))
    } else {
        let mut octets = [0u8; 16];
        octets.copy_from_slice(raw);
        Ok(Addr::V6(octets))
    }
}

fn read_tuple(cur: &mut Cur<'_>, mac_at: usize) -> Result<FlowTuple, FlowError> {
    if cur.i + 40 > mac_at {
        return Err(FlowError::Malformed);
    }
    let src_family = cur.u8()?;
    let dst_family = cur.u8()?;
    let direction = cur.u8()?;
    let protocol = cur.u8()?;
    let source_port = cur.u16()?;
    let destination_port = cur.u16()?;
    let packet_count = cur.u64()?;
    let observed_bytes = cur.u64()?;
    let first_ms = cur.u64()?;
    let last_ms = cur.u64()?;
    let source = read_family_octets(cur, mac_at, src_family)?;
    let destination = read_family_octets(cur, mac_at, dst_family)?;
    Ok(FlowTuple {
        source,
        source_port,
        destination,
        destination_port,
        protocol,
        direction,
        packet_count,
        observed_bytes,
        first_ms,
        last_ms,
    })
}

fn read_family_octets(cur: &mut Cur<'_>, mac_at: usize, family: u8) -> Result<Addr, FlowError> {
    let size = match family {
        4 => 4,
        6 => 16,
        _ => return Err(FlowError::Malformed),
    };
    if cur.i + size > mac_at {
        return Err(FlowError::Malformed);
    }
    let raw = cur.take(size)?;
    if family == 4 {
        let mut octets = [0u8; 4];
        octets.copy_from_slice(raw);
        Ok(Addr::V4(octets))
    } else {
        let mut octets = [0u8; 16];
        octets.copy_from_slice(raw);
        Ok(Addr::V6(octets))
    }
}

fn family_of(addr: &Addr) -> u8 {
    match addr {
        Addr::V4(_) => 4,
        Addr::V6(_) => 6,
    }
}

fn raw_octets(addr: &Addr) -> &[u8] {
    match addr {
        Addr::V4(octets) => octets,
        Addr::V6(octets) => octets,
    }
}

fn addr_sort_key(addr: &Addr) -> (u8, [u8; 16]) {
    match addr {
        Addr::V4(octets) => {
            let mut wide = [0u8; 16];
            wide[..4].copy_from_slice(octets);
            (4, wide)
        }
        Addr::V6(octets) => (6, *octets),
    }
}

fn flow_key(item: &FlowTuple) -> (u8, [u8; 16], u16, u8, [u8; 16], u16, u8, u8) {
    let (src_family, src) = addr_sort_key(&item.source);
    let (dst_family, dst) = addr_sort_key(&item.destination);
    (
        src_family,
        src,
        item.source_port,
        dst_family,
        dst,
        item.destination_port,
        item.protocol,
        item.direction,
    )
}

fn mac_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (lhs, rhs) in left.iter().zip(right.iter()) {
        diff |= lhs ^ rhs;
    }
    diff == 0
}

struct Cur<'a> {
    buf: &'a [u8],
    i: usize,
}

impl<'a> Cur<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], FlowError> {
        let end = self.i.checked_add(len).ok_or(FlowError::Malformed)?;
        if end > self.buf.len() {
            return Err(FlowError::Malformed);
        }
        let slice = &self.buf[self.i..end];
        self.i = end;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8, FlowError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, FlowError> {
        let bytes = self.take(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn u32(&mut self) -> Result<u32, FlowError> {
        let bytes = self.take(4)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn u64(&mut self) -> Result<u64, FlowError> {
        let bytes = self.take(8)?;
        let mut wide = [0u8; 8];
        wide.copy_from_slice(bytes);
        Ok(u64::from_be_bytes(wide))
    }

    fn arr16(&mut self) -> Result<[u8; 16], FlowError> {
        let bytes = self.take(16)?;
        let mut wide = [0u8; 16];
        wide.copy_from_slice(bytes);
        Ok(wide)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOLDEN: &str = "000000c0444e464c0101010010000000000040008000000000000001100000000000400080000000000000020c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0000000000000001000000000000000200000000000000010000000701000100000000000003e8000000000000177004c000020104040206cf0801bb0000000000000001000000000000008000000000000005dc00000000000005dcc0000201c633640114991705911208676599397c4a04254c31f2e9fa45a268467da66acf88f099ce";

    #[test]
    fn golden_tuple_matches_python_vector() {
        let (envelope, key, context) = golden_input();
        let frame = encode(&envelope, &key).unwrap();
        assert_eq!(hex(&frame), GOLDEN);
        assert!(!TUPLE_FIELDS.iter().any(|field| field.contains("payload")));
        let decoded = decode(&frame, &context).unwrap();
        let tuple = &decoded.envelope.tuples[0];
        assert_eq!(
            (
                tuple.direction,
                tuple.protocol,
                tuple.destination_port,
                tuple.packet_count,
                tuple.observed_bytes,
            ),
            (DIRECTION_OUTBOUND, PROTO_TCP, 443, 1, 128)
        );
        assert_eq!(decoded.envelope.coverage, COVERAGE_COMPLETE);
    }

    #[test]
    fn rejects_malformed_oversized_duplicate_and_scope_failures() {
        let (envelope, key, context) = golden_input();
        let frame = encode(&envelope, &key).unwrap();
        assert_eq!(decode(b"", &context).unwrap_err().code(), "malformed");
        assert_eq!(decode(b"DNFL", &context).unwrap_err().code(), "malformed");
        let mut extra = frame.clone();
        extra.push(0);
        assert_eq!(decode(&extra, &context).unwrap_err().code(), "malformed");
        let mut version = frame.clone();
        version[8] = 2;
        assert_eq!(decode(&version, &context).unwrap_err().code(), "malformed");

        let mut huge = vec![0u8; MAX_FRAME + 1];
        assert_eq!(decode(&huge, &context).unwrap_err().code(), "oversized");
        let mut too_many = frame.clone();
        too_many[89] = 0x01;
        too_many[90] = 0x01;
        assert_eq!(decode(&too_many, &context).unwrap_err().code(), "oversized");

        let mut duplicated = envelope.clone();
        duplicated.tuples.push(duplicated.tuples[0]);
        assert_eq!(encode(&duplicated, &key).unwrap_err().code(), "duplicate_tuple");
        let signed = layout_frame(&duplicated, &key).unwrap();
        assert_eq!(decode(&signed, &context).unwrap_err().code(), "duplicate_tuple");

        let mut stale = context.clone();
        stale.engine_generation = 9;
        assert_eq!(decode(&frame, &stale).unwrap_err().code(), "stale_generation");

        let mut coverage = envelope.clone();
        coverage.coverage = 9;
        let signed = layout_frame(&coverage, &key).unwrap();
        assert_eq!(decode(&signed, &context).unwrap_err().code(), "invalid_coverage");
        coverage.coverage = COVERAGE_COMPLETE;
        coverage.reasons = REASON_KERNEL_LOSS;
        let signed = layout_frame(&coverage, &key).unwrap();
        assert_eq!(decode(&signed, &context).unwrap_err().code(), "invalid_coverage");

        let mut mismatch = envelope.clone();
        mismatch.tuples[0].destination = Addr::V6([
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
        ]);
        let signed = layout_frame(&mismatch, &key).unwrap();
        assert_eq!(
            decode(&signed, &context).unwrap_err().code(),
            "address_family_mismatch"
        );

        let mut foreign = context.clone();
        foreign.workspace_id[15] = 0xff;
        assert_eq!(decode(&frame, &foreign).unwrap_err().code(), "foreign_workspace");

        let mut backwards = envelope.clone();
        backwards.end_ms = backwards.start_ms;
        let signed = layout_frame(&backwards, &key).unwrap();
        assert_eq!(decode(&signed, &context).unwrap_err().code(), "bad_time_order");
        let mut outside = envelope.clone();
        outside.tuples[0].first_ms = 999;
        outside.tuples[0].last_ms = 999;
        let signed = layout_frame(&outside, &key).unwrap();
        assert_eq!(decode(&signed, &context).unwrap_err().code(), "bad_time_order");

        let mut zero_key = envelope.clone();
        zero_key.key_id = [0; 16];
        let signed = layout_frame(&zero_key, &key).unwrap();
        assert_eq!(decode(&signed, &context).unwrap_err().code(), "bad_key_id");
        let mut unknown = context.clone();
        unknown.keys[0].0 = [0x11; 16];
        assert_eq!(decode(&frame, &unknown).unwrap_err().code(), "bad_key_id");
        let mut tampered = frame.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xff;
        assert_eq!(decode(&tampered, &context).unwrap_err().code(), "bad_mac");
        huge.clear();
    }

    fn golden_input() -> (FlowEnvelope, [u8; 32], AdmitContext) {
        let mut key = [0u8; 32];
        for (index, byte) in key.iter_mut().enumerate() {
            *byte = index as u8;
        }
        let key_id = [0x0c; 16];
        let envelope = FlowEnvelope {
            workspace_id: id(1),
            endpoint_id: id(2),
            key_id,
            policy_revision: 1,
            engine_generation: 2,
            sequence: 1,
            interface_index: 7,
            local_addresses: vec![Addr::V4([192, 0, 2, 1])],
            start_ms: 1000,
            end_ms: 6000,
            coverage: COVERAGE_COMPLETE,
            reasons: 0,
            tuples: vec![FlowTuple {
                source: Addr::V4([192, 0, 2, 1]),
                source_port: 53000,
                destination: Addr::V4([198, 51, 100, 1]),
                destination_port: 443,
                protocol: PROTO_TCP,
                direction: DIRECTION_OUTBOUND,
                packet_count: 1,
                observed_bytes: 128,
                first_ms: 1500,
                last_ms: 1500,
            }],
        };
        let context = AdmitContext {
            workspace_id: id(1),
            engine_generation: 2,
            keys: vec![(key_id, key)],
        };
        (envelope, key, context)
    }

    fn id(last: u8) -> [u8; 16] {
        let mut value = [0u8; 16];
        value[0] = 0x10;
        value[6] = 0x40;
        value[8] = 0x80;
        value[15] = last;
        value
    }

    fn hex(bytes: &[u8]) -> String {
        const ALPHA: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            out.push(ALPHA[(byte >> 4) as usize] as char);
            out.push(ALPHA[(byte & 0x0f) as usize] as char);
        }
        out
    }
}
