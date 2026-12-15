//! [INPUT]: Uses the preview's bounded reader, cancellation callback, and Ethernet classifier.
//! [OUTPUT]: Provides PCAPNG parsing after the first Section Header Block magic.
//! [POS]: Streams section-local Ethernet frames into the capture preview's aggregate summary.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use super::{
    packet_protocol, ByteOrder, CapturePreviewError, CaptureReader, CaptureSummary, PacketProtocol,
    ProtocolCount, MAX_CAPTURE_BYTES, MAX_PACKETS, READ_CHUNK_BYTES,
};
use crate::capture_flow_metadata::{CaptureFlowAccumulator, CaptureFlowMetadata};
use std::io::Read;

const SECTION_MAGIC: [u8; 4] = [0x0a, 0x0d, 0x0d, 0x0a];
const INTERFACE_DESCRIPTION: u32 = 1;
const OBSOLETE_PACKET: u32 = 2;
const SIMPLE_PACKET: u32 = 3;
const ENHANCED_PACKET: u32 = 6;
const MAX_INTERFACES_PER_SECTION: usize = 256;
const TIMESTAMP_RESOLUTION: u16 = 9;
const TIMESTAMP_OFFSET: u16 = 14;

struct Section {
    order: ByteOrder,
    end: Option<u64>,
}

struct Interface {
    snaplen: u32,
    resolution: u8,
    offset_seconds: i64,
}

impl Interface {
    fn timestamp_ms(&self, ticks: u64) -> Result<u64, CapturePreviewError> {
        let exponent = u32::from(self.resolution & 0x7f);
        let ticks_per_second = if self.resolution & 0x80 == 0 {
            10_u128.checked_pow(exponent)
        } else {
            Some(1_u128 << exponent)
        };
        // If the denominator exceeds u128, even the largest timestamp rounds to zero.
        let relative_ms = ticks_per_second.map_or(0, |scale| u128::from(ticks) * 1_000 / scale);
        let offset_ms = i128::from(self.offset_seconds) * 1_000;
        u64::try_from(relative_ms as i128 + offset_ms).map_err(|_| CapturePreviewError::InvalidPcap)
    }
}

pub(super) fn parse_pcapng(
    capture: &mut CaptureReader<impl Read>,
    stop: &mut impl FnMut(u64) -> Result<bool, CapturePreviewError>,
) -> Result<Option<CaptureSummary>, CapturePreviewError> {
    use CapturePreviewError::*;

    if capture.length > MAX_CAPTURE_BYTES {
        return Err(FileTooLarge);
    }
    if stop(capture.bytes_read)? {
        return Ok(None);
    }
    let mut scratch = [0; READ_CHUNK_BYTES];
    let Some(mut section) = read_section(capture, &mut scratch, stop)? else {
        return Ok(None);
    };
    let mut interfaces = Vec::new();
    let mut counts = [0; PacketProtocol::ALL.len()];
    let mut summary = CaptureSummary {
        source: "imported_pcap",
        format: "pcapng",
        packet_count: 0,
        captured_bytes: 0,
        original_bytes: 0,
        truncated_packets: 0,
        first_timestamp_ms: None,
        last_timestamp_ms: None,
        protocols: Vec::new(),
        flow_metadata: CaptureFlowMetadata::default(),
    };
    let mut flows = CaptureFlowAccumulator::default();

    loop {
        let start = capture.bytes_read;
        if stop(start)? {
            return Ok(None);
        }
        if capture.remaining() == 0 {
            break;
        }
        let mut kind = [0; 4];
        capture.read_exact(&mut kind)?;
        if kind == SECTION_MAGIC {
            if section.end.is_some_and(|end| end != start) {
                return Err(InvalidPcap);
            }
            let Some(next) = read_section(capture, &mut scratch, stop)? else {
                return Ok(None);
            };
            section = next;
            interfaces.clear();
            continue;
        }

        if section
            .end
            .is_some_and(|end| end.saturating_sub(start) < 12)
        {
            return Err(InvalidPcap);
        }
        let order = section.order;
        let mut length = [0; 4];
        capture.read_exact(&mut length)?;
        let mut block = Block::new(capture, order, order.u32(length), 8, section.end)?;
        match order.u32(kind) {
            INTERFACE_DESCRIPTION => {
                if interfaces.len() == MAX_INTERFACES_PER_SECTION {
                    return Err(TooManyInterfaces);
                }
                let mut header = [0; 8];
                block.read_exact(&mut header)?;
                if order.u16(header[..2].try_into().unwrap()) != 1 {
                    return Err(UnsupportedLinkType);
                }
                let mut interface = Interface {
                    snaplen: order.u32(header[4..].try_into().unwrap()),
                    resolution: 6,
                    offset_seconds: 0,
                };
                if block.read_options(&mut scratch, stop, Some(&mut interface))? {
                    return Ok(None);
                }
                block.finish()?;
                interfaces.push(interface);
            }
            OBSOLETE_PACKET | SIMPLE_PACKET => return Err(UnsupportedFormat),
            ENHANCED_PACKET => {
                if summary.packet_count == MAX_PACKETS {
                    return Err(TooManyPackets);
                }
                let mut header = [0; 20];
                block.read_exact(&mut header)?;
                let interface_id = order.u32(header[..4].try_into().unwrap());
                let interface = interfaces.get(interface_id as usize).ok_or(InvalidPcap)?;
                let high = order.u32(header[4..8].try_into().unwrap());
                let low = order.u32(header[8..12].try_into().unwrap());
                let included = order.u32(header[12..16].try_into().unwrap());
                let original = order.u32(header[16..].try_into().unwrap());
                let padded = padded_length(included)?;
                if included > original
                    || (interface.snaplen != 0 && included > interface.snaplen)
                    || padded > block.remaining
                {
                    return Err(InvalidPcap);
                }
                if stop(block.capture.bytes_read)? {
                    return Ok(None);
                }
                let prefix = (included as usize).min(scratch.len());
                block.read_exact(&mut scratch[..prefix])?;
                let protocol = packet_protocol(&scratch[..prefix]);
                let ticks = (u64::from(high) << 32) | u64::from(low);
                let timestamp_ms = interface.timestamp_ms(ticks)?;
                flows.observe(&scratch[..prefix], included, original, timestamp_ms);
                if block.skip(padded - prefix as u32, &mut scratch, stop)?
                    || block.read_options(&mut scratch, stop, None)?
                {
                    return Ok(None);
                }
                block.finish()?;

                summary.first_timestamp_ms = Some(
                    summary
                        .first_timestamp_ms
                        .map_or(timestamp_ms, |first| first.min(timestamp_ms)),
                );
                summary.last_timestamp_ms = Some(
                    summary
                        .last_timestamp_ms
                        .map_or(timestamp_ms, |last| last.max(timestamp_ms)),
                );
                summary.packet_count += 1;
                summary.captured_bytes += u64::from(included);
                summary.original_bytes += u64::from(original);
                summary.truncated_packets += (included < original) as u32;
                counts[protocol as usize] += 1;
            }
            _ => {
                if block.skip(block.remaining, &mut scratch, stop)? {
                    return Ok(None);
                }
                block.finish()?;
            }
        }
    }

    if section.end.is_some_and(|end| end != capture.bytes_read) {
        return Err(InvalidPcap);
    }
    summary.protocols = PacketProtocol::ALL
        .into_iter()
        .zip(counts)
        .filter_map(|(name, packet_count)| {
            (packet_count > 0).then_some(ProtocolCount { name, packet_count })
        })
        .collect();
    summary.flow_metadata = flows.finish();
    Ok(Some(summary))
}

fn read_section(
    capture: &mut CaptureReader<impl Read>,
    scratch: &mut [u8],
    stop: &mut impl FnMut(u64) -> Result<bool, CapturePreviewError>,
) -> Result<Option<Section>, CapturePreviewError> {
    use CapturePreviewError::*;

    let mut prefix = [0; 8];
    capture.read_exact(&mut prefix)?;
    let order = match prefix[4..] {
        [0x1a, 0x2b, 0x3c, 0x4d] => ByteOrder::Big,
        [0x4d, 0x3c, 0x2b, 0x1a] => ByteOrder::Little,
        _ => return Err(InvalidPcap),
    };
    let length = order.u32(prefix[..4].try_into().unwrap());
    let mut block = Block::new(capture, order, length, 12, None)?;
    let mut header = [0; 12];
    block.read_exact(&mut header)?;
    let major = order.u16(header[..2].try_into().unwrap());
    let minor = order.u16(header[2..4].try_into().unwrap());
    if !matches!((major, minor), (1, 0 | 2)) {
        return Err(UnsupportedVersion);
    }
    let section_length = signed_i64(order, header[4..].try_into().unwrap());
    if section_length < -1 || (section_length >= 0 && section_length % 4 != 0) {
        return Err(InvalidPcap);
    }
    if block.read_options(scratch, stop, None)? {
        return Ok(None);
    }
    block.finish()?;
    let end = if section_length == -1 {
        None
    } else {
        let length = section_length as u64;
        if length > capture.remaining() {
            return Err(TruncatedCapture);
        }
        Some(capture.bytes_read.checked_add(length).ok_or(InvalidPcap)?)
    };
    Ok(Some(Section { order, end }))
}

fn signed_i64(order: ByteOrder, bytes: [u8; 8]) -> i64 {
    match order {
        ByteOrder::Big => i64::from_be_bytes(bytes),
        ByteOrder::Little => i64::from_le_bytes(bytes),
    }
}

fn padded_length(length: u32) -> Result<u32, CapturePreviewError> {
    length
        .checked_add(3)
        .map(|length| length & !3)
        .ok_or(CapturePreviewError::InvalidPcap)
}

struct Block<'a, R> {
    capture: &'a mut CaptureReader<R>,
    order: ByteOrder,
    length: u32,
    remaining: u32,
}

impl<'a, R: Read> Block<'a, R> {
    fn new(
        capture: &'a mut CaptureReader<R>,
        order: ByteOrder,
        length: u32,
        header_read: u32,
        section_end: Option<u64>,
    ) -> Result<Self, CapturePreviewError> {
        use CapturePreviewError::*;

        let unread = length.checked_sub(header_read).ok_or(InvalidPcap)?;
        let remaining = unread.checked_sub(4).ok_or(InvalidPcap)?;
        let end = capture
            .bytes_read
            .checked_add(u64::from(unread))
            .ok_or(InvalidPcap)?;
        if length % 4 != 0 || section_end.is_some_and(|limit| end > limit) {
            return Err(InvalidPcap);
        }
        if u64::from(unread) > capture.remaining() {
            return Err(TruncatedCapture);
        }
        Ok(Self {
            capture,
            order,
            length,
            remaining,
        })
    }

    fn consume(&mut self, length: u32) -> Result<(), CapturePreviewError> {
        self.remaining = self
            .remaining
            .checked_sub(length)
            .ok_or(CapturePreviewError::InvalidPcap)?;
        Ok(())
    }

    fn read_exact(&mut self, buffer: &mut [u8]) -> Result<(), CapturePreviewError> {
        self.consume(buffer.len() as u32)?;
        self.capture.read_exact(buffer)
    }

    fn skip(
        &mut self,
        length: u32,
        scratch: &mut [u8],
        stop: &mut impl FnMut(u64) -> Result<bool, CapturePreviewError>,
    ) -> Result<bool, CapturePreviewError> {
        self.consume(length)?;
        let mut unread = length as usize;
        while unread != 0 {
            if stop(self.capture.bytes_read)? {
                return Ok(true);
            }
            let chunk = unread.min(scratch.len());
            self.capture.read_exact(&mut scratch[..chunk])?;
            unread -= chunk;
        }
        Ok(false)
    }

    fn read_options(
        &mut self,
        scratch: &mut [u8],
        stop: &mut impl FnMut(u64) -> Result<bool, CapturePreviewError>,
        mut interface: Option<&mut Interface>,
    ) -> Result<bool, CapturePreviewError> {
        use CapturePreviewError::InvalidPcap;

        let mut seen_resolution = false;
        let mut seen_offset = false;
        while self.remaining != 0 {
            if stop(self.capture.bytes_read)? {
                return Ok(true);
            }
            let mut header = [0; 4];
            self.read_exact(&mut header)?;
            let kind = self.order.u16(header[..2].try_into().unwrap());
            let length = self.order.u16(header[2..].try_into().unwrap());
            if kind == 0 {
                if length != 0 || self.remaining != 0 {
                    return Err(InvalidPcap);
                }
                break;
            }
            match (interface.as_deref_mut(), kind) {
                (Some(interface), TIMESTAMP_RESOLUTION) => {
                    if length != 1 || seen_resolution {
                        return Err(InvalidPcap);
                    }
                    let mut value = [0; 4];
                    self.read_exact(&mut value)?;
                    interface.resolution = value[0];
                    seen_resolution = true;
                }
                (Some(interface), TIMESTAMP_OFFSET) => {
                    if length != 8 || seen_offset {
                        return Err(InvalidPcap);
                    }
                    let mut value = [0; 8];
                    self.read_exact(&mut value)?;
                    interface.offset_seconds = signed_i64(self.order, value);
                    seen_offset = true;
                }
                _ => {
                    if self.skip(padded_length(u32::from(length))?, scratch, stop)? {
                        return Ok(true);
                    }
                }
            }
        }
        Ok(false)
    }

    fn finish(self) -> Result<(), CapturePreviewError> {
        if self.remaining != 0 {
            return Err(CapturePreviewError::InvalidPcap);
        }
        let mut trailer = [0; 4];
        self.capture.read_exact(&mut trailer)?;
        if self.order.u32(trailer) != self.length {
            return Err(CapturePreviewError::InvalidPcap);
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "capture_preview_pcapng_tests.rs"]
mod tests;
