//! [INPUT]: Takes four measured counts, an endpoint UUID, and caller-supplied signature hex.
//! [OUTPUT]: Encodes or parses one v1 aggregate counter frame, or a fixed frame error.
//! [POS]: Std-only codec for the published counter JSON. It does not sign and it does not open a socket.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

#![forbid(unsafe_code)]

pub const MAX_REPORT_BYTES: usize = 1024;

/// Transport control-channel bytes are excluded from the four measured counts.
pub const TRANSPORT_CONTROL_BYTES: &str = "excluded";

const MAX_COUNTER: u64 = i64::MAX as u64;
const MAX_TIMESTAMP_MS: u64 = (1 << 53) - 1;
const REPORT_KEYS: [&str; 11] = [
    "version",
    "evidence",
    "endpoint_id",
    "sequence",
    "interval_start_ms",
    "interval_end_ms",
    "rx_packets",
    "tx_packets",
    "rx_bytes",
    "tx_bytes",
    "signature",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MeasuredCounts {
    pub sequence: u64,
    pub interval_start_ms: u64,
    pub interval_end_ms: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedReport {
    pub version: u64,
    pub evidence: String,
    pub endpoint_id: String,
    pub counts: MeasuredCounts,
    pub signature_hex: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceDenial {
    Denied,
    Revoked,
    Missing,
    Unavailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameError {
    Malformed,
    Oversized,
    InvalidSignature,
    InvalidAggregate,
    InvalidEndpoint,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SendDecision {
    pub frame: Option<Vec<u8>>,
    /// `excluded` when control-channel bytes are left out of the four counts.
    /// `unavailable` when the source could not separate them. Neither value is encoded.
    pub transport_control_bytes: &'static str,
}

/// Encode a v1 frame. `signature_hex` is injected by the caller.
///
/// This crate does not sign. P-256 would add a dependency. The bytes are lowercase hex
/// of a DER signature, 8 to 72 bytes once decoded. Frames longer than 1,024 bytes are rejected.
pub fn encode_v1_report(
    endpoint_id: &str,
    counts: MeasuredCounts,
    signature_hex: &str,
) -> Result<Vec<u8>, FrameError> {
    validate_endpoint(endpoint_id)?;
    validate_counts(counts)?;
    validate_signature(signature_hex)?;
    let frame = format!(
        "{{\"version\":1,\"evidence\":\"aggregate_counters\",\"endpoint_id\":\"{endpoint_id}\",\"sequence\":{sequence},\"interval_start_ms\":{start},\"interval_end_ms\":{end},\"rx_packets\":{rx_packets},\"tx_packets\":{tx_packets},\"rx_bytes\":{rx_bytes},\"tx_bytes\":{tx_bytes},\"signature\":\"{signature_hex}\"}}",
        sequence = counts.sequence,
        start = counts.interval_start_ms,
        end = counts.interval_end_ms,
        rx_packets = counts.rx_packets,
        tx_packets = counts.tx_packets,
        rx_bytes = counts.rx_bytes,
        tx_bytes = counts.tx_bytes,
    );
    if frame.len() > MAX_REPORT_BYTES {
        return Err(FrameError::Oversized);
    }
    Ok(frame.into_bytes())
}

pub fn parse_v1_report(bytes: &[u8]) -> Result<ParsedReport, FrameError> {
    if bytes.is_empty() {
        return Err(FrameError::Malformed);
    }
    if bytes.len() > MAX_REPORT_BYTES {
        return Err(FrameError::Oversized);
    }
    let mut cursor = Cursor { bytes, index: 0 };
    let mut fields: Vec<(&str, FieldValue<'_>)> = Vec::with_capacity(REPORT_KEYS.len());
    cursor.expect(b'{')?;
    if cursor.peek() == Some(b'}') {
        return Err(FrameError::Malformed);
    }
    loop {
        let key = cursor.string()?;
        if !REPORT_KEYS.contains(&key) {
            return Err(FrameError::Malformed);
        }
        if fields.iter().any(|(name, _)| *name == key) {
            return Err(FrameError::Malformed);
        }
        cursor.expect(b':')?;
        let value = match cursor.peek() {
            Some(b'"') => FieldValue::Text(cursor.string()?),
            Some(b'0'..=b'9') => FieldValue::Number(cursor.number()?),
            _ => return Err(FrameError::Malformed),
        };
        fields.push((key, value));
        match cursor.bump() {
            Some(b',') => continue,
            Some(b'}') => break,
            _ => return Err(FrameError::Malformed),
        }
    }
    if cursor.index != bytes.len() {
        return Err(FrameError::Malformed);
    }
    if fields.len() != REPORT_KEYS.len() {
        return Err(FrameError::Malformed);
    }
    let version = take_number(&mut fields, "version")?;
    let evidence = take_text(&mut fields, "evidence")?;
    let endpoint_id = take_text(&mut fields, "endpoint_id")?;
    let signature_hex = take_text(&mut fields, "signature")?;
    let counts = MeasuredCounts {
        sequence: take_number(&mut fields, "sequence")?,
        interval_start_ms: take_number(&mut fields, "interval_start_ms")?,
        interval_end_ms: take_number(&mut fields, "interval_end_ms")?,
        rx_packets: take_number(&mut fields, "rx_packets")?,
        tx_packets: take_number(&mut fields, "tx_packets")?,
        rx_bytes: take_number(&mut fields, "rx_bytes")?,
        tx_bytes: take_number(&mut fields, "tx_bytes")?,
    };
    if version != 1 || evidence != "aggregate_counters" {
        return Err(FrameError::Malformed);
    }
    validate_endpoint(endpoint_id)?;
    validate_counts(counts)?;
    validate_signature(signature_hex)?;
    Ok(ParsedReport {
        version,
        evidence: evidence.to_owned(),
        endpoint_id: endpoint_id.to_owned(),
        counts,
        signature_hex: signature_hex.to_owned(),
    })
}

/// A denied, revoked, missing, or unavailable source sends no frame and no zero counts.
pub fn decide_send(
    source: Result<MeasuredCounts, SourceDenial>,
    endpoint_id: &str,
    signature_hex: &str,
) -> Result<SendDecision, FrameError> {
    match source {
        Err(SourceDenial::Unavailable) => Ok(SendDecision {
            frame: None,
            transport_control_bytes: "unavailable",
        }),
        Err(SourceDenial::Denied | SourceDenial::Revoked | SourceDenial::Missing) => Ok(SendDecision {
            frame: None,
            transport_control_bytes: TRANSPORT_CONTROL_BYTES,
        }),
        Ok(counts) => Ok(SendDecision {
            frame: Some(encode_v1_report(endpoint_id, counts, signature_hex)?),
            transport_control_bytes: TRANSPORT_CONTROL_BYTES,
        }),
    }
}

fn validate_counts(counts: MeasuredCounts) -> Result<(), FrameError> {
    let counters = [counts.rx_packets, counts.tx_packets, counts.rx_bytes, counts.tx_bytes];
    if !(1..=MAX_COUNTER).contains(&counts.sequence)
        || counts.interval_start_ms >= counts.interval_end_ms
        || counts.interval_end_ms > MAX_TIMESTAMP_MS
        || counters.iter().any(|value| *value > MAX_COUNTER)
    {
        return Err(FrameError::InvalidAggregate);
    }
    Ok(())
}

fn validate_endpoint(value: &str) -> Result<(), FrameError> {
    let bytes = value.as_bytes();
    if bytes.len() != 36
        || bytes[8] != b'-'
        || bytes[13] != b'-'
        || bytes[18] != b'-'
        || bytes[23] != b'-'
    {
        return Err(FrameError::InvalidEndpoint);
    }
    let hex_at = [
        0, 1, 2, 3, 4, 5, 6, 7, 9, 10, 11, 12, 14, 15, 16, 17, 19, 20, 21, 22, 24, 25, 26, 27, 28, 29, 30, 31, 32,
        33, 34, 35,
    ];
    if hex_at.iter().any(|&index| !matches!(bytes[index], b'0'..=b'9' | b'a'..=b'f')) {
        return Err(FrameError::InvalidEndpoint);
    }
    if !matches!(bytes[19], b'8' | b'9' | b'a' | b'b') {
        return Err(FrameError::InvalidEndpoint);
    }
    Ok(())
}

fn validate_signature(signature_hex: &str) -> Result<(), FrameError> {
    if signature_hex.len() > MAX_REPORT_BYTES {
        return Err(FrameError::Oversized);
    }
    let decoded = decode_hex(signature_hex).ok_or(FrameError::InvalidSignature)?;
    if !(8..=72).contains(&decoded.len()) {
        return Err(FrameError::InvalidSignature);
    }
    Ok(())
}

fn decode_hex(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 {
        return None;
    }
    let bytes = text.as_bytes();
    let mut decoded = Vec::with_capacity(text.len() / 2);
    let mut index = 0;
    while index < bytes.len() {
        let high = hex_value(bytes[index])?;
        let low = hex_value(bytes[index + 1])?;
        decoded.push((high << 4) | low);
        index += 2;
    }
    Some(decoded)
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

enum FieldValue<'a> {
    Text(&'a str),
    Number(u64),
}

fn take_text<'a>(fields: &mut Vec<(&'a str, FieldValue<'a>)>, key: &str) -> Result<&'a str, FrameError> {
    match take(fields, key)? {
        FieldValue::Text(value) => Ok(value),
        FieldValue::Number(_) => Err(FrameError::Malformed),
    }
}

fn take_number<'a>(fields: &mut Vec<(&'a str, FieldValue<'a>)>, key: &str) -> Result<u64, FrameError> {
    match take(fields, key)? {
        FieldValue::Number(value) => Ok(value),
        FieldValue::Text(_) => Err(FrameError::Malformed),
    }
}

fn take<'a>(fields: &mut Vec<(&'a str, FieldValue<'a>)>, key: &str) -> Result<FieldValue<'a>, FrameError> {
    let position = fields.iter().position(|(name, _)| *name == key).ok_or(FrameError::Malformed)?;
    Ok(fields.swap_remove(position).1)
}

struct Cursor<'a> {
    bytes: &'a [u8],
    index: usize,
}

impl<'a> Cursor<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.index).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.index += 1;
        Some(byte)
    }

    fn expect(&mut self, expected: u8) -> Result<(), FrameError> {
        match self.bump() {
            Some(byte) if byte == expected => Ok(()),
            _ => Err(FrameError::Malformed),
        }
    }

    fn string(&mut self) -> Result<&'a str, FrameError> {
        self.expect(b'"')?;
        let start = self.index;
        loop {
            match self.bump() {
                Some(b'"') => {
                    return std::str::from_utf8(&self.bytes[start..self.index - 1]).map_err(|_| FrameError::Malformed);
                }
                Some(byte) if (0x20..0x7f).contains(&byte) && byte != b'\\' => {}
                _ => return Err(FrameError::Malformed),
            }
        }
    }

    fn number(&mut self) -> Result<u64, FrameError> {
        let start = self.index;
        let first = self.bump().ok_or(FrameError::Malformed)?;
        if !first.is_ascii_digit() {
            return Err(FrameError::Malformed);
        }
        while self.peek().is_some_and(|byte| byte.is_ascii_digit()) {
            self.bump();
        }
        let digits = &self.bytes[start..self.index];
        if digits.len() > 1 && digits[0] == b'0' {
            return Err(FrameError::Malformed);
        }
        let text = std::str::from_utf8(digits).map_err(|_| FrameError::Malformed)?;
        text.parse::<u64>().map_err(|_| FrameError::InvalidAggregate)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOLDEN: &str = include_str!(
        "../../../../backend/app/local_runtime/danie_counter_intake/golden_counter_transcript.json"
    );

    fn sample() -> MeasuredCounts {
        MeasuredCounts {
            sequence: 1,
            interval_start_ms: 1_700_000_000_000,
            interval_end_ms: 1_700_000_001_000,
            rx_packets: 4,
            tx_packets: 5,
            rx_bytes: 100,
            tx_bytes: 200,
        }
    }

    #[test]
    fn parses_the_python_golden_transcript_and_keeps_its_signature() {
        assert!(!GOLDEN.ends_with('\n'));
        assert!(GOLDEN.len() <= MAX_REPORT_BYTES);
        let parsed = parse_v1_report(GOLDEN.as_bytes()).expect("golden frame");
        assert_eq!(parsed.version, 1);
        assert_eq!(parsed.evidence, "aggregate_counters");
        assert_eq!(parsed.endpoint_id, "76543210-fedc-4ba9-b654-3201fedcba98");
        assert_eq!(
            parsed.counts,
            MeasuredCounts {
                sequence: 72_623_859_790_382_856,
                interval_start_ms: 1_699_999_995_000,
                interval_end_ms: 1_700_000_000_000,
                rx_packets: 0,
                tx_packets: 17,
                rx_bytes: 2048,
                tx_bytes: 65537,
            }
        );
        let encoded = encode_v1_report(&parsed.endpoint_id, parsed.counts, &parsed.signature_hex).expect("encode");
        assert_eq!(encoded, GOLDEN.as_bytes());
        assert!(!GOLDEN.contains("sidecar"));
        assert!(!GOLDEN.contains("token"));
        assert!(!GOLDEN.contains("control"));
    }

    #[test]
    fn round_trips_a_measured_frame_without_a_control_field() {
        let signature = "00112233445566778899aabbccddeeff";
        let endpoint_id = "76543210-fedc-4ba9-b654-3201fedcba98";
        let encoded = encode_v1_report(endpoint_id, sample(), signature).expect("encode");
        let parsed = parse_v1_report(&encoded).expect("parse");
        assert_eq!(parsed.counts, sample());
        assert_eq!(parsed.signature_hex, signature);
        let text = std::str::from_utf8(&encoded).expect("utf-8");
        assert!(!text.contains("control"));
        assert_eq!(text.matches("rx_packets").count(), 1);
    }

    #[test]
    fn rejects_oversized_malformed_and_uppercase_frames() {
        assert_eq!(parse_v1_report(&vec![b'x'; MAX_REPORT_BYTES + 1]), Err(FrameError::Oversized));
        assert_eq!(parse_v1_report(b"{}"), Err(FrameError::Malformed));
        assert_eq!(
            encode_v1_report("76543210-fedc-4ba9-b654-3201fedcba98", sample(), &"aa".repeat(600)),
            Err(FrameError::Oversized)
        );
        assert_eq!(
            encode_v1_report("76543210-FEDC-4ba9-b654-3201fedcba98", sample(), "00112233445566778899aabbccddeeff"),
            Err(FrameError::InvalidEndpoint)
        );
        assert_eq!(
            encode_v1_report("76543210-fedc-4ba9-b654-3201fedcba98", sample(), "ZZ"),
            Err(FrameError::InvalidSignature)
        );
    }

    #[test]
    fn denied_revoked_missing_and_unavailable_sources_send_nothing() {
        let endpoint_id = "76543210-fedc-4ba9-b654-3201fedcba98";
        for denial in [SourceDenial::Denied, SourceDenial::Revoked, SourceDenial::Missing] {
            let decision = decide_send(Err(denial), endpoint_id, "ZZ").expect("denial skips encoding");
            assert_eq!(decision.frame, None);
            assert_eq!(decision.transport_control_bytes, "excluded");
        }
        let unavailable = decide_send(Err(SourceDenial::Unavailable), endpoint_id, "ZZ").expect("unavailable");
        assert_eq!(unavailable.frame, None);
        assert_eq!(unavailable.transport_control_bytes, "unavailable");
    }
}
