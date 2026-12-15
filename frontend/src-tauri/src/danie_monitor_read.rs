//! [INPUT]: Accepts one JSON object and the generation the caller already holds.
//! [OUTPUT]: Returns the public grant, source, and optional first-interval markers.
//! [POS]: Parses a bounded snapshot. It does not open a socket, attach BPF, or read a secret.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use serde::Deserialize;
use serde_json::Value;

const INVALID: &str = "invalid_monitor_read";
const STALE: &str = "stale_monitor_generation";
const MISSING_ENDPOINT: &str = "missing_endpoint_id";
const UNKNOWN: &str = "unknown_monitor_field";
const SENSITIVE: &str = "sensitive_monitor_field";
const ALLOWED: &[&str] = &[
    "generation",
    "endpoint_id",
    "state",
    "source_state",
    "host_authorized",
    "endpoint_authorized",
    "first_sequence",
    "first_end_ms",
];

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct MonitorRead {
    pub(crate) generation: u64,
    pub(crate) endpoint_id: String,
    pub(crate) state: MonitorState,
    pub(crate) source_state: SourceState,
    pub(crate) host_authorized: bool,
    pub(crate) endpoint_authorized: bool,
    #[serde(default)]
    pub(crate) first_sequence: Option<u64>,
    #[serde(default)]
    pub(crate) first_end_ms: Option<u64>,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum MonitorState {
    Unenrolled,
    EnrollmentPending,
    EnrolledNotAuthorized,
    AuthorizationPending,
    Authorized,
    Starting,
    Monitoring,
    Warming,
    Paused,
    Disconnected,
    SourceUnavailable,
    PermissionRevoked,
    DeviceRevoked,
    RuntimeRetired,
    Error,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SourceState {
    Unknown,
    Available,
    Unavailable,
    CounterOnly,
}

pub(crate) fn parse(body: &[u8], expected_generation: u64) -> Result<MonitorRead, &'static str> {
    if body.iter().find(|byte| !byte.is_ascii_whitespace()) != Some(&b'{') {
        return Err(INVALID);
    }
    let value: Value = serde_json::from_slice(body).map_err(|_| INVALID)?;
    let Some(object) = value.as_object() else {
        return Err(INVALID);
    };
    if contains_sensitive(&value) {
        return Err(SENSITIVE);
    }
    if object.keys().any(|key| !ALLOWED.contains(&key.as_str())) {
        return Err(UNKNOWN);
    }
    if !object
        .get("endpoint_id")
        .and_then(Value::as_str)
        .is_some_and(canonical_endpoint)
    {
        return Err(MISSING_ENDPOINT);
    }
    let Some(generation) = object.get("generation").and_then(Value::as_u64) else {
        return Err(INVALID);
    };
    if generation != expected_generation {
        return Err(STALE);
    }
    serde_json::from_value(value).map_err(|_| INVALID)
}

fn contains_sensitive(value: &Value) -> bool {
    match value {
        Value::Object(object) => object
            .iter()
            .any(|(key, child)| sensitive_key(key) || contains_sensitive(child)),
        Value::Array(items) => items.iter().any(contains_sensitive),
        _ => false,
    }
}

fn sensitive_key(key: &str) -> bool {
    if ALLOWED.contains(&key) {
        return false;
    }
    let key = key.to_ascii_lowercase();
    const MARKERS: &[&str] = &[
        "payload",
        "packet",
        "pcap",
        "bpf",
        "address",
        "addr",
        "secret",
        "password",
        "passwd",
        "private",
        "token",
        "credential",
        "frame",
    ];
    if MARKERS.iter().any(|marker| key.contains(marker)) {
        return true;
    }
    key.split(|character: char| !character.is_ascii_alphanumeric())
        .any(|part| matches!(part, "ip" | "mac" | "src" | "dst" | "port" | "key" | "host"))
}

fn canonical_endpoint(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 36
        && bytes.get(14) == Some(&b'4')
        && matches!(bytes.get(19), Some(b'8' | b'9' | b'a' | b'b'))
        && bytes.iter().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => *byte == b'-',
            _ => byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase(),
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const ENDPOINT: &str = "e7cb4f0c-102b-43a9-bb14-2d54a3eebcbc";

    fn granted() -> serde_json::Value {
        let first_end_ms: u64 = 1_700_000_300_345;
        json!({
            "generation": 4,
            "endpoint_id": ENDPOINT,
            "state": "warming",
            "source_state": "counter_only",
            "host_authorized": true,
            "endpoint_authorized": true,
            "first_sequence": 7,
            "first_end_ms": first_end_ms,
        })
    }

    #[test]
    fn accepts_a_grant_with_or_without_the_first_interval() {
        let read = parse(granted().to_string().as_bytes(), 4).unwrap();
        assert_eq!(read.generation, 4);
        assert_eq!(read.endpoint_id, ENDPOINT);
        assert_eq!(read.state, MonitorState::Warming);
        assert_eq!(read.source_state, SourceState::CounterOnly);
        assert!(read.host_authorized && read.endpoint_authorized);
        assert_eq!(read.first_sequence, Some(7));
        assert_eq!(read.first_end_ms, Some(1_700_000_300_345));

        let mut without_interval = granted();
        without_interval
            .as_object_mut()
            .unwrap()
            .remove("first_sequence");
        without_interval
            .as_object_mut()
            .unwrap()
            .remove("first_end_ms");
        let read = parse(without_interval.to_string().as_bytes(), 4).unwrap();
        assert_eq!((read.first_sequence, read.first_end_ms), (None, None));

        without_interval
            .as_object_mut()
            .unwrap()
            .insert("first_sequence".into(), Value::Null);
        without_interval
            .as_object_mut()
            .unwrap()
            .insert("first_end_ms".into(), Value::Null);
        let read = parse(without_interval.to_string().as_bytes(), 4).unwrap();
        assert_eq!((read.first_sequence, read.first_end_ms), (None, None));
    }

    #[test]
    fn rejects_stale_generation_missing_endpoint_unknown_and_sensitive_keys() {
        let mut stale = granted();
        stale["generation"] = json!(3);
        assert_eq!(parse(stale.to_string().as_bytes(), 4).unwrap_err(), STALE);

        let mut missing = granted();
        missing.as_object_mut().unwrap().remove("endpoint_id");
        assert_eq!(
            parse(missing.to_string().as_bytes(), 4).unwrap_err(),
            MISSING_ENDPOINT
        );
        let uppercase = ENDPOINT.to_ascii_uppercase();
        let wrong_version = ENDPOINT.replace("-43a9-", "-13a9-");
        for endpoint in ["", "not-a-uuid", uppercase.as_str(), wrong_version.as_str()] {
            let mut bad = granted();
            bad["endpoint_id"] = json!(endpoint);
            assert_eq!(
                parse(bad.to_string().as_bytes(), 4).unwrap_err(),
                MISSING_ENDPOINT
            );
        }

        let mut extra = granted();
        extra["note"] = json!("later");
        assert_eq!(parse(extra.to_string().as_bytes(), 4).unwrap_err(), UNKNOWN);

        for key in [
            "payload",
            "packet",
            "address",
            "private_key",
            "src_ip",
            "bpf",
        ] {
            let mut bad = granted();
            bad[key] = json!("hidden");
            assert_eq!(parse(bad.to_string().as_bytes(), 4).unwrap_err(), SENSITIVE);
        }
        assert_eq!(parse(br#"[{"endpoint_id":"x"}]"#, 4).unwrap_err(), INVALID);
        assert_eq!(
            parse(br#"{"generation":4}{"generation":4}"#, 4).unwrap_err(),
            INVALID
        );
    }
}
