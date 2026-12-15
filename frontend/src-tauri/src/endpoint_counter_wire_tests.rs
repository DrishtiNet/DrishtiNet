//! [INPUT]: Uses synthetic scope, challenge, interval, and P-256 fixtures.
//! [OUTPUT]: Exercises v1 transcript compatibility, byte-exact retry, and encoder rejection.
//! [POS]: Tests the wire boundary with an in-memory signer callback.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use super::*;

// Python uuid.UUID.bytes and struct.pack("!9Q", ...) assembled both transcripts.
// OpenSSL signed them with a disposable P-256 key. Its canonical SPKI DER is
// 3059301306072a8648ce3d020106082a8648ce3d030107034200047fe1fac7e027bf
// ef15a72c7fa78dd53bb0df1c428c586fd77e97d477ca592bcd021171f297f1a314a
// fe6551445ae50c02682c5e444bff10e5f266f7adeebdc82.
const FINGERPRINT: &str = "fe5c096db2d5eba050d18f310a0aba70c3e066c2d34c4ccf5fee93cd2a146c2d";
const SIGNATURE: &str = concat!(
    "3045022100d5d9df9cca78548958b1c2aee2d90264f8f082403730efd733274523494f646e",
    "02206a946d99b5303db36c0c693571c4438fbc9ec30edd5e0f3373b41040332d83bb",
);
const MAX_WIDTH_SIGNATURE: &str = concat!(
    "3046022100b2ce74cb44b7f5a3cce260356c42dade0b3b5e8a6fcb1f3d8bb0a3f43846bd57",
    "022100b88c2d381bf832526c6603b5846cb6f3fbb75d77dd8b8df566bdc8f1eff85a25",
);

const AGGREGATE: EndpointCounterAggregate = EndpointCounterAggregate {
    sequence: 0x0102_0304_0506_0708,
    interval_start_ms: 1_699_999_995_000,
    interval_end_ms: 1_700_000_000_000,
    rx_packets: 0,
    tx_packets: 17,
    rx_bytes: 2048,
    tx_bytes: 65537,
};

fn scope() -> EndpointCounterScope<'static> {
    EndpointCounterScope {
        installation_id: "00112233-4455-4677-8899-aabbccddeeff",
        workspace_id: "10213243-5465-4787-98a9-bacbdcedfe0f",
        organization_id: "f0e1d2c3-b4a5-4697-a879-6a5b4c3d2e1f",
        endpoint_id: "76543210-fedc-4ba9-b654-3201fedcba98",
        key_fingerprint: hex_bytes(FINGERPRINT).try_into().unwrap(),
    }
}

fn challenge(scope: EndpointCounterScope<'_>) -> EndpointCounterChallenge<'_> {
    EndpointCounterChallenge {
        scope,
        nonce: std::array::from_fn(|i| i as u8),
        issued_at_ms: 1_700_000_000_123,
        expires_at_ms: 1_700_000_030_456,
    }
}

fn hex_bytes(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn assert_golden(
    challenge: EndpointCounterChallenge<'_>,
    aggregate: EndpointCounterAggregate,
    expected_transcript: &str,
    signature: &str,
    expected_json: &str,
) {
    let expected_transcript = hex_bytes(expected_transcript);
    let mut signer_calls = 0;
    let frame = EndpointCounterFrame::prepare(&challenge.scope, &challenge, aggregate, |transcript| {
        signer_calls += 1;
        assert_eq!(&transcript[..], expected_transcript.as_slice());
        Ok::<_, ()>(hex_bytes(signature))
    })
    .unwrap();

    let first_send = frame.as_bytes().to_vec();
    assert_eq!(first_send.as_slice(), expected_json.as_bytes());
    assert!(first_send.len() <= MAX_ENDPOINT_COUNTER_REPORT_BYTES);
    assert_eq!(frame.as_bytes(), first_send.as_slice());
    assert_eq!(signer_calls, 1);
}

#[test]
fn matches_python_transcript_and_retains_exact_frame_for_retry() {
    assert_golden(
        challenge(scope()),
        AGGREGATE,
        concat!(
            "447269736874694e65742f656e64706f696e742d636f756e7465722d7265706f",
            "72742f76310000112233445546778899aabbccddeeff102132435465478798a9",
            "bacbdcedfe0ff0e1d2c3b4a54697a8796a5b4c3d2e1f76543210fedc4ba9b654",
            "3201fedcba98fe5c096db2d5eba050d18f310a0aba70c3e066c2d34c4ccf5fee",
            "93cd2a146c2d000102030405060708090a0b0c0d0e0f10111213141516171819",
            "1a1b1c1d1e1f0000018bcfe5687b0000018bcfe5def801020304050607080000",
            "018bcfe554780000018bcfe56800000000000000000000000000000000110000",
            "0000000008000000000000010001",
        ),
        SIGNATURE,
        concat!(
            r#"{"version":1,"evidence":"aggregate_counters","endpoint_id":"76543210-fedc-4ba9-b654-3201fedcba98","#,
            r#""sequence":72623859790382856,"interval_start_ms":1699999995000,"interval_end_ms":1700000000000,"#,
            r#""rx_packets":0,"tx_packets":17,"rx_bytes":2048,"tx_bytes":65537,"#,
            r#""signature":"3045022100d5d9df9cca78548958b1c2aee2d90264f8f082403730efd733274523494f646e"#,
            r#"02206a946d99b5303db36c0c693571c4438fbc9ec30edd5e0f3373b41040332d83bb"}"#,
        ),
    );
}

#[test]
fn matches_python_transcript_with_maximum_width_values_and_signature() {
    const MAX_TIME: u64 = 9_007_199_254_740_991;
    const MAX_VALUE: u64 = 9_223_372_036_854_775_807;
    assert_golden(
        EndpointCounterChallenge {
            scope: scope(),
            nonce: std::array::from_fn(|i| u8::MAX - i as u8),
            issued_at_ms: MAX_TIME - 1,
            expires_at_ms: MAX_TIME,
        },
        EndpointCounterAggregate {
            sequence: MAX_VALUE,
            interval_start_ms: MAX_TIME - 2,
            interval_end_ms: MAX_TIME - 1,
            rx_packets: MAX_VALUE,
            tx_packets: MAX_VALUE,
            rx_bytes: MAX_VALUE,
            tx_bytes: MAX_VALUE,
        },
        concat!(
            "447269736874694e65742f656e64706f696e742d636f756e7465722d7265706f",
            "72742f76310000112233445546778899aabbccddeeff102132435465478798a9",
            "bacbdcedfe0ff0e1d2c3b4a54697a8796a5b4c3d2e1f76543210fedc4ba9b654",
            "3201fedcba98fe5c096db2d5eba050d18f310a0aba70c3e066c2d34c4ccf5fee",
            "93cd2a146c2dfffefdfcfbfaf9f8f7f6f5f4f3f2f1f0efeeedecebeae9e8e7e6",
            "e5e4e3e2e1e0001ffffffffffffe001fffffffffffff7fffffffffffffff001f",
            "fffffffffffd001ffffffffffffe7fffffffffffffff7fffffffffffffff7fff",
            "ffffffffffff7fffffffffffffff",
        ),
        MAX_WIDTH_SIGNATURE,
        concat!(
            r#"{"version":1,"evidence":"aggregate_counters","endpoint_id":"76543210-fedc-4ba9-b654-3201fedcba98","#,
            r#""sequence":9223372036854775807,"interval_start_ms":9007199254740989,"interval_end_ms":9007199254740990,"#,
            r#""rx_packets":9223372036854775807,"tx_packets":9223372036854775807,"#,
            r#""rx_bytes":9223372036854775807,"tx_bytes":9223372036854775807,"#,
            r#""signature":"3046022100b2ce74cb44b7f5a3cce260356c42dade0b3b5e8a6fcb1f3d8bb0a3f43846bd57"#,
            r#"022100b88c2d381bf832526c6603b5846cb6f3fbb75d77dd8b8df566bdc8f1eff85a25"}"#,
        ),
    );
}

fn must_not_sign(_: &[u8; ENDPOINT_COUNTER_TRANSCRIPT_BYTES]) -> Result<Vec<u8>, ()> {
    panic!("invalid input reached the signer")
}

#[test]
fn rejects_noncanonical_uuids_before_signing() {
    let scope = scope();
    for invalid in [
        EndpointCounterScope { installation_id: "00112233-4455-4677-8899-AABBCCDDEEFF", ..scope },
        EndpointCounterScope { workspace_id: "10213243_5465-4787-98a9-bacbdcedfe0f", ..scope },
        EndpointCounterScope { organization_id: "f0e1d2c3-b4a5-4697-c879-6a5b4c3d2e1f", ..scope },
        EndpointCounterScope { endpoint_id: "76543210-fedc-4ba9-b654-3201fedcba-8", ..scope },
    ] {
        let result = EndpointCounterFrame::prepare(&invalid, &challenge(invalid), AGGREGATE, must_not_sign);
        assert_eq!(result.err(), Some(EndpointCounterWireError::InvalidScope));
    }
}

#[test]
fn rejects_a_challenge_for_another_scope_or_key_before_signing() {
    let scope = scope();
    for other in [
        EndpointCounterScope { installation_id: scope.workspace_id, ..scope },
        EndpointCounterScope { workspace_id: scope.installation_id, ..scope },
        EndpointCounterScope { organization_id: scope.endpoint_id, ..scope },
        EndpointCounterScope { endpoint_id: scope.organization_id, ..scope },
        EndpointCounterScope { key_fingerprint: [0xa5; 32], ..scope },
    ] {
        let result = EndpointCounterFrame::prepare(&scope, &challenge(other), AGGREGATE, must_not_sign);
        assert_eq!(result.err(), Some(EndpointCounterWireError::ChallengeScopeMismatch));
    }
}

#[test]
fn rejects_invalid_challenge_times_and_aggregate_bounds_before_signing() {
    let scope = scope();
    let challenge = challenge(scope);
    for invalid in [
        EndpointCounterChallenge { issued_at_ms: challenge.expires_at_ms, ..challenge },
        EndpointCounterChallenge { expires_at_ms: MAX_TIMESTAMP_MS + 1, ..challenge },
    ] {
        let result = EndpointCounterFrame::prepare(&scope, &invalid, AGGREGATE, must_not_sign);
        assert_eq!(result.err(), Some(EndpointCounterWireError::InvalidChallenge));
    }

    let oversized = MAX_INTEGER + 1;
    for invalid in [
        EndpointCounterAggregate { sequence: 0, ..AGGREGATE },
        EndpointCounterAggregate { sequence: oversized, ..AGGREGATE },
        EndpointCounterAggregate { interval_start_ms: AGGREGATE.interval_end_ms, ..AGGREGATE },
        EndpointCounterAggregate { interval_end_ms: MAX_TIMESTAMP_MS + 1, ..AGGREGATE },
        EndpointCounterAggregate { rx_packets: oversized, ..AGGREGATE },
        EndpointCounterAggregate { tx_packets: oversized, ..AGGREGATE },
        EndpointCounterAggregate { rx_bytes: oversized, ..AGGREGATE },
        EndpointCounterAggregate { tx_bytes: oversized, ..AGGREGATE },
    ] {
        let result = EndpointCounterFrame::prepare(&scope, &challenge, invalid, must_not_sign);
        assert_eq!(result.err(), Some(EndpointCounterWireError::InvalidAggregate));
    }
}

#[test]
fn rejects_malformed_and_oversize_signatures_and_redacts_signer_errors() {
    let scope = scope();
    let challenge = challenge(scope);
    for signature in [
        vec![],
        hex_bytes("3007020101020101"),
        hex_bytes("3006020180020101"),
        hex_bytes("300702020001020101"),
        hex_bytes("300702010102010100"),
        vec![0; 73],
        vec![0; MAX_ENDPOINT_COUNTER_REPORT_BYTES + 1],
    ] {
        let result = EndpointCounterFrame::prepare(&scope, &challenge, AGGREGATE, |_| Ok::<_, ()>(signature));
        assert_eq!(result.err(), Some(EndpointCounterWireError::InvalidSignature));
    }

    let result = EndpointCounterFrame::prepare(&scope, &challenge, AGGREGATE, |_| {
        Err("synthetic signer diagnostic")
    });
    assert_eq!(result.err(), Some(EndpointCounterWireError::SigningFailed));
}
