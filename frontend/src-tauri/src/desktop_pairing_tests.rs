//! [INPUT]: Uses native pairing session, host and join state fixtures.
//! [OUTPUT]: Verifies snapshot, expiry, generation and address fencing.
//! [POS]: Tests desktop pairing state without native dialogs or a production workspace.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use super::*;

fn joining(expiry: u64) -> Arc<JoinOperation> {
    Arc::new(JoinOperation {
        cancelled: AtomicBool::new(false),
        socket: Mutex::new(None),
        anchor: Mutex::new(None),
        status: Mutex::new(PairingStatus {
            expires_at_ms: Some(expiry),
            fingerprint: Some("ab".repeat(32)),
            ..PairingStatus::new(PairingPhase::Joining)
        }),
    })
}

#[test]
fn replacement_and_retirement_isolate_receipts_and_invitation_expiry() {
    let old = joining(100);
    let mut session = PairingSession {
        generation: Some(4),
        join: Some(old.clone()),
        ..Default::default()
    };
    assert_eq!(session.status(4).expires_at_ms, Some(100));
    assert!(session.status(5).expires_at_ms.is_none());
    session.retire();
    let replacement = joining(200);
    session.generation = Some(4);
    session.join = Some(replacement.clone());
    let id = CommittedEndpointId::from_registry_uuid("e7cb4f0c-102b-43a9-bb14-2d54a3eebcbc")
        .unwrap();
    old.finish(Ok(id));
    assert_eq!(session.status(4).expires_at_ms, Some(200));
    assert!(session.status(4).committed_endpoint_id.is_none());
    replacement.finish(Ok(id));
    assert_eq!(
        serde_json::to_value(session.status(4)).unwrap(),
        serde_json::json!({
            "phase": "paired", "fingerprint": null, "committed_endpoint_id": null, "expires_at_ms": null
        })
    );
    session.retire();
    assert_eq!(
        serde_json::to_value(session.status(4)).unwrap(),
        serde_json::json!({
            "phase": "off", "fingerprint": null, "committed_endpoint_id": null, "expires_at_ms": null
        })
    );
}

#[test]
fn committed_host_keeps_receipt_and_armed_expiry_for_the_same_generation() {
    let id = CommittedEndpointId::from_registry_uuid("e7cb4f0c-102b-43a9-bb14-2d54a3eebcbc")
        .unwrap();
    const EXPIRY: u64 = 1_700_000_300_345;
    let mut session = PairingSession {
        generation: Some(4),
        host_expires_at_ms: Some(EXPIRY),
        fixture: Some(HostFixture {
            status: PairingHostStatus::Off,
            committed: Some(id),
        }),
        ..Default::default()
    };
    assert_eq!(
        serde_json::to_value(session.status(4)).unwrap(),
        serde_json::json!({
            "phase": "paired",
            "fingerprint": null,
            "committed_endpoint_id": id.registry_uuid(),
            "expires_at_ms": EXPIRY,
        })
    );
    assert_eq!(
        serde_json::to_value(session.status(5)).unwrap(),
        serde_json::json!({
            "phase": "off", "fingerprint": null, "committed_endpoint_id": null, "expires_at_ms": null
        })
    );
    for (status, phase) in [
        (PairingHostStatus::Listening, "listening"),
        (PairingHostStatus::Enrolling, "enrolling"),
    ] {
        session.fixture = Some(HostFixture {
            status,
            committed: Some(id),
        });
        assert_eq!(
            serde_json::to_value(session.status(4)).unwrap(),
            serde_json::json!({
                "phase": phase,
                "fingerprint": null,
                "committed_endpoint_id": null,
                "expires_at_ms": EXPIRY,
            })
        );
    }
}

#[test]
fn pairing_address_policy_admits_only_private_ipv4_and_unique_local_ipv6() {
    for address in ["192.168.0.2", "10.0.8.2", "fd01::8"] {
        assert!(lan_address(address.parse().unwrap()));
    }
    for address in [
        "0.0.0.0",
        "127.0.0.1",
        "224.1.0.0",
        "192.0.2.1",
        "::1",
        "fe80::1",
        "::ffff:192.168.0.2",
    ] {
        assert!(!lan_address(address.parse().unwrap()));
    }
}
