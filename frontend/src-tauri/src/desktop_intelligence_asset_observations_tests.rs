//! [INPUT]: Uses synthetic native attestation selectors, offers, receipts, and history pages.
//! [OUTPUT]: Verifies field binding, approval expiry, and read-only receipt recovery semantics.
//! [POS]: Tests the package observation projection without opening native dialogs or a workspace.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use super::*;

fn selection() -> Selection {
    Selection {
        asset_id: "asset-1".into(),
        snapshot_id: "1".repeat(64),
        package_name: "@owned/app".into(),
        version: Some("1.2.3".into()),
        observed_at_ms: Some(1_700_000_000_123),
    }
}

fn offer() -> Value {
    let selection = selection();
    json!({
        "approval_id": "2".repeat(32),
        "proposal_digest": "3".repeat(64),
        "asset_id": selection.asset_id,
        "snapshot_id": selection.snapshot_id,
        "source": "operator_attested",
        "ecosystem": "npm",
        "package_name": selection.package_name,
        "version": selection.version,
        "observed_at_ms": selection.observed_at_ms,
        "reviewed_at_ms": 1_700_000_000_456u64,
        "expires_at_ms": 1_700_000_120_456u64,
        "runtime_generation": 7,
    })
}

fn row() -> Value {
    let mut row = offer().as_object().unwrap().clone();
    row.remove("expires_at_ms");
    row.remove("runtime_generation");
    row.insert("committed_runtime_generation".into(), json!(7));
    row.insert("saved_at_ms".into(), json!(1_700_000_000_789u64));
    Value::Object(row)
}

#[test]
fn binds_every_operator_field_and_the_active_approval_window() {
    let valid: Offer = serde_json::from_value(offer()).unwrap();
    let selection = selection();
    assert!(selection.valid());
    assert!(valid.matches(&selection, 7));
    assert!(!valid.matches(&selection, 8));
    assert!(valid.current(Instant::now(), valid.reviewed_at_ms));
    assert!(!valid.current(Instant::now(), valid.reviewed_at_ms - 1));
    assert!(!valid.current(Instant::now(), valid.expires_at_ms));
    assert!(valid.confirmation().contains("2023-11-14T22:13:20.123Z"));
    for (key, replacement) in [
        ("approval_id", json!("2".repeat(31))),
        ("proposal_digest", json!("A".repeat(64))),
        ("asset_id", json!("asset-2")),
        ("snapshot_id", json!("0".repeat(64))),
        ("package_name", json!("@owned/other")),
        ("version", Value::Null),
        ("observed_at_ms", Value::Null),
        ("expires_at_ms", json!(1_700_000_120_457u64)),
    ] {
        let mut substituted = offer();
        substituted[key] = replacement;
        let substituted: Offer = serde_json::from_value(substituted).unwrap();
        assert!(!substituted.matches(&selection, 7), "{key}");
    }
}

#[test]
fn requires_explicit_unknowns_and_rejects_extra_reply_fields() {
    let mut unknown = offer();
    unknown["observed_at_ms"] = Value::Null;
    unknown["version"] = Value::Null;
    let unknown_offer: Offer = serde_json::from_value(unknown.clone()).unwrap();
    let selection = Selection {
        version: None,
        observed_at_ms: None,
        ..selection()
    };
    assert!(unknown_offer.matches(&selection, 7));
    assert!(unknown_offer
        .confirmation()
        .contains("Version: Unknown\nObserved at: Unknown"));
    for key in ["version", "observed_at_ms"] {
        let mut omitted = unknown.clone();
        omitted.as_object_mut().unwrap().remove(key);
        assert!(serde_json::from_value::<Offer>(omitted).is_err());
    }
    unknown["inventory_claim"] = json!(true);
    assert!(serde_json::from_value::<Offer>(unknown).is_err());
    assert!(serde_json::from_value::<Receipt>(json!({"runtime_generation": 7})).is_err());
}

#[test]
fn exact_commit_or_uncertain_with_only_the_original_ticket() {
    let offer: Offer = serde_json::from_value(offer()).unwrap();
    let accepted = commit_outcome(Ok(row()), &offer, offer.ticket()).unwrap();
    assert_eq!(
        serde_json::to_value(accepted).unwrap(),
        json!({"status":"recorded", "record":row()})
    );
    let expected = json!({
        "status": "uncertain",
        "approval_id": offer.approval_id,
        "proposal_digest": offer.proposal_digest,
    });
    for (key, replacement) in [
        ("approval_id", json!("4".repeat(32))),
        ("proposal_digest", json!("4".repeat(64))),
        ("asset_id", json!("another-owned-asset")),
        ("snapshot_id", json!("0".repeat(64))),
        ("package_name", json!("@owned/other")),
        ("version", Value::Null),
        ("observed_at_ms", Value::Null),
        ("reviewed_at_ms", json!(1_700_000_000_455u64)),
        ("saved_at_ms", json!(1_700_000_120_456u64)),
        ("committed_runtime_generation", json!(8)),
        ("source", json!("inventory")),
        ("ecosystem", json!("pip")),
    ] {
        let mut replaced = row();
        replaced[key] = replacement;
        let response = commit_outcome(Ok(replaced), &offer, offer.ticket()).unwrap();
        assert_eq!(serde_json::to_value(response).unwrap(), expected, "{key}");
    }
    let lost = commit_outcome(Err("transport_failed".into()), &offer, offer.ticket()).unwrap();
    assert_eq!(serde_json::to_value(lost).unwrap(), expected);
    let rejected = commit_outcome(Err(STALE_APPROVAL.into()), &offer, offer.ticket());
    assert_eq!(rejected.err().as_deref(), Some(STALE_APPROVAL));
}

#[test]
fn checks_receipts_with_the_current_read_generation_and_original_selector() {
    let offer: Offer = serde_json::from_value(offer()).unwrap();
    let ticket = offer.ticket();
    let stored: Receipt =
        serde_json::from_value(json!({"runtime_generation": 1, "record":row()})).unwrap();
    assert!(stored.matches(1, &ticket));
    assert!(!stored.matches(7, &ticket));
    let other = Ticket {
        proposal_digest: "4".repeat(64),
        ..offer.ticket()
    };
    assert!(!stored.matches(1, &other));
    let missing: Receipt =
        serde_json::from_value(json!({"runtime_generation":1, "record":null})).unwrap();
    assert!(missing.matches(1, &ticket));
    assert_eq!(
        ticket.fields("receipt"),
        json!({
            "operation": "receipt", "approval_id": ticket.approval_id, "proposal_digest": ticket.proposal_digest,
        })
    );
}

#[test]
fn validates_page_scope_bounds_and_lossless_descending_cursor() {
    for invalid in ["0", "01", "+1", "1\n", "9223372036854775808"] {
        assert!(cursor(invalid).is_none());
    }
    assert_eq!(cursor("9223372036854775807"), Some(i64::MAX));
    let rows = (1..=PAGE_SIZE)
        .map(|sequence| {
            let mut row = row();
            row["approval_id"] = json!(format!("{sequence:032x}"));
            row
        })
        .collect::<Vec<_>>();
    let mut valid = json!({
        "runtime_generation": 1, "asset_id": "asset-1", "cutoff_ms": null,
        "items": rows, "next": "9007199254740993",
    });
    let decode = |value| serde_json::from_value::<History>(value).unwrap();
    let page = decode(valid.clone());
    assert!(page.matches(1, "asset-1", Some(9_007_199_254_740_994)));
    assert!(!page.matches(1, "asset-1", Some(9_007_199_254_740_993)));
    assert!(!page.matches(2, "asset-1", None));
    assert!(!page.matches(1, "asset-2", None));
    valid["items"][0]["asset_id"] = json!("asset-2");
    assert!(!decode(valid.clone()).matches(1, "asset-1", None));
    valid["items"][0] = valid["items"][1].clone();
    assert!(!decode(valid.clone()).matches(1, "asset-1", None));
    valid["items"].as_array_mut().unwrap().truncate(1);
    assert!(!decode(valid.clone()).matches(1, "asset-1", None));
    valid["next"] = Value::Null;
    assert!(decode(valid).matches(1, "asset-1", None));
}
