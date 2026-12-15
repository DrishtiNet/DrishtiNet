//! [INPUT]: Synthetic owned asset selectors, ranges and advisory receipts.
//! [OUTPUT]: Checks the typed request schema, native input digest and response provenance.
//! [POS]: Exercises package review binding without opening a dialog or reading a workspace.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use serde_json::{json, Value};

use super::*;

fn request() -> Value {
    json!({
        "generation": 7,
        "asset_id": "owned-asset",
        "snapshot_id": "a".repeat(64),
        "package_name": "@scope/package",
        "version": "1.2.3",
    })
}

fn review() -> Value {
    json!({
        "status": "reviewed",
        "runtime_generation": 7,
        "asset_id": "owned-asset",
        "snapshot_id": "a".repeat(64),
        "observation": {
            "source": "operator_supplied", "ecosystem": "npm", "package_name": "@scope/package",
            "version": "1.2.3", "reviewed_at_ms": 1767240000000u64,
        },
        "pack": {
            "pack_id": "offline.fixture", "revision": "9223372036854775807", "signing_key_id": "release-1",
            "payload_sha256": "b".repeat(64), "status": "stale", "range_source_sha256": "c".repeat(64),
        },
        "advisories": [{"cve_id": "CVE-2026-1234", "applicability": "range_match"}],
        "truncated": false,
    })
}

#[test]
fn asset_package_selector_accepts_only_canonical_scoped_npm_and_release_triplets() {
    let mut input = request();
    let valid: AssetPackageRequest = serde_json::from_value(input.clone()).unwrap();
    assert!(valid.valid());
    for invalid in [
        "Uppercase",
        "@scope/a/b",
        "@.scope/package",
        ".package",
        "foo bar",
        "",
        "λ",
    ] {
        input["package_name"] = json!(invalid);
        let parsed: AssetPackageRequest = serde_json::from_value(input.clone()).unwrap();
        assert!(!parsed.valid(), "accepted {invalid}");
    }
    input = request();
    for invalid in [
        "01.2.3",
        "1.2",
        "1.2.3.4",
        "1.2.3+build",
        "1.2.3-rc",
        "1.2.1000000000",
    ] {
        input["version"] = json!(invalid);
        let parsed: AssetPackageRequest = serde_json::from_value(input.clone()).unwrap();
        assert!(!parsed.valid(), "accepted {invalid}");
    }
    input["version"] = json!("999999999.0.9");
    assert!(serde_json::from_value::<AssetPackageRequest>(input.clone())
        .unwrap()
        .valid());
    input["version"] = Value::Null;
    assert!(serde_json::from_value::<AssetPackageRequest>(input.clone())
        .unwrap()
        .valid());
    input.as_object_mut().unwrap().remove("version");
    assert!(serde_json::from_value::<AssetPackageRequest>(input).is_err());
}

#[test]
fn asset_package_frame_keeps_paths_and_generation_outside_the_wire_body() {
    let request: AssetPackageRequest = serde_json::from_value(request()).unwrap();
    let frame: Value = serde_json::from_slice(&request.broker_frame(b"[]").unwrap()).unwrap();
    assert_eq!(
        frame,
        json!({
            "asset_id": "owned-asset", "snapshot_id": "a".repeat(64), "package_name": "@scope/package",
            "version": "1.2.3", "range_source_b64": "W10=",
        })
    );

    let mut injected = serde_json::to_value(frame).unwrap();
    injected["generation"] = json!(7);
    assert!(serde_json::from_value::<AssetPackageRequest>(injected).is_err());
}

#[test]
fn asset_package_review_rejects_scope_substitution_and_unverified_associations() {
    let request: AssetPackageRequest = serde_json::from_value(request()).unwrap();
    let digest = "c".repeat(64);
    let original = review();
    let valid: AssetPackageReview = serde_json::from_value(original.clone()).unwrap();
    assert!(valid.matches_request(&request, &digest));
    for (pointer, substitute) in [
        ("/runtime_generation", json!(6)),
        ("/asset_id", json!("other-asset")),
        ("/snapshot_id", json!("d".repeat(64))),
        ("/observation/package_name", json!("other-package")),
        ("/observation/version", json!("2.0.0")),
        ("/pack/range_source_sha256", json!("d".repeat(64))),
        ("/pack/revision", json!("09")),
        ("/pack/payload_sha256", json!("abc")),
        ("/advisories/0/cve_id", json!("CVE-2026-1")),
        ("/truncated", json!(true)),
    ] {
        let mut changed = original.clone();
        *changed.pointer_mut(pointer).unwrap() = substitute;
        let result: AssetPackageReview = serde_json::from_value(changed).unwrap();
        assert!(
            !result.matches_request(&request, &digest),
            "accepted {pointer}"
        );
    }
    let mut different_source = original.clone();
    different_source["observation"]["source"] = json!("observed");
    assert!(serde_json::from_value::<AssetPackageReview>(different_source).is_err());
    let mut duplicated = original;
    duplicated["advisories"]
        .as_array_mut()
        .unwrap()
        .push(review()["advisories"][0].clone());
    let result: AssetPackageReview = serde_json::from_value(duplicated).unwrap();
    assert!(!result.matches_request(&request, &digest));
}

#[test]
fn asset_package_version_unknown_cannot_claim_a_range_match() {
    let mut selector = request();
    selector["version"] = Value::Null;
    let selector: AssetPackageRequest = serde_json::from_value(selector).unwrap();
    let mut checked = review();
    checked["observation"]["version"] = Value::Null;
    let mismatched: AssetPackageReview = serde_json::from_value(checked.clone()).unwrap();
    let digest = "c".repeat(64);
    assert!(!mismatched.matches_request(&selector, &digest));
    checked["advisories"][0]["applicability"] = json!("version_unknown");
    let valid: AssetPackageReview = serde_json::from_value(checked).unwrap();
    assert!(valid.matches_request(&selector, &digest));
}
