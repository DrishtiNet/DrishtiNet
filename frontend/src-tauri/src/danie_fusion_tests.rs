//! [INPUT]: Broker-shaped test snapshots for one synthetic enrolled peer and fixed clock.
//! [OUTPUT]: Positive and negative contract tests for the native fusion projection.
//! [POS]: Confirms that fixed IPC cannot substitute a peer, evidence target, interval, or claimed decision.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use serde_json::{json, Value};

use super::*;

const PEER: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const GENERATION: u64 = 4;
const CUTOFF: u64 = 12_000;

fn selection(profile: Profile) -> Selection {
    Selection {
        generation: GENERATION,
        endpoint_id: PEER.into(),
        credential_revision: "a".repeat(64),
        evidence_id: if profile == Profile::G { "c" } else { "b" }.repeat(64),
        profile,
        cutoff_ms: CUTOFF,
    }
}

fn counter() -> Value {
    json!({
        "evidence_id": "b".repeat(64), "credential_revision": "a".repeat(64),
        "authorization_id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaa01",
        "source_session_id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaa02",
        "collection_session_id": "9".repeat(32), "runtime_generation": GENERATION,
        "writer_generation": 3, "policy": "counter-v1", "start_ms": 5000, "end_ms": 7000,
        "outer_start_ms": 4980, "outer_end_ms": 7040, "available_at_ms": 7040,
        "coverage": "observed_complete", "lower_offset_ms": -20, "upper_offset_ms": 40,
        "clock_proof_ids": ["d".repeat(64), "e".repeat(64)],
    })
}

fn flow_target() -> Value {
    json!({
        "evidence_id": "c".repeat(64), "credential_revision": "a".repeat(64),
        "authorization_id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaa03",
        "source_session_id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaa04",
        "collection_session_id": "8".repeat(32), "runtime_generation": GENERATION,
        "writer_generation": 3, "policy": "flow-v1", "start_ms": 4000, "end_ms": 9000,
        "outer_start_ms": 3980, "outer_end_ms": 9040, "available_at_ms": 9042,
        "guaranteed_start_ms": 4040, "guaranteed_end_ms": 8980,
        "coverage": "observed_complete", "lower_offset_ms": -20, "upper_offset_ms": 40,
        "clock_proof_ids": ["1".repeat(64), "2".repeat(64)],
    })
}

fn references() -> Vec<String> {
    ["3", "4", "5"].map(|digit| digit.repeat(64)).to_vec()
}

fn flow() -> Value {
    json!({
        "state": "scored", "reason": null, "score": 0.75, "target": flow_target(),
        "reference_evidence_ids": references(), "reference_cutoff_ms": 3980,
        "reference_capped": false, "reference_gap_count": 0, "graph_truncated": false,
        "categories":[{"category": "outbound_tcp", "reference_count": 1, "probability": 0.25, "novelty": 0.75, "weight": 1.0}],
        "model_digest": "7".repeat(64),
    })
}

fn component(name: ComponentName) -> Value {
    match name {
        ComponentName::D => json!({
            "id": "6".repeat(64), "evidence_id": "b".repeat(64), "score": 0.25,
            "model_digest": "8".repeat(64), "policy": "fixture-v1", "reference_digest": "5".repeat(64),
            "reference_count": 140, "reference_cutoff_ms": 7023, "available_at_ms": 7024,
        }),
        ComponentName::P => {
            let approval = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaa05";
            let references: Vec<Value> = references().into_iter().map(|evidence_id| json!({
                "evidence_id": evidence_id, "approval_id": approval, "approval_observed_at_ms": 1000,
            })).collect();
            json!({
                "id": "6".repeat(64), "evidence_id": "b".repeat(64), "score": 0.5,
                "model_digest": "9".repeat(64), "policy": "counter-v1", "issuance_commit_ms": 3000,
                "reference": references, "available_at_ms": 7030,
            })
        }
        ComponentName::G => json!({
            "id": "c".repeat(64), "evidence_id": "c".repeat(64), "score": 0.75,
            "model_digest": "7".repeat(64), "policy": "flow-v1",
            "reference_evidence_ids": references(), "reference_cutoff_ms": 3980, "available_at_ms": 9042,
        }),
    }
}

fn scored(selection: &Selection) -> Value {
    let profile = selection.profile;
    let expected = profile.components();
    let mut components = BTreeMap::new();
    let mut eligibility = BTreeMap::new();
    for name in expected {
        components.insert(name, component(*name));
        eligibility.insert(name, json!({"eligible": true, "reason": null}));
    }
    let mean = components
        .values()
        .map(|component| component["score"].as_f64().unwrap())
        .sum::<f64>()
        / components.len() as f64;
    let role = if profile == Profile::D {
        "production_candidate"
    } else {
        "shadow"
    };
    let mut fusion = json!({
        "profile": profile, "role": role, "state": "scored", "reason": null, "fused": mean,
        "threshold": null, "decision": null,
    });
    if !matches!(profile, Profile::G | Profile::P) {
        fusion["schema_version"] = json!(1);
        fusion["components"] = json!(expected);
        fusion["weights"] = json!(expected.iter().map(|name| (*name, 1.0)).collect::<Vec<_>>());
        fusion["score_kind"] = json!("weighted_component_fusion");
        fusion["limits"] = json!(["no_attack_probability", "no_certified_detection", "no_agi"]);
    }
    let alignment = match profile {
        Profile::G => "exact_flow_evidence",
        Profile::DG | Profile::DPG => "certified_flow_contains_counter",
        _ => "exact_counter_evidence",
    };
    json!({
        "schema": "danie-fusion-shadow-v2", "endpoint_id": PEER, "profile": profile,
        "cutoff_ms": selection.cutoff_ms, "selected_evidence_id": selection.evidence_id,
        "target": if profile == Profile::G { flow_target() } else { counter() },
        "clock_alignment": alignment, "interval_contract": profile.contract(),
        "flow": if expected.contains(&ComponentName::G) { flow() } else { Value::Null },
        "eligibility": eligibility, "components": components, "fusion": fusion,
        "calibration_claim": "uncalibrated_shadow", "confirmed_attack": false,
        "snapshot_id": "7".repeat(64),
    })
}

fn project(value: Value, selection: &Selection) -> Result<Value, String> {
    let snapshot: Snapshot = serde_json::from_value(value).map_err(|_| INVALID.to_owned())?;
    serde_json::to_value(snapshot.validate(selection)?).map_err(|_| INVALID.to_owned())
}

#[test]
fn accepts_the_six_exact_shadow_profiles() {
    for profile in [
        Profile::D,
        Profile::P,
        Profile::G,
        Profile::DP,
        Profile::DG,
        Profile::DPG,
    ] {
        let selection = selection(profile);
        assert!(selection.valid(CUTOFF));
        let reply = project(scored(&selection), &selection).unwrap();
        assert_eq!(reply["runtime_generation"], GENERATION);
        assert_eq!(reply["selected_evidence_id"], selection.evidence_id);
        assert_eq!(reply["fusion"]["state"], "scored");
        assert_eq!(reply["calibration_claim"], "uncalibrated_shadow");
    }
}

#[test]
fn accepts_named_abstentions_with_or_without_retained_flow() {
    let selection = selection(Profile::DPG);
    let mut reply = scored(&selection);
    reply["components"].as_object_mut().unwrap().remove("G");
    reply["eligibility"]["G"] = json!({"eligible": false, "reason": "no_current_flow_grant"});
    reply["clock_alignment"] = "flow_unaligned".into();
    reply["fusion"]["state"] = "abstain".into();
    reply["fusion"]["reason"] = "missing_component".into();
    reply["fusion"]["fused"] = Value::Null;
    reply["flow"]["state"] = "unavailable".into();
    reply["flow"]["reason"] = "no_current_flow_grant".into();
    reply["flow"]["target"] = Value::Null;
    reply["flow"]["score"] = Value::Null;
    reply["flow"]["reference_evidence_ids"] = json!([]);
    reply["flow"]["categories"] = json!([]);
    reply["flow"]["reference_gap_count"] = Value::Null;
    reply["flow"]
        .as_object_mut()
        .unwrap()
        .remove("reference_cutoff_ms");
    assert!(project(reply, &selection).is_ok());

    let selection = self::selection(Profile::G);
    let mut reply = scored(&selection);
    reply["target"]["coverage"] = "observed_partial".into();
    reply["flow"]["target"]["coverage"] = "observed_partial".into();
    reply["eligibility"]["G"] = json!({"eligible": false, "reason": "incomplete_window"});
    reply["components"] = json!({});
    reply["flow"]["state"] = "unavailable".into();
    reply["flow"]["reason"] = "incomplete_window".into();
    reply["flow"]["score"] = Value::Null;
    reply["flow"]["reference_evidence_ids"] = json!([]);
    reply["flow"]["categories"] = json!([]);
    reply["flow"]["reference_gap_count"] = Value::Null;
    reply["fusion"]["state"] = "abstain".into();
    reply["fusion"]["reason"] = "incomplete_window".into();
    reply["fusion"]["fused"] = Value::Null;
    assert!(project(reply, &selection).is_ok());
}

#[test]
fn rejects_stale_scope_bad_intervals_and_promoted_decisions() {
    let selection = selection(Profile::DPG);
    let baseline = scored(&selection);
    let changes = [
        (
            "/endpoint_id",
            json!("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaa08"),
        ),
        ("/selected_evidence_id", json!("f".repeat(64))),
        ("/target/runtime_generation", json!(GENERATION + 1)),
        ("/target/credential_revision", json!("f".repeat(64))),
        ("/target/upper_offset_ms", json!(i64::MAX)),
        ("/target/outer_end_ms", json!(8000)),
        ("/target/available_at_ms", json!(CUTOFF + 1)),
        ("/flow/target/writer_generation", json!(4)),
        ("/flow/target/guaranteed_start_ms", json!(7800)),
        ("/flow/target/coverage", json!("observed_partial")),
        ("/components/G/reference_cutoff_ms", json!(CUTOFF + 1)),
        (
            "/components/P/reference/0/approval_observed_at_ms",
            json!(CUTOFF + 1),
        ),
        ("/components/D/model_digest", json!("secret")),
        ("/components/D/evidence_id", json!("c".repeat(64))),
        ("/eligibility/D/eligible", json!(false)),
        ("/fusion/fused", json!(0.8)),
        ("/fusion/decision", json!("threshold_met")),
        ("/fusion/threshold", json!(0.3)),
        ("/confirmed_attack", json!(true)),
        ("/calibration_claim", json!("promoted")),
    ];
    for (path, replacement) in changes {
        let mut document = baseline.clone();
        *document.pointer_mut(path).unwrap() = replacement;
        assert!(project(document, &selection).is_err(), "{path}");
    }
    let mut document = baseline.clone();
    document["flow"].as_object_mut().unwrap().remove("target");
    assert!(project(document, &selection).is_err());
    let mut document = baseline;
    document["components"]["D"]["undeclared"] = json!({"raw": "unexpected"});
    assert!(project(document, &selection).is_err());
}
