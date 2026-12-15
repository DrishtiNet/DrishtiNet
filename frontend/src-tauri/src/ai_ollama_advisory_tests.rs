//! [INPUT]: Uses synthetic Ollama advisory offers, raw model frames, and broker results.
//! [OUTPUT]: Checks exact schema, scope, aliases, confirmation binding, and advisory receipts.
//! [POS]: Exercises the advisory contract without a daemon, workspace or IPC.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use super::*;

#[test]
fn advisory_deadline_is_exclusive_and_shared_across_phases() {
    let start = Instant::now();
    let deadline = start + ADVISORY_BUDGET;
    assert_eq!(ADVISORY_BUDGET, Duration::from_secs(15));
    assert_eq!(within_deadline(deadline, start), Ok(()));
    assert_eq!(
        within_deadline(deadline, deadline - Duration::from_nanos(1)),
        Ok(())
    );
    assert_eq!(
        within_deadline(deadline, deadline),
        Err("deadline_exceeded")
    );
    assert_eq!(
        within_deadline(deadline, deadline + Duration::from_secs(1)),
        Err("deadline_exceeded")
    );
}

fn selection() -> Selection {
    Selection {
        finding_id: "finding-local".into(),
        asset_id: "asset-local".into(),
        snapshot_id: "a".repeat(64),
    }
}

fn input() -> serde_json::Value {
    json!({
        "schema_version": 1,
        "finding": {"ref":"f1","status":"open"},
        "asset": {"ref":"a1","recorded_exposed":true},
        "connections": [{"ref":"c1","direction":"outgoing"}],
        "eligible_pairs": [
            {"operation_id":"remove_recorded_exposure","target_ref":"a1"},
            {"operation_id":"block_recorded_connection","target_ref":"c1"}
        ],
        "limitation_codes":["product_version_unverified","advisory_pack_unavailable"],
    })
}

fn prepared(value: serde_json::Value) -> serde_json::Result<Prepared> {
    serde_json::from_value(json!({
        "status":"ready", "runtime_generation":5, "evidence_digest":"b".repeat(64),
        "model_input": value,
    }))
    .map(|Object(prepared)| prepared)
}

fn modeled() -> serde_json::Value {
    json!({
        "schema_version":1, "status":"proposal", "operation_id":"block_recorded_connection",
        "target_ref":"c1", "evidence_refs":[{"kind":"finding","ref":"f1"},
            {"kind":"asset","ref":"a1"}, {"kind":"connection","ref":"c1"}],
    })
}

fn reply() -> serde_json::Value {
    json!({
        "status":"proposal","runtime_generation":5,"evidence_digest":"b".repeat(64),
        "finding_id":selection().finding_id, "asset_id":selection().asset_id, "snapshot_id":selection().snapshot_id,
        "operation_id":"block_recorded_connection", "target_id":"connection-local",
        "evidence_refs":[{"kind":"finding","id":"finding-local"},{"kind":"asset","id":"asset-local"},
            {"kind":"connection","id":"connection-local"}],
        "limitation_codes":["product_version_unverified","advisory_pack_unavailable"],
    })
}

#[test]
fn advisory_prompt_projects_only_the_closed_native_alias_schema() {
    let expected = input();
    let prepared_ok = prepared(expected.clone()).unwrap();
    let prompt = prepared_ok.model_input.prompt().unwrap();
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&prompt).unwrap(),
        expected
    );
    assert!(!prompt.contains("finding-local") && !prompt.contains("asset-local"));
    for (field, value) in [
        ("raw_text", json!("arbitrary model instructions")),
        ("finding", json!(["f1", "open"])),
        ("asset", json!({"ref":"a1", "recorded_exposed":null})),
        ("connections", json!([["c1", "outgoing"]])),
        (
            "eligible_pairs",
            json!([{"operation_id":"unoffered","target_ref":"c1"}]),
        ),
        ("limitation_codes", json!(["free_form"])),
    ] {
        let mut unexpected = expected.clone();
        unexpected[field] = value;
        assert!(prepared(unexpected).is_err(), "{field}");
    }
    let mut wrong_alias = expected.clone();
    wrong_alias["connections"][0]["ref"] = json!("private-asset-id");
    wrong_alias["eligible_pairs"][1]["target_ref"] = json!("private-asset-id");
    assert_eq!(
        prepared(wrong_alias).unwrap().model_input.prompt(),
        Err(INVALID_INPUT)
    );
    let mut wrong_candidate = expected;
    wrong_candidate["eligible_pairs"][0]["target_ref"] = json!("c1");
    assert_eq!(
        prepared(wrong_candidate).unwrap().model_input.prompt(),
        Err(INVALID_INPUT)
    );
}

#[test]
fn advisory_confirmation_binds_fresh_generation_digest_and_prompt_bytes() {
    let approved = prepared(input()).unwrap();
    let prompt = approved.scoped_prompt(5).unwrap();
    let mut fresh = prepared(input()).unwrap();
    assert_eq!(approved.revalidate(&fresh, &prompt), Ok(()));
    assert_eq!(fresh.scoped_prompt(6), Err(INVALID_INPUT));
    fresh.runtime_generation = 6;
    assert_eq!(approved.revalidate(&fresh, &prompt), Err("stale_snapshot"));
    fresh.runtime_generation = 5;
    fresh.evidence_digest = "a".repeat(64);
    assert_eq!(approved.revalidate(&fresh, &prompt), Err("stale_snapshot"));
    fresh.evidence_digest = approved.evidence_digest.clone();
    fresh.model_input.connections[0].direction = Direction::Incoming;
    assert_eq!(approved.revalidate(&fresh, &prompt), Err("stale_snapshot"));
}

#[test]
fn advisory_model_output_requires_an_offered_operation_and_exact_alias_refs() {
    let prepared = prepared(input()).unwrap();
    let expected = modeled();
    assert!(model_output(&expected.to_string(), &prepared).is_ok());
    for (field, value) in [
        ("schema_version", json!(2)),
        ("target_ref", json!("c2")),
        ("operation_id", json!("remove_recorded_exposure")),
        (
            "evidence_refs",
            json!([{"kind":"finding","ref":"f1"},{"kind":"asset","ref":"a1"}]),
        ),
        (
            "evidence_refs",
            json!([["finding", "f1"], ["asset", "a1"], ["connection", "c1"]]),
        ),
        (
            "evidence_refs",
            json!([{"kind":"finding","ref":"f1"},{"kind":"asset","ref":"a1"},
            {"kind":"connection","ref":"c1"},{"kind":"connection","ref":"c1"}]),
        ),
        ("instructions", json!("arbitrary instructions")),
    ] {
        let mut changed = expected.clone();
        changed[field] = value;
        assert!(
            model_output(&changed.to_string(), &prepared).is_err(),
            "{field}"
        );
    }
    let too_long = format!("{}{}", expected, " ".repeat(MAX_MODEL_OUTPUT_BYTES));
    assert!(model_output(&too_long, &prepared).is_err());
}

#[test]
fn advisory_reply_binds_model_choice_and_exact_broker_evidence() {
    let prepared = prepared(input()).unwrap();
    let selection = selection();
    let modeled = model_output(&modeled().to_string(), &prepared).unwrap();
    let read = |value| serde_json::from_value::<Object<ProposalResult>>(value).map(|value| value.0);
    assert!(read(reply())
        .unwrap()
        .matches(&selection, &prepared, &modeled));
    for (field, value) in [
        ("runtime_generation", json!(6)),
        ("evidence_digest", json!("c".repeat(64))),
        ("finding_id", json!("different-finding")),
        ("asset_id", json!("different-asset")),
        ("snapshot_id", json!("c".repeat(64))),
        ("operation_id", json!("remove_recorded_exposure")),
        ("target_id", json!("different-target")),
        ("limitation_codes", json!([])),
        (
            "evidence_refs",
            json!([{"kind":"asset","id":"asset-local"},{"kind":"finding","id":"finding-local"},
            {"kind":"connection","id":"connection-local"}]),
        ),
    ] {
        let mut changed = reply();
        changed[field] = value;
        assert!(
            !read(changed)
                .unwrap()
                .matches(&selection, &prepared, &modeled),
            "{field}"
        );
    }
    let mut raw = reply();
    raw["model_output"] = json!("private raw output");
    assert!(read(raw).is_err());
    let declined = model_output(
        r#"{"status":"no_proposal","schema_version":1,"reason":"declined"}"#,
        &prepared,
    )
    .unwrap();
    let mut result = json!({"status":"no_proposal","runtime_generation":5,"evidence_digest":"b".repeat(64),"reason":"declined"});
    assert!(read(result.clone())
        .unwrap()
        .matches(&selection, &prepared, &declined));
    assert!(!read(result.clone())
        .unwrap()
        .matches(&selection, &prepared, &modeled));
    result["reason"] = json!("insufficient_evidence");
    assert!(!read(result)
        .unwrap()
        .matches(&selection, &prepared, &declined));
}

#[test]
fn advisory_broker_frames_only_use_exact_scoped_selectors_and_output() {
    let selection = selection();
    let prepare = serde_json::to_value(BrokerRequest::Prepare {
        selection: &selection,
    })
    .unwrap();
    assert_eq!(
        prepare,
        json!({
            "operation":"prepare","finding_id":selection.finding_id,
            "asset_id":selection.asset_id,"snapshot_id":selection.snapshot_id,
        })
    );
    let digest = "b".repeat(64);
    let text = modeled().to_string();
    let validate = serde_json::to_value(BrokerRequest::Validate {
        selection: &selection,
        evidence_digest: &digest,
        model_output: &text,
    })
    .unwrap();
    assert_eq!(
        validate,
        json!({
            "operation":"validate","finding_id":selection.finding_id,"asset_id":selection.asset_id,
            "snapshot_id":selection.snapshot_id,"evidence_digest":digest,"model_output":text,
        })
    );
}
