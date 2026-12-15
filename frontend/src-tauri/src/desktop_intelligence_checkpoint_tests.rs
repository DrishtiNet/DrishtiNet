//! [INPUT]: Uses synthetic saved checkpoint selectors, paths and valuation replies.
//! [OUTPUT]: Checks native replay framing, exact saved scope, path bounds and decimal valuation fields.
//! [POS]: Exercises the native serialization boundary without opening the workspace or connecting to the engine.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use serde_json::{json, Value};

use super::{checkpoint_frame, CheckpointRead, CheckpointReplay};

const SNAPSHOT_ID: &str = "abcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcd";

fn path(source: &str, target: &str) -> Value {
    json!({ "source_id": source, "target_id": target, "asset_ids": [source, target] })
}

fn replay() -> Value {
    json!({
        "metadata": {
            "snapshot_id": SNAPSHOT_ID, "saved_at_ms": 1_800_000_000_000u64, "observed_at_ms": null,
            "node_count": 3, "edge_count": 2, "nodes_truncated": false, "edges_truncated": false,
        },
        "reachability": {
            "paths": [path("source-1", "target"), path("source-2", "target")], "truncated": false,
        },
        "financial": {
            "currency": "USD", "loss_fraction_bps": 10000, "quantified_targets": 1,
            "unvalued_targets": 0, "exposure_cents": "9007199254740993",
        },
    })
}

#[test]
fn checkpoint_frame_preserves_the_legacy_body_and_adds_only_the_explicit_replay_flag() {
    for (replay, expected) in [
        (false, json!({ "snapshot_id": SNAPSHOT_ID })),
        (true, json!({ "snapshot_id": SNAPSHOT_ID, "replay": true })),
    ] {
        let frame = checkpoint_frame(SNAPSHOT_ID, replay).unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&frame).unwrap(), expected);
        for invalid in [
            SNAPSHOT_ID[..63].to_owned(),
            SNAPSHOT_ID.to_uppercase(),
            format!("{SNAPSHOT_ID}\n"),
        ] {
            assert_eq!(
                checkpoint_frame(&invalid, replay),
                Err("invalid_snapshot_id".into())
            );
        }
    }
}

#[test]
fn checkpoint_replay_round_trips_the_exact_saved_reply() {
    let wire = replay();
    let reply: CheckpointReplay = serde_json::from_value(wire.clone()).unwrap();
    assert!(reply.matches_checkpoint(SNAPSHOT_ID));
    assert!(!reply.matches_checkpoint(&"f".repeat(64)));
    assert_eq!(
        serde_json::to_value(CheckpointRead::Replay(reply)).unwrap(),
        wire
    );
}

#[test]
fn checkpoint_replay_rejects_invalid_paths_and_limits_the_number_of_pairs() {
    for paths in [
        json!([path("source-1", "source-1")]),
        json!([path("source-1", "target"), path("source-1", "target")]),
        json!([path("source-2", "target"), path("source-1", "target")]),
        json!([{"source_id":"source-1", "target_id":"target", "asset_ids":["other", "target"]}]),
        json!([{"source_id":"source-1", "target_id":"target",
                "asset_ids":["source-1", "1", "2", "3", "4", "5", "6", "target"]}]),
        json!([{"source_id":"source-1", "target_id":"target",
                "asset_ids":["source-1", "middle", "middle", "target"]}]),
    ] {
        let mut wire = replay();
        wire["reachability"]["paths"] = paths;
        let reply: CheckpointReplay = serde_json::from_value(wire).unwrap();
        assert!(!reply.matches_checkpoint(SNAPSHOT_ID));
    }

    for pair_count in [50, 51] {
        let mut wire = replay();
        wire["metadata"]["node_count"] = json!(pair_count + 1);
        wire["metadata"]["edge_count"] = json!(pair_count);
        wire["reachability"]["paths"] = json!((0..pair_count)
            .map(|index| path("source", &format!("target-{index:02}")))
            .collect::<Vec<_>>());
        wire["financial"]["unvalued_targets"] = json!(pair_count - 1);
        let reply: CheckpointReplay = serde_json::from_value(wire).unwrap();
        assert_eq!(reply.matches_checkpoint(SNAPSHOT_ID), pair_count == 50);
    }
}

#[test]
fn checkpoint_replay_requires_canonical_saved_amounts_for_distinct_targets() {
    let original = replay();
    for (pointer, substitute) in [
        ("/metadata/saved_at_ms", json!(8_640_000_000_000_001u64)),
        ("/financial/currency", json!("EUR")),
        ("/financial/loss_fraction_bps", json!(9999)),
        ("/financial/quantified_targets", json!(2)),
        ("/financial/unvalued_targets", json!(1)),
        ("/financial/exposure_cents", Value::Null),
        ("/financial/exposure_cents", json!("09007199254740993")),
        ("/financial/exposure_cents", json!("+10")),
        ("/financial/exposure_cents", json!("1".repeat(23))),
    ] {
        let mut changed = original.clone();
        *changed.pointer_mut(pointer).unwrap() = substitute;
        let reply: CheckpointReplay = serde_json::from_value(changed).unwrap();
        assert!(!reply.matches_checkpoint(SNAPSHOT_ID), "accepted {pointer}");
    }

    let mut zero = original.clone();
    zero["financial"]["exposure_cents"] = json!("0");
    let valid_zero: CheckpointReplay = serde_json::from_value(zero).unwrap();
    assert!(valid_zero.matches_checkpoint(SNAPSHOT_ID));

    let mut unpriced = original;
    unpriced["financial"]["quantified_targets"] = json!(0);
    unpriced["financial"]["unvalued_targets"] = json!(1);
    let wrong_amount: CheckpointReplay = serde_json::from_value(unpriced.clone()).unwrap();
    assert!(!wrong_amount.matches_checkpoint(SNAPSHOT_ID));
    unpriced["financial"]["exposure_cents"] = Value::Null;
    let valid_unpriced: CheckpointReplay = serde_json::from_value(unpriced).unwrap();
    assert!(valid_unpriced.matches_checkpoint(SNAPSHOT_ID));
}

#[test]
fn checkpoint_replay_rejects_malformed_native_reply_fields() {
    for (pointer, substitute) in [
        ("/metadata/observed_at_ms", json!(99)),
        ("/reachability/truncated", json!(0)),
        ("/reachability/paths/0/asset_ids", json!(["source-1", 0])),
        ("/financial/exposure_cents", json!(9007199254740993u64)),
    ] {
        let mut changed = replay();
        *changed.pointer_mut(pointer).unwrap() = substitute;
        assert!(serde_json::from_value::<CheckpointReplay>(changed).is_err());
    }
    let mut unrelated = replay();
    unrelated["financial"]["actual_loss_cents"] = json!("10");
    assert!(serde_json::from_value::<CheckpointReplay>(unrelated).is_err());
}
