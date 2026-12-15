//! [INPUT]: Uses Serde and the local engine's v1 simulation contract.
//! [OUTPUT]: Provides typed preview, manual isolation, bounded path changes, cancel, and advisory confirmation.
//! [POS]: Validates simulation selectors and retained path identities before renderer projection.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{fmt, marker::PhantomData};

use serde::{de, Deserialize, Deserializer, Serialize};

const MAX_PATH_CHANGES: usize = 50;
const MAX_PATH_ASSETS: usize = 7;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CounterfactualRequest {
    #[serde(deserialize_with = "deserialize_version")]
    pub(crate) schema_version: u32,
    #[serde(deserialize_with = "deserialize_snapshot_id")]
    pub(crate) snapshot_id: String,
    pub(crate) operation: CounterfactualPreviewOperation,
    #[serde(deserialize_with = "deserialize_target_id")]
    pub(crate) target_id: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CounterfactualBrokerRequest {
    #[serde(deserialize_with = "deserialize_version")]
    pub(crate) schema_version: u32,
    #[serde(deserialize_with = "deserialize_run_id")]
    pub(crate) run_id: String,
    #[serde(deserialize_with = "deserialize_snapshot_id")]
    pub(crate) snapshot_id: String,
    pub(crate) operation: CounterfactualPreviewOperation,
    #[serde(deserialize_with = "deserialize_target_id")]
    pub(crate) target_id: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CounterfactualCancelRequest {
    #[serde(deserialize_with = "deserialize_run_id")]
    pub(crate) run_id: String,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum CounterfactualOperation {
    RemoveRecordedExposure,
    BlockRecordedConnection,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum CounterfactualPreviewOperation {
    RemoveRecordedExposure,
    BlockRecordedConnection,
    IsolateRecordedAsset,
}

#[derive(Deserialize, Serialize)]
pub(crate) struct CounterfactualPreviewResponse {
    #[serde(deserialize_with = "deserialize_version")]
    pub(crate) schema_version: u32,
    #[serde(deserialize_with = "deserialize_snapshot_id")]
    pub(crate) snapshot_id: String,
    pub(crate) operation: CounterfactualPreviewOperation,
    #[serde(deserialize_with = "deserialize_target_id")]
    pub(crate) target_id: String,
    #[serde(deserialize_with = "deserialize_comparison")]
    pub(crate) comparison: CounterfactualComparison,
    pub(crate) recommendation: Option<CounterfactualRecommendation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) advisory_review: Option<AdvisoryReviewOffer>,
}

impl CounterfactualPreviewResponse {
    pub(crate) fn valid_manual_scope(&self) -> bool {
        if self.operation != CounterfactualPreviewOperation::IsolateRecordedAsset {
            return self.recommendation.as_ref().is_none_or(|item| {
                item.kind != CounterfactualRecommendationKind::ReviewRecordedAssetIsolation
            });
        }
        if self.advisory_review.is_some() {
            return false;
        }
        let Some(changes) = &self.comparison.path_changes else {
            return false;
        };
        if changes.as_ref().is_some_and(|rows| {
            rows.iter().any(|row| {
                !row.before.asset_ids.contains(&self.target_id)
                    || row
                        .after
                        .as_ref()
                        .is_some_and(|path| path.asset_ids.contains(&self.target_id))
            })
        }) {
            return false;
        }
        match (self.comparison.removed_pairs, &self.recommendation) {
            (None | Some(0), None) => true,
            (Some(removed), Some(item)) => {
                removed > 0
                    && item.kind == CounterfactualRecommendationKind::ReviewRecordedAssetIsolation
                    && item.snapshot_id == self.snapshot_id
                    && item.target_id == self.target_id
                    && item.removed_pairs == removed
            }
            _ => false,
        }
    }
}

#[derive(Deserialize, Serialize)]
pub(crate) struct CounterfactualComparison {
    pub(crate) status: CounterfactualComparisonStatus,
    pub(crate) baseline_pairs: u32,
    pub(crate) scenario_pairs: u32,
    pub(crate) removed_pairs: Option<u32>,
    pub(crate) baseline_exposure_cents: Option<String>,
    pub(crate) scenario_exposure_cents: Option<String>,
    pub(crate) exposure_reduction_cents: Option<String>,
    pub(crate) loss_fraction_bps: Option<u16>,
    #[serde(
        default,
        deserialize_with = "deserialize_path_changes",
        skip_serializing_if = "Option::is_none"
    )]
    path_changes: Option<Option<Vec<PathChange>>>,
}

impl CounterfactualComparison {
    fn has_consistent_paths(&self) -> bool {
        let Some(changes) = &self.path_changes else {
            return true;
        };
        let Some(changes) = changes else {
            return self.status == CounterfactualComparisonStatus::Partial
                && self.removed_pairs.is_none();
        };
        if self.status != CounterfactualComparisonStatus::Complete
            || changes.len() > MAX_PATH_CHANGES
        {
            return false;
        }
        let removed = changes.iter().filter(|row| row.after.is_none()).count() as u32;
        let rerouted = changes.len() as u32 - removed;
        self.removed_pairs == Some(removed)
            && changes.len() as u32 <= self.baseline_pairs
            && rerouted <= self.scenario_pairs
            && changes.iter().all(PathChange::valid)
            && changes
                .windows(2)
                .all(|pair| pair[0].before.endpoints() < pair[1].before.endpoints())
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PathChange {
    #[serde(deserialize_with = "deserialize_object")]
    before: ComparisonPath,
    #[serde(deserialize_with = "deserialize_optional_path")]
    after: Option<ComparisonPath>,
}

impl PathChange {
    fn valid(&self) -> bool {
        self.before.valid()
            && self.after.as_ref().is_none_or(|after| {
                after.valid()
                    && after.endpoints() == self.before.endpoints()
                    && after.asset_ids != self.before.asset_ids
            })
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ComparisonPath {
    asset_ids: Vec<String>,
    connection_ids: Vec<String>,
}

impl ComparisonPath {
    fn valid(&self) -> bool {
        (2..=MAX_PATH_ASSETS).contains(&self.asset_ids.len())
            && self.connection_ids.len() == self.asset_ids.len() - 1
            && simple_id_path(&self.asset_ids)
            && simple_id_path(&self.connection_ids)
    }

    fn endpoints(&self) -> (Option<&str>, Option<&str>) {
        (
            self.asset_ids.first().map(String::as_str),
            self.asset_ids.last().map(String::as_str),
        )
    }
}

fn simple_id_path(ids: &[String]) -> bool {
    ids.iter()
        .enumerate()
        .all(|(index, id)| (1..=128).contains(&id.chars().count()) && !ids[..index].contains(id))
}

fn deserialize_comparison<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<CounterfactualComparison, D::Error> {
    let comparison: CounterfactualComparison = Deserialize::deserialize(deserializer)?;
    if !comparison.has_consistent_paths() {
        return Err(de::Error::custom("Invalid simulation path changes"));
    }
    Ok(comparison)
}

fn deserialize_path_changes<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Option<Vec<PathChange>>>, D::Error> {
    let changes = Option::<Vec<Object<PathChange>>>::deserialize(deserializer)?
        .map(|rows| rows.into_iter().map(|row| row.0).collect());
    Ok(Some(changes))
}

fn deserialize_optional_path<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<ComparisonPath>, D::Error> {
    Option::<Object<ComparisonPath>>::deserialize(deserializer).map(|path| path.map(|path| path.0))
}

struct Object<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserialize_object(deserializer).map(Self)
    }
}

fn deserialize_object<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<T, D::Error> {
    struct ObjectVisitor<T>(PhantomData<T>);

    impl<'de, T: Deserialize<'de>> de::Visitor<'de> for ObjectVisitor<T> {
        type Value = T;

        fn expecting(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
            output.write_str("a named simulation path object")
        }

        fn visit_map<A: de::MapAccess<'de>>(self, access: A) -> Result<T, A::Error> {
            T::deserialize(de::value::MapAccessDeserializer::new(access))
        }
    }

    deserializer.deserialize_map(ObjectVisitor(PhantomData))
}

#[derive(Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum CounterfactualComparisonStatus {
    Complete,
    Partial,
}

#[derive(Deserialize, Serialize)]
pub(crate) struct CounterfactualRecommendation {
    pub(crate) kind: CounterfactualRecommendationKind,
    #[serde(deserialize_with = "deserialize_snapshot_id")]
    pub(crate) snapshot_id: String,
    #[serde(deserialize_with = "deserialize_target_id")]
    pub(crate) target_id: String,
    pub(crate) removed_pairs: u32,
}

#[derive(Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum CounterfactualRecommendationKind {
    ReviewRecordedExposure,
    ReviewConnectionPolicy,
    ReviewRecordedAssetIsolation,
}

#[derive(Deserialize, Serialize)]
pub(crate) struct AdvisoryReviewOffer {
    #[serde(deserialize_with = "deserialize_run_id")]
    proposal_id: String,
    #[serde(deserialize_with = "deserialize_target_id")]
    finding_id: String,
    #[serde(deserialize_with = "deserialize_target_id")]
    asset_id: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AdvisoryReviewRequest {
    #[serde(deserialize_with = "deserialize_run_id")]
    pub(crate) proposal_id: String,
    pub(crate) decision: AdvisoryDecision,
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AdvisoryDecision {
    Reviewed,
    Dismissed,
}

impl AdvisoryDecision {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Reviewed => "Mark reviewed",
            Self::Dismissed => "Dismiss proposal",
        }
    }
}

#[derive(Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum AdvisoryReviewPreparation {
    Pending { binding: AdvisoryReviewBinding },
    Committed { record: AdvisoryReviewRecord },
    Conflict,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AdvisoryReviewBinding {
    #[serde(deserialize_with = "deserialize_run_id")]
    proposal_id: String,
    decision: AdvisoryDecision,
    #[serde(deserialize_with = "deserialize_advisory_id")]
    finding_id: String,
    #[serde(deserialize_with = "deserialize_advisory_id")]
    target_id: String,
    #[serde(deserialize_with = "deserialize_snapshot_id")]
    snapshot_id: String,
    operation_id: CounterfactualOperation,
    #[serde(deserialize_with = "deserialize_snapshot_id")]
    pub(crate) evidence_digest: String,
}

impl AdvisoryReviewBinding {
    pub(crate) fn matches_request(&self, request: &AdvisoryReviewRequest) -> bool {
        self.proposal_id == request.proposal_id && self.decision == request.decision
    }

    pub(crate) fn confirmation(&self) -> String {
        let (scenario, target_kind) = match self.operation_id {
            CounterfactualOperation::RemoveRecordedExposure => {
                ("Remove recorded exposure", "Asset")
            }
            CounterfactualOperation::BlockRecordedConnection => {
                ("Block recorded connection", "Connection")
            }
        };
        format!(
            "{} for finding {}?\n\nSimulated change  {scenario}\n{target_kind}  {}\nSnapshot  {}\n\nThis saves a local decision about the preview.",
            self.decision.label(), self.finding_id, self.target_id, self.snapshot_id,
        )
    }
}

#[derive(Deserialize, Serialize)]
pub(crate) struct AdvisoryReviewRecord {
    #[serde(deserialize_with = "deserialize_run_id")]
    pub(crate) proposal_id: String,
    pub(crate) decision: AdvisoryDecision,
    #[serde(deserialize_with = "deserialize_target_id")]
    finding_id: String,
    #[serde(deserialize_with = "deserialize_target_id")]
    target_id: String,
    #[serde(deserialize_with = "deserialize_snapshot_id")]
    snapshot_id: String,
    #[serde(deserialize_with = "deserialize_snapshot_id", skip_serializing)]
    evidence_digest: String,
    operation_id: CounterfactualOperation,
    decided_at_ms: u64,
}

impl AdvisoryReviewRecord {
    pub(crate) fn matches_request(&self, request: &AdvisoryReviewRequest) -> bool {
        self.proposal_id == request.proposal_id && self.decision == request.decision
    }

    pub(crate) fn matches_binding(&self, binding: &AdvisoryReviewBinding) -> bool {
        self.proposal_id == binding.proposal_id
            && self.decision == binding.decision
            && self.finding_id == binding.finding_id
            && self.target_id == binding.target_id
            && self.snapshot_id == binding.snapshot_id
            && self.operation_id == binding.operation_id
            && self.evidence_digest == binding.evidence_digest
    }
}

#[derive(Deserialize, Serialize)]
pub(crate) struct AdvisoryReviewPage {
    records: Vec<AdvisoryReviewRecord>,
    next_cursor: Option<String>,
}

fn deserialize_version<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u32, D::Error> {
    let version = u32::deserialize(deserializer)?;
    if version != 1 {
        return Err(de::Error::custom("Unsupported simulation schema version"));
    }
    Ok(version)
}

fn deserialize_run_id<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    let id = String::deserialize(deserializer)?;
    if !is_lower_hex_id(&id, 32) {
        return Err(de::Error::custom("Invalid simulation run ID"));
    }
    Ok(id)
}

fn deserialize_snapshot_id<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    let id = String::deserialize(deserializer)?;
    if !is_lower_hex_id(&id, 64) {
        return Err(de::Error::custom("Invalid simulation snapshot ID"));
    }
    Ok(id)
}

fn deserialize_target_id<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    let id = String::deserialize(deserializer)?;
    if !(1..=128).contains(&id.chars().count()) {
        return Err(de::Error::custom("Invalid simulation target ID"));
    }
    Ok(id)
}

fn deserialize_advisory_id<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    let id = String::deserialize(deserializer)?;
    if !(1..=128).contains(&id.len())
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        return Err(de::Error::custom("Invalid advisory record ID"));
    }
    Ok(id)
}

pub(crate) fn is_lower_hex_id(id: &str, length: usize) -> bool {
    id.len() == length
        && id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn comparison() -> Value {
        json!({
            "status": "complete", "baseline_pairs": 4, "scenario_pairs": 3, "removed_pairs": 1,
            "baseline_exposure_cents": null, "scenario_exposure_cents": null,
            "exposure_reduction_cents": null, "loss_fraction_bps": null,
            "path_changes": [
                {"before": {"asset_ids": ["a", "b"], "connection_ids": ["ab"]}, "after": null},
                {
                    "before": {"asset_ids": ["a", "b", "e"], "connection_ids": ["ab", "be"]},
                    "after": {"asset_ids": ["a", "d", "e"], "connection_ids": ["ad", "de"]}
                }
            ],
        })
    }

    fn preview(comparison: Value) -> Result<CounterfactualPreviewResponse, serde_json::Error> {
        serde_json::from_value(json!({
            "schema_version": 1, "snapshot_id": "b".repeat(64), "operation": "block_recorded_connection",
            "target_id": "ab", "comparison": comparison, "recommendation": null,
        }))
    }

    #[test]
    fn manual_isolation_excludes_the_asset_from_reroutes_and_blocks_advisory_scope() {
        let snapshot = "b".repeat(64);
        let mut wire = json!({
            "schema_version": 1, "snapshot_id": snapshot, "operation": "isolate_recorded_asset",
            "target_id": "b", "comparison": comparison(),
            "recommendation": {"kind":"review_recorded_asset_isolation", "snapshot_id":snapshot,
                               "target_id":"b", "removed_pairs":1},
        });
        let validate = |value: &Value| {
            serde_json::from_value::<CounterfactualPreviewResponse>(value.clone())
                .is_ok_and(|reply| reply.valid_manual_scope())
        };
        assert!(validate(&wire));
        assert!(
            serde_json::from_value::<CounterfactualOperation>(wire["operation"].clone()).is_err()
        );
        wire["advisory_review"] =
            json!({"proposal_id":"a".repeat(32), "asset_id":"b", "finding_id":"f"});
        assert!(!validate(&wire));
        wire.as_object_mut().unwrap().remove("advisory_review");
        wire["recommendation"]["target_id"] = json!("c");
        assert!(!validate(&wire));
        wire["recommendation"]["target_id"] = json!("b");
        wire["comparison"]["path_changes"][1]["after"] = json!({
            "asset_ids":["a","b","d","e"], "connection_ids":["ab","bd","de"],
        });
        assert!(!validate(&wire));
    }

    #[test]
    fn counterfactual_paths_preserve_legacy_omission_partial_null_and_complete_empty() {
        let complete = comparison();
        assert_eq!(
            serde_json::to_value(preview(complete.clone()).unwrap()).unwrap()["comparison"],
            complete
        );
        let mut legacy = complete.clone();
        legacy.as_object_mut().unwrap().remove("path_changes");
        let decoded = serde_json::to_value(preview(legacy).unwrap()).unwrap();
        assert!(decoded["comparison"].get("path_changes").is_none());
        let mut partial = complete.clone();
        partial["status"] = json!("partial");
        partial["removed_pairs"] = Value::Null;
        partial["path_changes"] = Value::Null;
        let decoded = serde_json::to_value(preview(partial.clone()).unwrap()).unwrap();
        assert_eq!(
            decoded["comparison"].get("path_changes"),
            Some(&Value::Null)
        );
        partial["path_changes"] = json!([]);
        assert!(preview(partial).is_err());
        let mut unchanged = complete;
        unchanged["path_changes"] = json!([]);
        unchanged["removed_pairs"] = json!(0);
        unchanged["scenario_pairs"] = json!(4);
        let decoded = serde_json::to_value(preview(unchanged.clone()).unwrap()).unwrap();
        assert_eq!(decoded["comparison"]["path_changes"], json!([]));
        unchanged["path_changes"] = Value::Null;
        assert!(preview(unchanged).is_err());
    }

    #[test]
    fn counterfactual_paths_require_bounded_simple_directed_rows_with_exact_removal_count() {
        for invalid_before in [
            json!({"asset_ids":["a"], "connection_ids":[]}),
            json!({"asset_ids":["a","b","c","d","e","f","g","h"], "connection_ids":["1","2","3","4","5","6","7"]}),
            json!({"asset_ids":["a","b","a"], "connection_ids":["ab","ba"]}),
            json!({"asset_ids":["a","b","e"], "connection_ids":["ab","ab"]}),
            json!({"asset_ids":["a","e"], "connection_ids":[]}),
            json!({"asset_ids":["a","e"], "connection_ids":[""]}),
            json!({"asset_ids":["a","e"], "connection_ids":["🧭".repeat(129)]}),
            json!({"asset_ids":["a","🧭".repeat(129)], "connection_ids":["ab"]}),
            json!({"asset_ids":["a","e"], "connection_ids":["ae"], "asset_labels":[]}),
            json!([["a", "e"], ["ae"]]),
        ] {
            let mut candidate = comparison();
            candidate["path_changes"][1]["before"] = invalid_before;
            assert!(preview(candidate).is_err());
        }
        let mut accepted = comparison();
        accepted["path_changes"][1]["after"]["asset_ids"][1] = json!("🧭".repeat(128));
        assert!(preview(accepted).is_ok());
        for invalid_after in [
            json!({"asset_ids":["a","b","e"], "connection_ids":["other","be"]}),
            json!({"asset_ids":["e","d","a"], "connection_ids":["ed","da"]}),
            json!({"asset_ids":["x","e"], "connection_ids":["xe"]}),
            Value::Null,
        ] {
            let mut candidate = comparison();
            candidate["path_changes"][1]["after"] = invalid_after;
            assert!(preview(candidate).is_err());
        }
        let mut missing_after = comparison();
        missing_after["path_changes"][0]
            .as_object_mut()
            .unwrap()
            .remove("after");
        assert!(preview(missing_after).is_err());
        let mut wrong_count = comparison();
        wrong_count["removed_pairs"] = json!(0);
        assert!(preview(wrong_count).is_err());
    }

    #[test]
    fn counterfactual_paths_reject_unsorted_duplicate_and_oversized_sets() {
        let mut candidate = comparison();
        candidate["path_changes"].as_array_mut().unwrap().reverse();
        assert!(preview(candidate).is_err());
        let mut candidate = comparison();
        let rows = candidate["path_changes"].as_array_mut().unwrap();
        rows[1] = rows[0].clone();
        candidate["removed_pairs"] = json!(2);
        assert!(preview(candidate).is_err());

        let mut candidate = comparison();
        let paths: Vec<Value> = (0..MAX_PATH_CHANGES)
            .map(|index| json!({
                "before": {"asset_ids":["a", format!("z{index:02}")], "connection_ids":[format!("c{index:02}")]},
                "after": null,
            }))
            .collect();
        candidate["path_changes"] = json!(paths);
        candidate["baseline_pairs"] = json!(MAX_PATH_CHANGES);
        candidate["removed_pairs"] = json!(MAX_PATH_CHANGES);
        candidate["scenario_pairs"] = json!(0);
        assert!(preview(candidate.clone()).is_ok());
        candidate["path_changes"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "before": {"asset_ids":["a", "z99"], "connection_ids":["c99"]}, "after": null,
            }));
        candidate["baseline_pairs"] = json!(MAX_PATH_CHANGES + 1);
        candidate["removed_pairs"] = json!(MAX_PATH_CHANGES + 1);
        assert!(preview(candidate).is_err());
    }

    #[test]
    fn advisory_receipt_binds_exact_proposal_and_evidence() {
        let details = json!({
            "proposal_id": "a".repeat(32), "decision": "reviewed", "finding_id": "finding-1",
            "target_id": "asset-1", "snapshot_id": "b".repeat(64), "evidence_digest": "c".repeat(64),
            "operation_id": "remove_recorded_exposure",
        });
        let prepared: AdvisoryReviewPreparation = serde_json::from_value(json!({
            "status": "pending", "binding": details.clone(),
        }))
        .unwrap();
        let AdvisoryReviewPreparation::Pending { binding } = prepared else {
            panic!("pending decision expected")
        };
        let request: AdvisoryReviewRequest = serde_json::from_value(json!({
            "proposal_id": "a".repeat(32), "decision": "reviewed",
        }))
        .unwrap();
        assert!(binding.matches_request(&request));
        assert!(binding.confirmation().contains("finding-1"));

        let mut receipt = details;
        receipt["decided_at_ms"] = json!(100);
        let saved: AdvisoryReviewRecord = serde_json::from_value(receipt.clone()).unwrap();
        assert!(saved.matches_binding(&binding));
        assert!(serde_json::to_value(saved)
            .unwrap()
            .get("evidence_digest")
            .is_none());
        for (field, alternate) in [
            ("target_id", json!("foreign-asset")),
            ("snapshot_id", json!("d".repeat(64))),
            ("evidence_digest", json!("e".repeat(64))),
            ("decision", json!("dismissed")),
        ] {
            let mut mismatch = receipt.clone();
            mismatch[field] = alternate;
            let mismatched: AdvisoryReviewRecord = serde_json::from_value(mismatch).unwrap();
            assert!(!mismatched.matches_binding(&binding), "{field}");
        }
        receipt.as_object_mut().unwrap().remove("decided_at_ms");
        receipt["target_id"] = json!("asset-1\nSecond target");
        assert!(serde_json::from_value::<AdvisoryReviewBinding>(receipt).is_err());
    }
}
