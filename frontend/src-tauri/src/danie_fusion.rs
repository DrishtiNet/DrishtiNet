//! [INPUT]: Exact peer credential, retained evidence ID, shadow profile, and cutoff on the active workspace.
//! [OUTPUT]: A typed fusion snapshot or a scoped validation error.
//! [POS]: Reads one fixed prediction operation. Checks source provenance and projected time bounds before renderer delivery.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use tauri::State;

use crate::{
    counterfactual_types::is_lower_hex_id, endpoint_telemetry::unix_ms,
    runtime_status::EngineStatus, sidecar_protocol::IntelligencePost, telemetry_delivery::is_uuid,
    workspace_inspection::read_current,
};

const MAX_UTC_MS: u64 = 253_402_300_799_999;
const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;
const MAX_OFFSET_WIDTH_MS: u64 = 100;
const INVALID: &str = "invalid_fusion_shadow";

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) enum Profile {
    D,
    P,
    G,
    #[serde(rename = "D+P")]
    DP,
    #[serde(rename = "D+G")]
    DG,
    #[serde(rename = "D+P+G")]
    DPG,
}

impl Profile {
    fn components(self) -> &'static [ComponentName] {
        use ComponentName::{D, G, P};
        match self {
            Self::D => &[D],
            Self::P => &[P],
            Self::G => &[G],
            Self::DP => &[D, P],
            Self::DG => &[D, G],
            Self::DPG => &[D, P, G],
        }
    }

    fn contract(self) -> &'static str {
        match self {
            Self::G => "danie-certified-flow-v1",
            Self::DG | Self::DPG => "danie-certified-flow-envelope-v1",
            _ => "danie-certified-counter-v1",
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
enum ComponentName {
    D,
    P,
    G,
}

struct Selection {
    generation: u64,
    endpoint_id: String,
    credential_revision: String,
    evidence_id: String,
    profile: Profile,
    cutoff_ms: u64,
}

impl Selection {
    fn valid(&self, now_ms: u64) -> bool {
        generation(self.generation)
            && uuid(&self.endpoint_id)
            && digest(&self.credential_revision)
            && digest(&self.evidence_id)
            && self.cutoff_ms <= now_ms.min(MAX_UTC_MS)
    }
}

#[derive(Serialize)]
pub(crate) struct FusionShadow {
    runtime_generation: u64,
    #[serde(flatten)]
    snapshot: Snapshot,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    schema: String,
    endpoint_id: String,
    profile: Profile,
    cutoff_ms: u64,
    selected_evidence_id: String,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    target: Option<Observation>,
    clock_alignment: Alignment,
    interval_contract: String,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    flow: Option<Flow>,
    eligibility: BTreeMap<ComponentName, Eligibility>,
    components: BTreeMap<ComponentName, Component>,
    fusion: Fusion,
    calibration_claim: String,
    confirmed_attack: bool,
    snapshot_id: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Alignment {
    ExactFlowEvidence,
    ExactCounterEvidence,
    CertifiedFlowContainsCounter,
    FlowUnaligned,
    NoCertifiedFlow,
    NoCertifiedCounter,
    StaleCounterScope,
    CounterClockIneligible,
    CounterAfterCutoff,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Reason {
    NoCertifiedCounter,
    StaleCounterScope,
    CounterClockIneligible,
    CounterAfterCutoff,
    NoCutoffVisibleComponent,
    NoCurrentFlowGrant,
    IncompatibleFlowCredential,
    AmbiguousFlowWindow,
    NoCutoffVisibleCertifiedFlow,
    IncompatibleBrokerClock,
    IncompleteWindow,
    EmptyCompleteWindow,
    GraphTruncated,
    IncompleteReference,
    InsufficientReference,
    MissingSource,
    PostCutoff,
    CounterOnly,
    MissingWeight,
    ZeroWeight,
    InvalidProbability,
    InvalidScore,
    MissingComponent,
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Coverage {
    ObservedComplete,
    ObservedPartial,
}

#[derive(Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Observation {
    evidence_id: String,
    credential_revision: String,
    authorization_id: String,
    source_session_id: String,
    collection_session_id: String,
    runtime_generation: u64,
    writer_generation: u64,
    policy: String,
    start_ms: u64,
    end_ms: u64,
    outer_start_ms: u64,
    outer_end_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    guaranteed_start_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    guaranteed_end_ms: Option<u64>,
    available_at_ms: u64,
    coverage: Coverage,
    lower_offset_ms: i64,
    upper_offset_ms: i64,
    clock_proof_ids: [String; 2],
}

impl Observation {
    fn valid(&self, selection: &Selection, flow: bool) -> bool {
        let duration = self.end_ms.checked_sub(self.start_ms);
        let timing = if flow {
            duration == Some(5000)
                && self.guaranteed_start_ms.is_some()
                && self.guaranteed_start_ms
                    == self.start_ms.checked_add_signed(self.upper_offset_ms)
                && self.guaranteed_end_ms.is_some()
                && self.guaranteed_end_ms == self.end_ms.checked_add_signed(self.lower_offset_ms)
        } else {
            duration.is_some_and(|duration| (1750..=2250).contains(&duration))
                && self.guaranteed_start_ms.is_none()
                && self.guaranteed_end_ms.is_none()
                && self.coverage == Coverage::ObservedComplete
        };
        timing
            && self.credential_revision == selection.credential_revision
            && digest(&self.evidence_id)
            && uuid(&self.authorization_id)
            && uuid(&self.source_session_id)
            && is_lower_hex_id(&self.collection_session_id, 32)
            && self.runtime_generation == selection.generation
            && generation(self.writer_generation)
            && token(&self.policy)
            && self.end_ms <= MAX_UTC_MS
            && self.lower_offset_ms <= self.upper_offset_ms
            && self.upper_offset_ms.abs_diff(self.lower_offset_ms) <= MAX_OFFSET_WIDTH_MS
            && Some(self.outer_start_ms) == self.start_ms.checked_add_signed(self.lower_offset_ms)
            && Some(self.outer_end_ms) == self.end_ms.checked_add_signed(self.upper_offset_ms)
            && self.outer_end_ms <= self.available_at_ms
            && self.available_at_ms <= selection.cutoff_ms
            && self.clock_proof_ids.iter().all(|proof| digest(proof))
            && self.clock_proof_ids[0] != self.clock_proof_ids[1]
    }

    fn contains_counter(&self, counter: &Self) -> bool {
        self.writer_generation == counter.writer_generation
            && self.authorization_id != counter.authorization_id
            && self.source_session_id != counter.source_session_id
            && self.evidence_id != counter.evidence_id
            && self
                .guaranteed_start_ms
                .is_some_and(|start| start <= counter.outer_start_ms)
            && self
                .guaranteed_end_ms
                .is_some_and(|end| end >= counter.outer_end_ms)
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Eligibility {
    eligible: bool,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    reason: Option<Reason>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Approval {
    evidence_id: String,
    approval_id: String,
    approval_observed_at_ms: u64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Component {
    id: String,
    evidence_id: String,
    score: f64,
    model_digest: String,
    policy: String,
    available_at_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    reference_digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reference_count: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reference_cutoff_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    issuance_commit_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reference: Option<Vec<Approval>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reference_evidence_ids: Option<Vec<String>>,
}

impl Component {
    fn valid(
        &self,
        name: ComponentName,
        target: &Observation,
        flow: Option<&Flow>,
        cutoff_ms: u64,
    ) -> bool {
        if !digest(&self.id)
            || self.evidence_id != target.evidence_id
            || !unit(self.score)
            || !digest(&self.model_digest)
            || !token(&self.policy)
            || self.available_at_ms > cutoff_ms
        {
            return false;
        }
        match name {
            ComponentName::D => {
                self.available_at_ms <= target.available_at_ms
                    && self.reference_digest.as_deref().is_some_and(digest)
                    && self
                        .reference_count
                        .is_some_and(|count| (1..=2048).contains(&count))
                    && self
                        .reference_cutoff_ms
                        .is_some_and(|cutoff| cutoff <= self.available_at_ms)
                    && self.issuance_commit_ms.is_none()
                    && self.reference.is_none()
                    && self.reference_evidence_ids.is_none()
            }
            ComponentName::P => {
                self.issuance_commit_ms
                    .is_some_and(|issuance| issuance <= self.available_at_ms)
                    && self.policy == target.policy
                    && self.reference_digest.is_none()
                    && self.reference_count.is_none()
                    && self.reference_cutoff_ms.is_none()
                    && self.reference_evidence_ids.is_none()
                    && self.issuance_commit_ms.is_some_and(|issuance| {
                        issuance < target.outer_start_ms
                            && self.reference.as_ref().is_some_and(|approvals| {
                                (3..=12).contains(&approvals.len())
                                    && approvals.iter().all(|approval| {
                                        uuid(&approval.approval_id)
                                            && approval.approval_observed_at_ms <= issuance
                                    })
                                    && unique_references(
                                        approvals
                                            .iter()
                                            .map(|approval| approval.evidence_id.as_str()),
                                        &target.evidence_id,
                                    )
                            })
                    })
            }
            ComponentName::G => {
                self.available_at_ms == target.available_at_ms
                    && self.id == target.evidence_id
                    && self.policy == target.policy
                    && self.reference_digest.is_none()
                    && self.reference_count.is_none()
                    && self.issuance_commit_ms.is_none()
                    && self.reference.is_none()
                    && flow.is_some_and(|flow| {
                        flow.state == FlowState::Scored
                            && flow.model_digest == self.model_digest
                            && flow.score == Some(self.score)
                            && self.reference_cutoff_ms == flow.reference_cutoff_ms
                            && self.reference_evidence_ids.as_ref()
                                == Some(&flow.reference_evidence_ids)
                    })
            }
        }
    }
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum FlowState {
    Scored,
    Unavailable,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Flow {
    state: FlowState,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    reason: Option<Reason>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    score: Option<f64>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    target: Option<Observation>,
    reference_evidence_ids: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reference_cutoff_ms: Option<u64>,
    reference_capped: bool,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    reference_gap_count: Option<u8>,
    graph_truncated: bool,
    categories: Vec<Category>,
    model_digest: String,
}

#[derive(Clone, Copy, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
enum TrafficClass {
    InboundTcp,
    InboundUdp,
    OutboundTcp,
    OutboundUdp,
    Other,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Category {
    category: TrafficClass,
    reference_count: u8,
    probability: f64,
    novelty: f64,
    weight: f64,
}

impl Flow {
    fn valid(&self, selection: &Selection) -> bool {
        if !digest(&self.model_digest)
            || self.reference_evidence_ids.len() > 8
            || self.reference_gap_count.is_some_and(|count| count > 7)
            || self.categories.len() > 5
            || self
                .categories
                .iter()
                .map(|row| row.category)
                .collect::<BTreeSet<_>>()
                .len()
                != self.categories.len()
            || self.categories.iter().any(|row| {
                row.reference_count > 8
                    || !unit(row.probability)
                    || !unit(row.novelty)
                    || row.weight != 1.0
            })
        {
            return false;
        }
        let Some(target) = &self.target else {
            return self.state == FlowState::Unavailable
                && self.score.is_none()
                && self.reason.is_some()
                && self.categories.is_empty()
                && self.reference_evidence_ids.is_empty()
                && self.reference_cutoff_ms.is_none();
        };
        if !target.valid(selection, true)
            || self.reference_cutoff_ms != Some(target.outer_start_ms)
            || !unique_references(
                self.reference_evidence_ids.iter().map(String::as_str),
                &target.evidence_id,
            )
        {
            return false;
        }
        match self.state {
            FlowState::Scored => {
                target.coverage == Coverage::ObservedComplete
                    && self.score.is_some_and(unit)
                    && self.reason.is_none()
                    && (3..=8).contains(&self.reference_evidence_ids.len())
                    && !self.categories.is_empty()
                    && !self.graph_truncated
            }
            FlowState::Unavailable => {
                self.score.is_none() && self.reason.is_some() && self.categories.is_empty()
            }
        }
    }
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum FusionState {
    Scored,
    Abstain,
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Role {
    ProductionCandidate,
    Shadow,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Fusion {
    profile: Profile,
    role: Role,
    state: FusionState,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    reason: Option<Reason>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    fused: Option<f64>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    threshold: Option<f64>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    decision: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    schema_version: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    components: Option<Vec<ComponentName>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    weights: Option<Vec<(ComponentName, f64)>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    score_kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    limits: Option<[String; 3]>,
}

impl Fusion {
    fn valid(&self, snapshot: &Snapshot) -> bool {
        let profile = snapshot.profile;
        let expected = profile.components();
        let expected_role = if profile == Profile::D {
            Role::ProductionCandidate
        } else {
            Role::Shadow
        };
        if self.profile != profile
            || self.role != expected_role
            || self.threshold.is_some()
            || self.decision.is_some()
        {
            return false;
        }
        let reason = if matches!(profile, Profile::P | Profile::G) {
            if self.schema_version.is_some()
                || self.components.is_some()
                || self.weights.is_some()
                || self.score_kind.is_some()
                || self.limits.is_some()
            {
                return false;
            }
            snapshot.eligibility[&expected[0]].reason
        } else {
            let contract = self.schema_version == Some(1)
                && self.components.as_deref() == Some(expected)
                && self.weights.as_ref().is_some_and(|weights| {
                    weights.len() == expected.len()
                        && weights
                            .iter()
                            .zip(expected)
                            .all(|((name, weight), expected)| name == expected && *weight == 1.0)
                })
                && self.score_kind.as_deref() == Some("weighted_component_fusion")
                && self.limits.as_ref().is_some_and(|limits| {
                    limits == &["no_attack_probability", "no_certified_detection", "no_agi"]
                });
            if !contract {
                return false;
            }
            Some(Reason::MissingComponent)
        };
        if snapshot.components.len() != expected.len() {
            return self.state == FusionState::Abstain
                && self.fused.is_none()
                && self.reason == reason;
        }
        let mean = snapshot
            .components
            .values()
            .map(|component| component.score)
            .sum::<f64>()
            / expected.len() as f64;
        self.state == FusionState::Scored
            && self.reason.is_none()
            && self
                .fused
                .is_some_and(|fused| unit(fused) && (fused - mean).abs() <= 1e-12)
    }
}

impl Snapshot {
    fn validate(self, selection: &Selection) -> Result<FusionShadow, String> {
        if self.schema != "danie-fusion-shadow-v2"
            || self.endpoint_id != selection.endpoint_id
            || self.selected_evidence_id != selection.evidence_id
            || self.profile != selection.profile
            || self.cutoff_ms != selection.cutoff_ms
            || self.interval_contract != selection.profile.contract()
            || self.calibration_claim != "uncalibrated_shadow"
            || self.confirmed_attack
            || !digest(&self.snapshot_id)
            || !self.scope_valid(selection)
            || !self.components_valid(selection)
            || !self.fusion.valid(&self)
        {
            return Err(INVALID.into());
        }
        Ok(FusionShadow {
            runtime_generation: selection.generation,
            snapshot: self,
        })
    }

    fn scope_valid(&self, selection: &Selection) -> bool {
        let is_flow = self.profile == Profile::G;
        if self.target.as_ref().is_some_and(|target| {
            !target.valid(selection, is_flow) || target.evidence_id != selection.evidence_id
        }) || self
            .flow
            .as_ref()
            .is_some_and(|flow| !flow.valid(selection))
        {
            return false;
        }
        let flow_target = self.flow.as_ref().and_then(|flow| flow.target.as_ref());
        match (self.clock_alignment, self.target.as_ref(), flow_target) {
            (Alignment::ExactFlowEvidence, Some(target), Some(flow)) => is_flow && target == flow,
            (Alignment::NoCertifiedFlow, None, None) => is_flow && self.flow.is_some(),
            (Alignment::ExactCounterEvidence, Some(_), None) => {
                !self.profile.components().contains(&ComponentName::G) && self.flow.is_none()
            }
            (Alignment::CertifiedFlowContainsCounter, Some(counter), Some(flow)) => {
                matches!(self.profile, Profile::DG | Profile::DPG) && flow.contains_counter(counter)
            }
            (Alignment::FlowUnaligned, Some(_), None) => {
                matches!(self.profile, Profile::DG | Profile::DPG) && self.flow.is_some()
            }
            (
                Alignment::NoCertifiedCounter
                | Alignment::StaleCounterScope
                | Alignment::CounterClockIneligible
                | Alignment::CounterAfterCutoff,
                None,
                None,
            ) => !is_flow && self.flow.is_none(),
            _ => false,
        }
    }

    fn components_valid(&self, selection: &Selection) -> bool {
        let expected = self.profile.components();
        if self.eligibility.len() != expected.len()
            || self.components.keys().any(|name| !expected.contains(name))
        {
            return false;
        }
        expected.iter().all(|name| {
            let Some(eligibility) = self.eligibility.get(name) else {
                return false;
            };
            let component = self.components.get(name);
            if eligibility.eligible != component.is_some()
                || eligibility.eligible == eligibility.reason.is_some()
            {
                return false;
            }
            let target = if *name == ComponentName::G {
                let flow = self.flow.as_ref();
                if let Some(flow) = flow {
                    if eligibility.reason != flow.reason
                        || eligibility.eligible != (flow.state == FlowState::Scored)
                    {
                        return false;
                    }
                }
                flow.and_then(|flow| flow.target.as_ref())
            } else {
                self.target.as_ref()
            };
            component.is_none_or(|component| {
                target.is_some_and(|target| {
                    component.valid(*name, target, self.flow.as_ref(), selection.cutoff_ms)
                })
            })
        })
    }
}

fn uuid(value: &str) -> bool {
    is_uuid(value)
        && matches!(value.as_bytes()[19], b'8' | b'9' | b'a' | b'b')
        && !value.bytes().any(|byte| byte.is_ascii_uppercase())
}

fn digest(value: &str) -> bool {
    is_lower_hex_id(value, 64)
}

fn generation(value: u64) -> bool {
    (1..=MAX_SAFE_INTEGER).contains(&value)
}

fn token(value: &str) -> bool {
    (1..=96).contains(&value.len())
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_' | b'.')
        })
}

fn unit(value: f64) -> bool {
    (0.0..=1.0).contains(&value)
}

fn unique_references<'a>(refs: impl Iterator<Item = &'a str>, selected: &str) -> bool {
    let mut seen = BTreeSet::new();
    refs.into_iter()
        .all(|id| digest(id) && id != selected && seen.insert(id))
}

#[tauri::command]
pub(crate) async fn danie_fusion_shadow(
    state: State<'_, EngineStatus>,
    generation: u64,
    endpoint_id: String,
    credential_revision: String,
    evidence_id: String,
    profile: Profile,
    cutoff_ms: u64,
) -> Result<FusionShadow, String> {
    let selection = Selection {
        generation,
        endpoint_id,
        credential_revision,
        evidence_id,
        profile,
        cutoff_ms,
    };
    if !selection.valid(unix_ms().map_err(|_| "fusion_clock_unavailable")?) {
        return Err("invalid_fusion_selector".into());
    }
    let engine = state
        .connection()
        .filter(|engine| engine.allows_pairing())
        .ok_or("fusion_workspace_unavailable")?;
    if engine.generation() != generation {
        return Err("stale_generation".into());
    }
    let request = serde_json::to_vec(&serde_json::json!({
        "operation": "fusion_shadow",
        "endpoint_id": selection.endpoint_id,
        "evidence_id": selection.evidence_id,
        "profile": selection.profile,
        "cutoff_ms": selection.cutoff_ms,
    }))
    .map_err(|_| "invalid_fusion_selector")?;
    let endpoint = selection.endpoint_id.clone();
    let credential = selection.credential_revision.clone();
    let snapshot: Snapshot = read_current(&state, &engine, move |active| {
        let snapshot = active.intelligence_post(IntelligencePost::PredictionStatus, &request)?;
        if !active.list_pairing_peers()?.iter().any(|peer| {
            peer.endpoint_id == endpoint
                && peer.fingerprint == credential
                && peer.revoked_at_ms.is_none()
        }) {
            return Err("stale_fusion_peer".into());
        }
        Ok(snapshot)
    })
    .await?;
    let validated = snapshot.validate(&selection)?;
    state
        .while_current(&engine, || validated)
        .ok_or_else(|| "stale_generation".into())
}

#[cfg(test)]
#[path = "danie_fusion_tests.rs"]
mod tests;
