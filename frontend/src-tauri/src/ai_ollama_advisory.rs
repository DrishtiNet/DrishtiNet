//! [INPUT]: Uses a selected local finding, exact model and broker-issued alias projection.
//! [OUTPUT]: Returns a scoped advisory choice validated by the broker or a closed no-proposal reason.
//! [POS]: Requires native consent before provider I/O and retains only typed local advisory data.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{
    collections::HashSet,
    fmt,
    marker::PhantomData,
    sync::{atomic::Ordering, Arc},
    time::{Duration, Instant},
};

use serde::{de, Deserialize, Deserializer, Serialize};
use tauri::{Manager, State, WebviewWindow};

use crate::{
    byok_workspace::ollama_audit_scope,
    counterfactual_types::{is_lower_hex_id, CounterfactualOperation},
    gemini_audit::dispatch_ollama_advisory,
    ollama_http::MAX_ADVISORY_CONTENT_BYTES,
    runtime_status::EngineStatus,
    sidecar_supervisor::ReadyEngine,
    workspace_inspection::read_current,
};

use super::{
    approve, async_runtime, json, Action, Failure, OllamaProvider, Work, MODEL_MISSING, UNAVAILABLE,
};

const WORKSPACE_UNAVAILABLE: Failure = "advisory_workspace_unavailable";
const ADVISORY_UNAVAILABLE: Failure = "advisory_unavailable";
const INVALID_INPUT: Failure = "invalid_advisory_input";
const INVALID_OUTPUT: Failure = "invalid_output";
const MAX_MODEL_OUTPUT_BYTES: usize = MAX_ADVISORY_CONTENT_BYTES;
const ADVISORY_BUDGET: Duration = Duration::from_secs(15);
const MAX_SAFE_GENERATION: u64 = (1 << 53) - 1;
const MAX_REFS: usize = 8;
const MAX_CANDIDATES: usize = 8;

const SYSTEM: &str = "Select one defensive, read-only what-if review from eligible_pairs in the supplied local evidence. Return only a JSON object matching the schema. Use the exact offered operation and target alias and include the finding, asset, and chosen target aliases as evidence with their correct kinds. If the supplied evidence cannot support a choice, return no_proposal. Do not include explanations, instructions, commands, or additional fields.";

#[derive(Serialize)]
struct Selection {
    finding_id: String,
    asset_id: String,
    snapshot_id: String,
}

impl Selection {
    fn valid(&self) -> bool {
        valid_id(&self.finding_id)
            && valid_id(&self.asset_id)
            && is_lower_hex_id(&self.snapshot_id, 64)
    }
}

fn valid_id(value: &str) -> bool {
    (1..=128).contains(&value.chars().count())
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum ReadyStatus {
    Ready,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Prepared {
    #[serde(rename = "status")]
    _status: ReadyStatus,
    runtime_generation: u64,
    evidence_digest: String,
    #[serde(deserialize_with = "object")]
    model_input: ModelInput,
}

impl Prepared {
    fn scoped_prompt(&self, generation: u64) -> Result<String, Failure> {
        if self.runtime_generation != generation || !is_lower_hex_id(&self.evidence_digest, 64) {
            return Err(INVALID_INPUT);
        }
        self.model_input.prompt()
    }

    fn revalidate(&self, fresh: &Self, approved_prompt: &str) -> Result<(), Failure> {
        if fresh.evidence_digest != self.evidence_digest
            || fresh.scoped_prompt(self.runtime_generation).as_deref() != Ok(approved_prompt)
        {
            return Err("stale_snapshot");
        }
        Ok(())
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ModelInput {
    schema_version: u8,
    #[serde(deserialize_with = "object")]
    finding: Finding,
    #[serde(deserialize_with = "object")]
    asset: Asset,
    #[serde(deserialize_with = "objects")]
    connections: Vec<Connection>,
    #[serde(deserialize_with = "objects")]
    eligible_pairs: Vec<Pair>,
    limitation_codes: Vec<Limitation>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Finding {
    #[serde(rename = "ref")]
    alias: String,
    status: FindingStatus,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum FindingStatus {
    Open,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Asset {
    #[serde(rename = "ref")]
    alias: String,
    #[serde(
        default,
        deserialize_with = "present_bool",
        skip_serializing_if = "Option::is_none"
    )]
    recorded_exposed: Option<bool>,
}

fn present_bool<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<bool>, D::Error> {
    bool::deserialize(deserializer).map(Some)
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Connection {
    #[serde(rename = "ref")]
    alias: String,
    direction: Direction,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Direction {
    Incoming,
    Outgoing,
    #[serde(rename = "self")]
    SelfLink,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Pair {
    operation_id: CounterfactualOperation,
    target_ref: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Limitation {
    ProductVersionUnverified,
    AdvisoryPackUnavailable,
    ExposureUnknown,
    NodesTruncated,
    EdgesTruncated,
    PathsTruncated,
    CounterCoverageUnavailable,
    CandidateCap,
}

impl ModelInput {
    fn prompt(&self) -> Result<String, Failure> {
        let exposure = usize::from(self.asset.recorded_exposed == Some(true));
        let graph_refs = self.eligible_pairs.get(exposure..).ok_or(INVALID_INPUT)?;
        let limitation_set: HashSet<_> = self.limitation_codes.iter().copied().collect();
        if self.schema_version != 1
            || self.finding.alias != "f1"
            || self.asset.alias != "a1"
            || !(1..=MAX_CANDIDATES).contains(&self.eligible_pairs.len())
            || self.connections.len() != graph_refs.len()
            || limitation_set.len() != self.limitation_codes.len()
            || !limitation_set.contains(&Limitation::ProductVersionUnverified)
            || !limitation_set.contains(&Limitation::AdvisoryPackUnavailable)
            || limitation_set.contains(&Limitation::ExposureUnknown)
                != self.asset.recorded_exposed.is_none()
            || (exposure == 1
                && !pair_matches(
                    &self.eligible_pairs[0],
                    CounterfactualOperation::RemoveRecordedExposure,
                    "a1",
                ))
            || !self.connections.iter().zip(graph_refs).enumerate().all(
                |(index, (connection, pair))| {
                    connection.alias == format!("c{}", index + 1)
                        && pair_matches(
                            pair,
                            CounterfactualOperation::BlockRecordedConnection,
                            &connection.alias,
                        )
                },
            )
        {
            return Err(INVALID_INPUT);
        }
        let prompt = serde_json::to_string(self).map_err(|_| INVALID_INPUT)?;
        if prompt.len() > super::MAX_PROMPT_BYTES {
            return Err(INVALID_INPUT);
        }
        Ok(prompt)
    }

    fn accepts(&self, output: &ModelOutput) -> bool {
        let ModelOutput::Proposal {
            operation_id,
            target_ref,
            evidence_refs,
            ..
        } = output
        else {
            return output.version() == 1;
        };
        if output.version() != 1
            || !(2..=MAX_REFS).contains(&evidence_refs.len())
            || !self
                .eligible_pairs
                .iter()
                .any(|pair| pair_matches(pair, *operation_id, target_ref))
        {
            return false;
        }
        let mut seen = HashSet::with_capacity(evidence_refs.len());
        evidence_refs.iter().all(|item| {
            seen.insert(item.alias.as_str())
                && match item.kind {
                    RefKind::Finding => item.alias == "f1",
                    RefKind::Asset => item.alias == "a1",
                    RefKind::Connection => self
                        .connections
                        .iter()
                        .any(|connection| connection.alias == item.alias),
                }
        }) && ["f1", "a1", target_ref.as_str()]
            .into_iter()
            .all(|required| seen.contains(required))
    }
}

fn pair_matches(pair: &Pair, operation: CounterfactualOperation, target: &str) -> bool {
    pair.operation_id == operation && pair.target_ref == target
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum RefKind {
    Finding,
    Asset,
    Connection,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AliasRef {
    kind: RefKind,
    #[serde(rename = "ref")]
    alias: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum NoProposalReason {
    InsufficientEvidence,
    Declined,
}

#[derive(Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
enum ModelOutput {
    Proposal {
        schema_version: u8,
        operation_id: CounterfactualOperation,
        target_ref: String,
        #[serde(deserialize_with = "objects")]
        evidence_refs: Vec<AliasRef>,
    },
    NoProposal {
        schema_version: u8,
        reason: NoProposalReason,
    },
}

impl ModelOutput {
    fn version(&self) -> u8 {
        match self {
            Self::Proposal { schema_version, .. } | Self::NoProposal { schema_version, .. } => {
                *schema_version
            }
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct EvidenceRef {
    kind: RefKind,
    id: String,
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
enum ProposalResult {
    Proposal {
        runtime_generation: u64,
        evidence_digest: String,
        finding_id: String,
        asset_id: String,
        snapshot_id: String,
        operation_id: CounterfactualOperation,
        target_id: String,
        #[serde(deserialize_with = "objects")]
        evidence_refs: Vec<EvidenceRef>,
        limitation_codes: Vec<Limitation>,
    },
    NoProposal {
        runtime_generation: u64,
        evidence_digest: String,
        reason: NoProposalReason,
    },
}

impl ProposalResult {
    fn matches(&self, selection: &Selection, prepared: &Prepared, output: &ModelOutput) -> bool {
        match (self, output) {
            (
                Self::Proposal {
                    runtime_generation,
                    evidence_digest,
                    finding_id,
                    asset_id,
                    snapshot_id,
                    operation_id,
                    target_id,
                    evidence_refs,
                    limitation_codes,
                },
                ModelOutput::Proposal {
                    operation_id: expected_operation,
                    evidence_refs: aliases,
                    ..
                },
            ) => {
                let mut seen = HashSet::new();
                *runtime_generation == prepared.runtime_generation
                    && evidence_digest == &prepared.evidence_digest
                    && finding_id == &selection.finding_id
                    && asset_id == &selection.asset_id
                    && snapshot_id == &selection.snapshot_id
                    && operation_id == expected_operation
                    && limitation_codes == &prepared.model_input.limitation_codes
                    && valid_id(target_id)
                    && evidence_refs.len() == aliases.len()
                    && evidence_refs.iter().zip(aliases).all(|(item, alias)| {
                        item.kind == alias.kind
                            && valid_id(&item.id)
                            && seen.insert((item.kind, item.id.as_str()))
                    })
                    && seen.contains(&(RefKind::Finding, finding_id.as_str()))
                    && seen.contains(&(RefKind::Asset, asset_id.as_str()))
                    && match operation_id {
                        CounterfactualOperation::RemoveRecordedExposure => target_id == asset_id,
                        CounterfactualOperation::BlockRecordedConnection => {
                            seen.contains(&(RefKind::Connection, target_id.as_str()))
                        }
                    }
            }
            (
                Self::NoProposal {
                    runtime_generation,
                    evidence_digest,
                    reason,
                },
                ModelOutput::NoProposal {
                    reason: selected, ..
                },
            ) => {
                *runtime_generation == prepared.runtime_generation
                    && evidence_digest == &prepared.evidence_digest
                    && reason == selected
            }
            _ => false,
        }
    }
}

#[derive(Serialize)]
pub(crate) struct OllamaProposal {
    model: String,
    digest: String,
    result: ProposalResult,
}

fn output_schema() -> serde_json::Value {
    json!({
        "type": "object",
        "oneOf": [
            {
                "type":"object","additionalProperties":false,
                "properties":{
                    "schema_version":{"const":1},"status":{"const":"proposal"},
                    "operation_id":{"enum":["remove_recorded_exposure","block_recorded_connection"]},
                    "target_ref":{"enum":["a1","c1","c2","c3","c4","c5","c6","c7","c8"]},
                    "evidence_refs":{"type":"array","minItems":2,"maxItems":8,"items":{
                        "type":"object","additionalProperties":false,"required":["kind","ref"],
                        "properties":{
                            "kind":{"enum":["finding","asset","connection"]},
                            "ref":{"enum":["f1","a1","c1","c2","c3","c4","c5","c6","c7","c8"]}
                        }
                    }}
                },
                "required":["schema_version","status","operation_id","target_ref","evidence_refs"]
            },{
                "type":"object","additionalProperties":false,
                "properties":{"schema_version":{"const":1},"status":{"const":"no_proposal"},
                    "reason":{"enum":["insufficient_evidence","declined"]}},
                "required":["schema_version","status","reason"]
            }
        ]
    })
}

fn model_output(raw: &str, prepared: &Prepared) -> Result<ModelOutput, Failure> {
    if !(1..=MAX_MODEL_OUTPUT_BYTES).contains(&raw.len()) {
        return Err(INVALID_OUTPUT);
    }
    let Object(output) =
        serde_json::from_str::<Object<ModelOutput>>(raw).map_err(|_| INVALID_OUTPUT)?;
    if !prepared.model_input.accepts(&output) {
        return Err(INVALID_OUTPUT);
    }
    Ok(output)
}

#[derive(Serialize)]
#[serde(tag = "operation", rename_all = "snake_case")]
enum BrokerRequest<'a> {
    Prepare {
        #[serde(flatten)]
        selection: &'a Selection,
    },
    Validate {
        #[serde(flatten)]
        selection: &'a Selection,
        evidence_digest: &'a str,
        model_output: &'a str,
    },
}

fn current(state: &EngineStatus, engine: &Arc<ReadyEngine>, work: &Work) -> Result<(), Failure> {
    work.checkpoint()?;
    crate::desktop_features::ensure_current(state, engine).map_err(|_| WORKSPACE_UNAVAILABLE)
}

fn within_deadline(deadline: Instant, now: Instant) -> Result<(), Failure> {
    if now >= deadline {
        return Err("deadline_exceeded");
    }
    Ok(())
}

fn authorized(
    state: &EngineStatus,
    engine: &Arc<ReadyEngine>,
    work: &Work,
    deadline: Instant,
) -> Result<(), Failure> {
    current(state, engine, work)?;
    within_deadline(deadline, Instant::now())
}

async fn call<T: de::DeserializeOwned>(
    state: &EngineStatus,
    engine: &Arc<ReadyEngine>,
    work: &Work,
    request: BrokerRequest<'_>,
    deadline: Instant,
) -> Result<T, Failure> {
    authorized(state, engine, work, deadline)?;
    let frame = serde_json::to_vec(&request).map_err(|_| INVALID_INPUT)?;
    let operation = Arc::clone(&work.active);
    let response = read_current(state, engine, move |active| {
        active.ollama_advisory_before(&frame, deadline, &|| {
            operation.cancelled.load(Ordering::Acquire)
        })
    })
    .await;
    authorized(state, engine, work, deadline)?;
    response
        .map(|reply: Object<T>| reply.0)
        .map_err(|error| match error.as_str() {
            INVALID_INPUT => INVALID_INPUT,
            INVALID_OUTPUT => INVALID_OUTPUT,
            "cancelled" => "cancelled",
            "deadline_exceeded" => "deadline_exceeded",
            "stale_snapshot" => "stale_snapshot",
            _ => ADVISORY_UNAVAILABLE,
        })
}

struct Object<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        object(deserializer).map(Self)
    }
}

fn object<'de, T: Deserialize<'de>, D: Deserializer<'de>>(deserializer: D) -> Result<T, D::Error> {
    struct ObjectVisitor<T>(PhantomData<T>);

    impl<'de, T: Deserialize<'de>> de::Visitor<'de> for ObjectVisitor<T> {
        type Value = T;

        fn expecting(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
            output.write_str("a named Ollama advisory object")
        }

        fn visit_map<A: de::MapAccess<'de>>(self, map: A) -> Result<T, A::Error> {
            T::deserialize(de::value::MapAccessDeserializer::new(map))
        }
    }

    deserializer.deserialize_map(ObjectVisitor(PhantomData))
}

fn objects<'de, T: Deserialize<'de>, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<T>, D::Error> {
    Vec::<Object<T>>::deserialize(deserializer)
        .map(|all| all.into_iter().map(|item| item.0).collect())
}

#[tauri::command]
pub(crate) async fn ai_ollama_propose(
    window: WebviewWindow,
    provider: State<'_, OllamaProvider>,
    state: State<'_, EngineStatus>,
    generation: u64,
    finding_id: String,
    asset_id: String,
    snapshot_id: String,
    request_id: String,
) -> Result<OllamaProposal, Failure> {
    let selection = Selection {
        finding_id,
        asset_id,
        snapshot_id,
    };
    if !selection.valid()
        || !is_lower_hex_id(&request_id, 32)
        || !(1..=MAX_SAFE_GENERATION).contains(&generation)
    {
        return Err(INVALID_INPUT);
    }
    let engine = state
        .connection()
        .filter(|engine| {
            window.label() == "main" && engine.generation() == generation && engine.allows_pairing()
        })
        .ok_or(WORKSPACE_UNAVAILABLE)?;
    let work = provider.begin_work(Action::Propose, None, Some(request_id))?;
    // Own the native sheet and operation until cancellation or an exact result is settled.
    async_runtime::spawn(async move { propose(&window, &engine, work, &selection).await })
        .await
        .map_err(|_| UNAVAILABLE)?
}

async fn propose(
    window: &WebviewWindow,
    engine: &Arc<ReadyEngine>,
    work: Work,
    selection: &Selection,
) -> Result<OllamaProposal, Failure> {
    let state = window.state::<EngineStatus>();
    let prepared: Prepared = call(
        &state,
        engine,
        &work,
        BrokerRequest::Prepare { selection },
        Instant::now() + Duration::from_secs(6),
    )
    .await?;
    let prompt = prepared.scoped_prompt(engine.generation())?;
    current(&state, engine, &work)?;
    let model = work.model.as_ref().ok_or(MODEL_MISSING)?;
    approve(window, "Ask local Ollama for an advisory proposal?", format!(
        "Model: {}\nModel digest: {}\nIsolated endpoint: {}\n\nFinding: {:?}\nAsset: {:?}\nSnapshot: {}\nEvidence digest: {}\n\nSend the local model only evidence aliases, coverage and eligible read-only what-if choices. This request does not apply a change.",
        model.name, model.digest, work.endpoint.authority(), selection.finding_id, selection.asset_id,
        selection.snapshot_id, prepared.evidence_digest,
    ), "Ask Local Model").await?;
    let deadline = Instant::now() + ADVISORY_BUDGET;
    authorized(&state, engine, &work, deadline)?;
    let operation = Arc::clone(&work.active);
    let scope = ollama_audit_scope(window, engine, deadline, move || {
        operation.cancelled.load(Ordering::Acquire)
    })
    .await;
    authorized(&state, engine, &work, deadline)?;
    let (root, digest) = scope?;
    let work = Arc::new(work);
    let result = dispatch_ollama_advisory(
        &root,
        &digest,
        deadline,
        approved(
            window, engine, &work, selection, &prepared, prompt, deadline,
        ),
    )
    .await;
    let work = Arc::try_unwrap(work).map_err(|_| UNAVAILABLE)?;
    // Audit and evidence errors leave the provider's existing connection intact.
    if let Err(error) = &result {
        if matches!(
            *error,
            "advisory_audit_unavailable"
                | "advisory_audit_outcome_unavailable"
                | "stale_snapshot"
                | ADVISORY_UNAVAILABLE
                | WORKSPACE_UNAVAILABLE
                | INVALID_INPUT
        ) {
            return Err(*error);
        }
    }
    authorized(&state, engine, &work, deadline)?;
    let reply = work.finish(result)?;
    crate::desktop_features::ensure_current(&state, engine).map_err(|_| WORKSPACE_UNAVAILABLE)?;
    within_deadline(deadline, Instant::now())?;
    Ok(reply)
}

async fn approved(
    window: &WebviewWindow,
    engine: &Arc<ReadyEngine>,
    work: &Arc<Work>,
    selection: &Selection,
    prepared: &Prepared,
    prompt: String,
    deadline: Instant,
) -> Result<OllamaProposal, Failure> {
    let state = window.state::<EngineStatus>();
    let confirmed: Prepared = call(
        &state,
        engine,
        work,
        BrokerRequest::Prepare { selection },
        deadline,
    )
    .await?;
    prepared.revalidate(&confirmed, &prompt)?;
    authorized(&state, engine, work, deadline)?;
    let owner = window.app_handle().clone();
    let active = Arc::clone(engine);
    let task = Arc::clone(work);
    let generated = async_runtime::spawn_blocking(move || {
        let state = owner.state::<EngineStatus>();
        authorized(&state, &active, &task, deadline)
            .and_then(|()| task.admit_dispatch())
            .and_then(|()| {
                task.advisory_chat(&prompt, SYSTEM, &output_schema(), deadline, || {
                    authorized(&state, &active, &task, deadline)
                })
            })
    })
    .await
    .map_err(|_| UNAVAILABLE)?;
    authorized(&state, engine, work, deadline)?;
    let generated = generated?;
    let output = model_output(&generated.text, prepared)?;
    let result: ProposalResult = call(
        &state,
        engine,
        work,
        BrokerRequest::Validate {
            selection,
            evidence_digest: &prepared.evidence_digest,
            model_output: &generated.text,
        },
        deadline,
    )
    .await?;
    if !result.matches(selection, prepared, &output) {
        return Err(INVALID_OUTPUT);
    }
    authorized(&state, engine, work, deadline)?;
    Ok(OllamaProposal {
        model: generated.model,
        digest: generated.digest,
        result,
    })
}

#[cfg(test)]
#[path = "ai_ollama_advisory_tests.rs"]
mod tests;
