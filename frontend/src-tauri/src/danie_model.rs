//! [INPUT]: Reads governed training status, model approvals, and activation receipts through the primary engine.
//! [OUTPUT]: Reports the served artifact and requests native approvals for training, evaluation, and model changes.
//! [POS]: Binds evaluation consent to the reviewed manifest and candidate and reconciles an uncertain activation by receipt.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tauri::{async_runtime, State, WebviewWindow};
use tauri_plugin_dialog::MessageDialogResult;

use crate::{
    runtime_status::EngineStatus, sidecar_protocol::IncidentRead, sidecar_supervisor::ReadyEngine,
    telemetry_delivery::is_uuid,
};

const INVALID: &str = "invalid_danie_model_reply";
const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;
static CONSENT_SLOT: async_runtime::Mutex<()> = async_runtime::Mutex::const_new(());

#[path = "danie_evaluation_schedule.rs"]
pub(crate) mod schedule;

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ModelAction {
    Activate,
    Rollback,
}

impl ModelAction {
    fn label(self) -> &'static str {
        match self {
            Self::Activate => "Activate model",
            Self::Rollback => "Restore previous model",
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Approval {
    approval_id: String,
    action: ModelAction,
    active_digest: String,
    target_digest: String,
    runtime_generation: u64,
    expires_at_ms: u64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ModelReceipt {
    approval_id: String,
    action: ModelAction,
    active_digest: String,
    previous_digest: String,
    runtime_generation: u64,
    committed_runtime_generation: u64,
    reactivated_training: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ModelStatus {
    active_digest: String,
    artifact_loaded: bool,
    model_revision: u64,
    runtime_generation: u64,
    calibration_claim: String,
}

#[derive(Serialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub(crate) enum ModelResult {
    Cancelled {
        runtime_generation: u64,
    },
    Committed {
        receipt: ModelReceipt,
    },
    Uncertain {
        approval_id: String,
        runtime_generation: u64,
    },
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum TrainingAction {
    Status,
    Approve,
    Revoke,
    Manifest,
    Build,
    Cancel,
    Evaluate,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TrainingStatus {
    version: u8,
    runtime_generation: u64,
    endpoint_id: String,
    state: String,
    consent_id: Option<String>,
    cutoff_ms: Option<u64>,
    expires_at_ms: Option<u64>,
    manifest: Option<TrainingManifest>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct TrainingManifest {
    id: String,
    input_count: u16,
    valid: bool,
    candidate_digest: Option<String>,
    evaluation: Option<TrainingEvaluation>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum TrainingEvaluation {
    Ready,
    IndependentCohortRequired,
    Accepted,
    Rejected,
}

#[derive(PartialEq, Eq)]
struct TrainingEvaluationOffer {
    consent_id: String,
    manifest_id: String,
    candidate_digest: String,
    expires_at_ms: u64,
}

impl TrainingEvaluationOffer {
    fn request(&self, endpoint_id: &str) -> Value {
        json!({
            "operation": "training_evaluate", "endpoint_id": endpoint_id,
            "consent_id": self.consent_id, "manifest_id": self.manifest_id,
            "candidate_digest": self.candidate_digest,
        })
    }

    fn matches_result(&self, status: &TrainingStatus) -> bool {
        status.consent_id.as_deref() == Some(self.consent_id.as_str())
            && status.expires_at_ms == Some(self.expires_at_ms)
            && status.manifest.as_ref().is_some_and(|manifest| {
                manifest.id == self.manifest_id
                    && manifest.candidate_digest.as_deref() == Some(self.candidate_digest.as_str())
                    && matches!(
                        manifest.evaluation,
                        Some(TrainingEvaluation::Accepted | TrainingEvaluation::Rejected)
                    )
            })
    }
}

#[tauri::command]
pub(crate) async fn danie_training(
    window: WebviewWindow,
    state: State<'_, EngineStatus>,
    generation: u64,
    endpoint_id: String,
    action: TrainingAction,
    fingerprint: Option<String>,
    consent_id: Option<String>,
) -> Result<Option<TrainingStatus>, String> {
    if !canonical_approval_id(&endpoint_id) || !(1..=MAX_SAFE_INTEGER).contains(&generation) {
        return Err("invalid_training_selector".into());
    }
    let engine = state
        .connection()
        .filter(|engine| engine.generation() == generation && engine.allows_pairing())
        .ok_or("danie_model_workspace_unavailable")?;
    let mut expected_cutoff = None;
    let mut expected_evaluation = None;
    let body = match (action, fingerprint, consent_id) {
        (TrainingAction::Approve, Some(fingerprint), None) if sha256(&fingerprint) => {
            let _slot = CONSENT_SLOT
                .try_lock()
                .map_err(|_| "danie_model_approval_busy")?;
            let cutoff = now_ms();
            let display = time::OffsetDateTime::from_unix_timestamp((cutoff / 1000) as i64)
                .ok()
                .and_then(|time| {
                    time.format(&time::format_description::well_known::Rfc3339)
                        .ok()
                })
                .ok_or("training_clock_unavailable")?;
            let approved = crate::endpoint_pairing_consent::confirm(
                &window,
                "Allow local laboratory training?",
                format!("Permit training from this endpoint’s eligible retained counter references through {display}. Approval expires in 15 minutes. Evaluation and model activation require their own approvals.

Endpoint {endpoint_id}
Key fingerprint {fingerprint}"),
                "Allow training",
            ).await.map_err(|_| "training_confirmation_unavailable")?;
            if !approved {
                return Ok(None);
            }
            expected_cutoff = Some(cutoff);
            json!({"operation":"training_approve", "endpoint_id":endpoint_id, "fingerprint":fingerprint, "cutoff_ms":cutoff})
        }
        (TrainingAction::Status, None, None) => {
            json!({"operation":"training_status", "endpoint_id":endpoint_id})
        }
        (TrainingAction::Revoke, None, None) => {
            json!({"operation":"training_revoke", "endpoint_id":endpoint_id})
        }
        (TrainingAction::Evaluate, None, Some(consent)) if canonical_approval_id(&consent) => {
            let _slot = CONSENT_SLOT
                .try_lock()
                .map_err(|_| "danie_model_approval_busy")?;
            let status = read_training_status(&engine, &endpoint_id).await?;
            state
                .while_current(&engine, || ())
                .ok_or("stale_generation")?;
            let offer = status
                .evaluation_offer(generation, &endpoint_id, &consent, now_ms())
                .ok_or("training_evaluation_unavailable")?;
            let remaining = Duration::from_millis(offer.expires_at_ms.saturating_sub(now_ms()));
            let approved = tokio::time::timeout(remaining, crate::endpoint_pairing_consent::confirm(
                &window,
                "Evaluate this laboratory candidate?",
                format!(
                    "Approve one local evaluation of this candidate.\n\nEndpoint\n{endpoint_id}\n\nTraining manifest SHA-256\n{}\n\nCandidate SHA-256\n{}",
                    offer.manifest_id, offer.candidate_digest,
                ),
                "Evaluate candidate",
            )).await.map_err(|_| "training_evaluation_expired")?
                .map_err(|_| "training_confirmation_unavailable")?;
            if !approved {
                return Ok(None);
            }
            state
                .while_current(&engine, || ())
                .ok_or("stale_generation")?;
            let latest = read_training_status(&engine, &endpoint_id).await?;
            if latest
                .evaluation_offer(generation, &endpoint_id, &consent, now_ms())
                .as_ref()
                != Some(&offer)
            {
                return Err("stale_training_evaluation".into());
            }
            let request = offer.request(&endpoint_id);
            expected_evaluation = Some(offer);
            request
        }
        (
            TrainingAction::Manifest | TrainingAction::Build | TrainingAction::Cancel,
            None,
            Some(consent),
        ) if canonical_approval_id(&consent) => {
            let operation = match action {
                TrainingAction::Manifest => "training_manifest",
                TrainingAction::Build => "training_build",
                _ => "training_cancel",
            };
            json!({"operation":operation, "endpoint_id":endpoint_id, "consent_id":consent})
        }
        _ => return Err("invalid_training_selector".into()),
    };
    state
        .while_current(&engine, || ())
        .ok_or("stale_generation")?;
    let active = Arc::clone(&engine);
    let response: TrainingStatus =
        async_runtime::spawn_blocking(move || model_request(&active, body))
            .await
            .map_err(|_| "training_request_interrupted")??;
    if !response.matches(generation, &endpoint_id)
        || expected_cutoff.is_some_and(|cutoff| response.cutoff_ms != Some(cutoff))
        || expected_evaluation.is_some_and(|offer| !offer.matches_result(&response))
    {
        return Err(INVALID.into());
    }
    state
        .while_current(&engine, || Some(response))
        .ok_or_else(|| "stale_generation".into())
}

impl TrainingStatus {
    fn matches(&self, generation: u64, endpoint_id: &str) -> bool {
        self.version == 1
            && self.runtime_generation == generation
            && self.endpoint_id == endpoint_id
            && self.valid()
    }

    fn evaluation_offer(
        self,
        generation: u64,
        endpoint_id: &str,
        consent_id: &str,
        now: u64,
    ) -> Option<TrainingEvaluationOffer> {
        if !self.matches(generation, endpoint_id) || self.consent_id.as_deref() != Some(consent_id)
        {
            return None;
        }
        let expires_at_ms = self.expires_at_ms?;
        let manifest = self.manifest?;
        if now >= expires_at_ms || !matches!(manifest.evaluation, Some(TrainingEvaluation::Ready)) {
            return None;
        }
        Some(TrainingEvaluationOffer {
            consent_id: self.consent_id?,
            manifest_id: manifest.id,
            candidate_digest: manifest.candidate_digest?,
            expires_at_ms,
        })
    }

    fn valid(&self) -> bool {
        match (
            self.state.as_str(),
            &self.consent_id,
            self.cutoff_ms,
            self.expires_at_ms,
        ) {
            ("off", None, None, None) => self.manifest.is_none(),
            ("allowed", Some(id), Some(cutoff), Some(expires)) => {
                canonical_approval_id(id)
                    && cutoff < expires
                    && expires <= MAX_SAFE_INTEGER
                    && self.manifest.as_ref().is_none_or(|manifest| {
                        sha256(&manifest.id)
                            && (120..=256).contains(&manifest.input_count)
                            && manifest.candidate_digest.is_some() == manifest.evaluation.is_some()
                            && manifest
                                .candidate_digest
                                .as_ref()
                                .is_none_or(|digest| manifest.valid && sha256(digest))
                    })
            }
            _ => false,
        }
    }
}

async fn read_training_status(
    engine: &Arc<ReadyEngine>,
    endpoint_id: &str,
) -> Result<TrainingStatus, String> {
    let engine = Arc::clone(engine);
    let body = json!({ "operation": "training_status", "endpoint_id": endpoint_id });
    async_runtime::spawn_blocking(move || model_request(&engine, body))
        .await
        .map_err(|_| "training_request_interrupted")?
}

fn canonical_approval_id(value: &str) -> bool {
    is_uuid(value)
        && value.as_bytes()[14] == b'4'
        && matches!(value.as_bytes()[19], b'8' | b'9' | b'a' | b'b')
        && !value.bytes().any(|byte| byte.is_ascii_uppercase())
}

fn sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|now| u64::try_from(now.as_millis()).ok())
        .unwrap_or(u64::MAX)
}

fn model_request<T: serde::de::DeserializeOwned>(
    engine: &ReadyEngine,
    request: Value,
) -> Result<T, String> {
    let body = engine.read_incidents(IncidentRead::Model, request.to_string().as_bytes())?;
    if body.iter().find(|byte| !byte.is_ascii_whitespace()) != Some(&b'{') {
        return Err(INVALID.into());
    }
    serde_json::from_slice(&body).map_err(|_| INVALID.into())
}

fn approval_matches(
    approval: &Approval,
    generation: u64,
    action: ModelAction,
    candidate: Option<&str>,
    now: u64,
) -> bool {
    canonical_approval_id(&approval.approval_id)
        && sha256(&approval.active_digest)
        && sha256(&approval.target_digest)
        && approval.active_digest != approval.target_digest
        && approval.action == action
        && approval.runtime_generation == generation
        && now < approval.expires_at_ms
        && approval.expires_at_ms <= MAX_SAFE_INTEGER
        && candidate.is_none_or(|digest| approval.target_digest == digest)
}

fn receipt_matches(
    receipt: &ModelReceipt,
    generation: u64,
    action: ModelAction,
    approval_id: &str,
    candidate: Option<&str>,
) -> bool {
    receipt.approval_id == approval_id
        && receipt.action == action
        && receipt.runtime_generation == generation
        && (1..=MAX_SAFE_INTEGER).contains(&receipt.committed_runtime_generation)
        && !receipt.reactivated_training
        && sha256(&receipt.active_digest)
        && sha256(&receipt.previous_digest)
        && receipt.active_digest != receipt.previous_digest
        && candidate.is_none_or(|digest| receipt.active_digest == digest)
}

#[tauri::command]
pub(crate) async fn danie_model_status(
    state: State<'_, EngineStatus>,
    generation: u64,
) -> Result<ModelStatus, String> {
    if !(1..=MAX_SAFE_INTEGER).contains(&generation) {
        return Err("invalid_danie_model_selector".into());
    }
    let engine = state
        .connection()
        .filter(|engine| engine.generation() == generation && engine.allows_pairing())
        .ok_or("danie_model_workspace_unavailable")?;
    let active = Arc::clone(&engine);
    let status: ModelStatus = async_runtime::spawn_blocking(move || {
        model_request(&active, json!({ "operation": "status" }))
    })
    .await
    .map_err(|_| "danie_model_read_failed")??;
    if status.runtime_generation != generation
        || !sha256(&status.active_digest)
        || status.calibration_claim != "lab_only"
        || status.model_revision > MAX_SAFE_INTEGER
    {
        return Err(INVALID.into());
    }
    state
        .while_current(&engine, || status)
        .ok_or_else(|| String::from("stale_generation"))
}

#[tauri::command]
pub(crate) async fn danie_model_change(
    window: WebviewWindow,
    state: State<'_, EngineStatus>,
    generation: u64,
    action: ModelAction,
    candidate_digest: Option<String>,
    approval_id: Option<String>,
) -> Result<ModelResult, String> {
    let valid_candidate = match action {
        ModelAction::Activate => candidate_digest.as_deref().is_some_and(sha256),
        ModelAction::Rollback => candidate_digest.is_none(),
    };
    if !(1..=MAX_SAFE_INTEGER).contains(&generation)
        || !valid_candidate
        || approval_id
            .as_deref()
            .is_some_and(|id| !canonical_approval_id(id))
    {
        return Err("invalid_danie_model_selector".into());
    }
    let engine = state
        .connection()
        .filter(|engine| engine.generation() == generation && engine.allows_pairing())
        .ok_or("danie_model_workspace_unavailable")?;
    if let Some(approval_id) = approval_id {
        let active = Arc::clone(&engine);
        let receipt: ModelReceipt = async_runtime::spawn_blocking({
            let approval_id = approval_id.clone();
            move || {
                model_request(
                    &active,
                    json!({ "operation": "receipt", "approval_id": approval_id }),
                )
            }
        })
        .await
        .map_err(|_| "danie_model_read_failed")??;
        return state
            .while_current(&engine, || {
                if receipt_matches(
                    &receipt,
                    generation,
                    action,
                    &approval_id,
                    candidate_digest.as_deref(),
                ) {
                    Ok(ModelResult::Committed { receipt })
                } else {
                    Err(INVALID.into())
                }
            })
            .ok_or("stale_generation")?;
    }

    let _slot = CONSENT_SLOT
        .try_lock()
        .map_err(|_| "danie_model_approval_busy")?;
    let active = Arc::clone(&engine);
    let approval: Approval = async_runtime::spawn_blocking({
        let candidate_digest = candidate_digest.clone();
        move || {
            model_request(
                &active,
                json!({
                    "operation": "prepare", "action": action, "candidate_digest": candidate_digest,
                }),
            )
        }
    })
    .await
    .map_err(|_| "danie_model_read_failed")??;
    if !approval_matches(
        &approval,
        generation,
        action,
        candidate_digest.as_deref(),
        now_ms(),
    ) {
        return Err(INVALID.into());
    }
    if state.while_current(&engine, || ()).is_none() {
        return Err("stale_generation".into());
    }

    let label = action.label();
    let (send, mut receive) = async_runtime::channel(1);
    crate::native_confirmation::show(
        &window,
        "Approve laboratory DANIE model change",
        format!(
            "{label} for this workspace?\n\nCurrent artifact\n{}\n\nTarget artifact\n{}",
            approval.active_digest, approval.target_digest,
        ),
        label,
        move |result| {
            let confirmed = matches!(result, MessageDialogResult::Custom(value) if value == label);
            let _ = send.try_send(confirmed);
        },
    );
    let remaining = Duration::from_millis(approval.expires_at_ms.saturating_sub(now_ms()));
    let response = tokio::time::timeout(remaining, receive.recv())
        .await
        .map_err(|_| "danie_model_approval_expired")?;
    if response != Some(true) {
        return Ok(ModelResult::Cancelled {
            runtime_generation: generation,
        });
    }
    if state.while_current(&engine, || ()).is_none() {
        return Err("stale_generation".into());
    }
    if now_ms() >= approval.expires_at_ms {
        return Err("danie_model_approval_expired".into());
    }

    let approval_id = approval.approval_id.clone();
    let active = Arc::clone(&engine);
    let result = async_runtime::spawn_blocking(move || {
        model_request::<ModelReceipt>(
            &active,
            json!({ "operation": "commit", "approval_id": approval_id }),
        )
        .or_else(|_| {
            model_request(
                &active,
                json!({ "operation": "receipt", "approval_id": approval_id }),
            )
        })
    })
    .await;
    if let Ok(Ok(receipt)) = result {
        if state.while_current(&engine, || ()).is_some()
            && receipt_matches(
                &receipt,
                generation,
                action,
                &approval.approval_id,
                Some(&approval.target_digest),
            )
            && receipt.committed_runtime_generation == generation
            && receipt.previous_digest == approval.active_digest
        {
            return Ok(ModelResult::Committed { receipt });
        }
    }
    Ok(ModelResult::Uncertain {
        approval_id: approval.approval_id,
        runtime_generation: generation,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "553d8ba6-10d8-45a1-9bc9-50b78c52abe1";
    const ENDPOINT: &str = "9ca62c10-81c6-446c-a3f2-bf5990bf36fe";

    fn ready_training() -> TrainingStatus {
        TrainingStatus {
            version: 1,
            runtime_generation: 7,
            endpoint_id: ENDPOINT.into(),
            state: "allowed".into(),
            consent_id: Some(ID.into()),
            cutoff_ms: Some(10),
            expires_at_ms: Some(60),
            manifest: Some(TrainingManifest {
                id: "a".repeat(64),
                input_count: 120,
                valid: true,
                candidate_digest: Some("b".repeat(64)),
                evaluation: Some(TrainingEvaluation::Ready),
            }),
        }
    }

    #[test]
    fn evaluation_offer_requires_current_consent_and_exact_ready_candidate() {
        assert!(ready_training()
            .evaluation_offer(7, ENDPOINT, ID, 59)
            .is_some());
        assert!(ready_training()
            .evaluation_offer(8, ENDPOINT, ID, 59)
            .is_none());
        assert!(ready_training().evaluation_offer(7, ID, ID, 59).is_none());
        assert!(ready_training()
            .evaluation_offer(7, ENDPOINT, ENDPOINT, 59)
            .is_none());
        assert!(ready_training()
            .evaluation_offer(7, ENDPOINT, ID, 60)
            .is_none());

        let mut status = ready_training();
        status.manifest.as_mut().unwrap().id = "g".repeat(64);
        assert!(status.evaluation_offer(7, ENDPOINT, ID, 59).is_none());

        let mut status = ready_training();
        status.manifest.as_mut().unwrap().evaluation =
            Some(TrainingEvaluation::IndependentCohortRequired);
        assert!(status.evaluation_offer(7, ENDPOINT, ID, 59).is_none());
    }

    #[test]
    fn evaluation_request_and_result_are_bound_to_the_reviewed_artifact() {
        let offer = ready_training()
            .evaluation_offer(7, ENDPOINT, ID, 59)
            .unwrap();
        assert_eq!(
            offer.request(ENDPOINT),
            json!({
                "operation": "training_evaluate", "endpoint_id": ENDPOINT, "consent_id": ID,
                "manifest_id": "a".repeat(64), "candidate_digest": "b".repeat(64),
            })
        );
        assert!(!offer.matches_result(&ready_training()));

        let mut latest = ready_training();
        latest.manifest.as_mut().unwrap().candidate_digest = Some("c".repeat(64));
        assert!(latest.evaluation_offer(7, ENDPOINT, ID, 59).as_ref() != Some(&offer));

        let mut result = ready_training();
        result.manifest.as_mut().unwrap().evaluation = Some(TrainingEvaluation::Accepted);
        assert!(offer.matches_result(&result));
        result.manifest.as_mut().unwrap().id = "c".repeat(64);
        assert!(!offer.matches_result(&result));
    }

    #[test]
    fn approval_is_bound_to_exact_artifacts_action_generation_and_expiry() {
        let candidate = "b".repeat(64);
        let approval = Approval {
            approval_id: ID.into(),
            action: ModelAction::Activate,
            active_digest: "a".repeat(64),
            target_digest: candidate.clone(),
            runtime_generation: 7,
            expires_at_ms: 60,
        };
        assert!(approval_matches(
            &approval,
            7,
            ModelAction::Activate,
            Some(&candidate),
            59
        ));
        assert!(!approval_matches(
            &approval,
            7,
            ModelAction::Activate,
            Some(&candidate),
            60
        ));
        assert!(!approval_matches(
            &approval,
            8,
            ModelAction::Activate,
            Some(&candidate),
            59
        ));
        assert!(!approval_matches(
            &approval,
            7,
            ModelAction::Activate,
            Some(&approval.active_digest),
            59
        ));
        assert!(!approval_matches(
            &approval,
            7,
            ModelAction::Rollback,
            None,
            59
        ));
    }

    #[test]
    fn receipt_requires_the_expected_model_and_excludes_training() {
        let candidate = "b".repeat(64);
        let mut receipt = ModelReceipt {
            approval_id: ID.into(),
            action: ModelAction::Activate,
            active_digest: candidate.clone(),
            previous_digest: "a".repeat(64),
            runtime_generation: 7,
            committed_runtime_generation: 5,
            reactivated_training: false,
        };
        assert!(receipt_matches(
            &receipt,
            7,
            ModelAction::Activate,
            ID,
            Some(&candidate)
        ));
        assert!(!receipt_matches(
            &receipt,
            7,
            ModelAction::Activate,
            ID,
            Some(&receipt.previous_digest)
        ));
        assert!(!receipt_matches(
            &receipt,
            5,
            ModelAction::Activate,
            ID,
            Some(&candidate)
        ));
        receipt.committed_runtime_generation = 0;
        assert!(!receipt_matches(
            &receipt,
            7,
            ModelAction::Activate,
            ID,
            Some(&candidate)
        ));
        receipt.committed_runtime_generation = 5;
        receipt.reactivated_training = true;
        assert!(!receipt_matches(
            &receipt,
            7,
            ModelAction::Activate,
            ID,
            Some(&candidate)
        ));
    }
}
