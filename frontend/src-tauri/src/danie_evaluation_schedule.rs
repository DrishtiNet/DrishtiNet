//! [INPUT]: The current engine, endpoint and independently provisioned schedule offer.
//! [OUTPUT]: Redacted schedule status, native opt-in and exact scoped stop.
//! [POS]: Binds a reviewed plan to one candidate under the current engine generation.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use super::{canonical_approval_id, model_request, now_ms, sha256, CONSENT_SLOT, MAX_SAFE_INTEGER};
use crate::runtime_status::EngineStatus;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::Arc;
use tauri::{async_runtime, State, WebviewWindow};

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ScheduleAction {
    Status,
    Arm,
    Stop,
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Offer {
    consent_id: String,
    manifest_id: String,
    candidate_digest: String,
    plan_sha256: String,
    baseline_sha256: String,
    cadence_ms: u64,
    expires_at_ms: u64,
    operation_count: u8,
}

impl Offer {
    fn valid(&self) -> bool {
        canonical_approval_id(&self.consent_id)
            && [
                &self.manifest_id,
                &self.candidate_digest,
                &self.plan_sha256,
                &self.baseline_sha256,
            ]
            .into_iter()
            .all(|digest| sha256(digest))
            && (30_000..=300_000).contains(&self.cadence_ms)
            && self.expires_at_ms <= 253_402_300_799_999
            && (2..=4).contains(&self.operation_count)
    }

    fn arm_request(&self, endpoint: &str) -> Value {
        json!({"operation":"evaluation_schedule_arm", "endpoint_id":endpoint,
               "consent_id":self.consent_id, "manifest_id":self.manifest_id,
               "candidate_digest":self.candidate_digest, "plan_sha256":self.plan_sha256,
               "baseline_sha256":self.baseline_sha256,
               "cadence_ms":self.cadence_ms, "expires_at_ms":self.expires_at_ms})
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Baseline {
    digest: String,
    revision: u64,
    reference_digest: String,
    witness_digest: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    schedule_id: String,
    endpoint_id: String,
    runtime_generation: u64,
    cutoff_ms: u64,
    baseline: Baseline,
    offer: Offer,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Off,
    Scheduled,
    Running,
    Stopped,
    Expired,
    Failed,
    Complete,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Outcome {
    Accepted,
    Rejected,
    Cancelled,
    Blocked,
    Interrupted,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Cycle {
    cohort_digest: String,
    started_at_ms: u64,
    finished_at_ms: u64,
    outcome: Outcome,
    reason: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Schedule {
    state: Phase,
    reason: Option<String>,
    plan: Option<Plan>,
    next_at_ms: Option<u64>,
    started_count: u8,
    cycles: Vec<Cycle>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ScheduleReply {
    version: u8,
    runtime_generation: u64,
    endpoint_id: String,
    offer: Option<Offer>,
    schedule: Option<Schedule>,
}

fn reason_valid(reason: &Option<String>) -> bool {
    reason.as_ref().is_none_or(|code| {
        !code.is_empty()
            && code.len() <= 64
            && code
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte == b'_')
    })
}

impl ScheduleReply {
    fn valid(&self, generation: u64, endpoint: &str) -> bool {
        if self.version != 1
            || self.runtime_generation != generation
            || self.endpoint_id != endpoint
            || self.offer.as_ref().is_some_and(|offer| !offer.valid())
        {
            return false;
        }
        let Some(schedule) = &self.schedule else {
            return self.offer.is_none();
        };
        let Some(plan) = &schedule.plan else {
            return matches!(schedule.state, Phase::Off)
                && schedule.reason.is_none()
                && schedule.next_at_ms.is_none()
                && schedule.started_count == 0
                && schedule.cycles.is_empty();
        };
        if !canonical_approval_id(&plan.schedule_id)
            || plan.endpoint_id != endpoint
            || plan.runtime_generation != generation
            || !plan.offer.valid()
            || plan.cutoff_ms >= plan.offer.expires_at_ms
            || plan.baseline.revision > MAX_SAFE_INTEGER
            || [
                &plan.baseline.digest,
                &plan.baseline.reference_digest,
                &plan.baseline.witness_digest,
            ]
            .into_iter()
            .any(|digest| !sha256(digest))
            || !reason_valid(&schedule.reason)
            || schedule.started_count > plan.offer.operation_count
            || schedule.cycles.len() > usize::from(schedule.started_count)
            || schedule.cycles.iter().any(|cycle| {
                !sha256(&cycle.cohort_digest)
                    || cycle.started_at_ms >= plan.offer.expires_at_ms
                    || cycle.finished_at_ms < cycle.started_at_ms
                    || cycle.finished_at_ms > 253_402_300_799_999
                    || !reason_valid(&cycle.reason)
            })
        {
            return false;
        }
        match schedule.state {
            Phase::Off => false,
            Phase::Scheduled => {
                self.offer.is_none()
                    && schedule
                        .next_at_ms
                        .is_some_and(|next| next < plan.offer.expires_at_ms)
            }
            Phase::Running => self.offer.is_none() && schedule.next_at_ms.is_none(),
            _ => schedule.next_at_ms.is_none(),
        }
    }
}

#[tauri::command]
pub(crate) async fn danie_evaluation_schedule(
    window: WebviewWindow,
    state: State<'_, EngineStatus>,
    generation: u64,
    endpoint_id: String,
    action: ScheduleAction,
    schedule_id: Option<String>,
) -> Result<Option<ScheduleReply>, String> {
    const STALE: &str = "stale_evaluation_schedule";
    if window.label() != "main"
        || !canonical_approval_id(&endpoint_id)
        || !(1..=MAX_SAFE_INTEGER).contains(&generation)
    {
        return Err(STALE.into());
    }
    let engine = state
        .connection()
        .filter(|engine| engine.generation() == generation && engine.allows_pairing())
        .ok_or(STALE)?;
    let read = || json!({"operation":"evaluation_schedule_status", "endpoint_id":endpoint_id});
    let send = |body| {
        let active = Arc::clone(&engine);
        async move {
            async_runtime::spawn_blocking(move || model_request::<ScheduleReply>(&active, body))
                .await
                .map_err(|_| "evaluation_schedule_unavailable")?
        }
    };
    let mut reviewed_offer = None;
    let body = match (action, schedule_id.as_ref()) {
        (ScheduleAction::Status, None) => read(),
        (ScheduleAction::Stop, Some(id)) if canonical_approval_id(id) => {
            json!({"operation":"evaluation_schedule_stop", "endpoint_id":endpoint_id, "schedule_id":id})
        }
        (ScheduleAction::Arm, None) => {
            let _slot = CONSENT_SLOT
                .try_lock()
                .map_err(|_| "danie_model_approval_busy")?;
            let prepared = send(read()).await?;
            if !prepared.valid(generation, &endpoint_id) {
                return Err(STALE.into());
            }
            let offer = prepared
                .offer
                .filter(|offer| now_ms() < offer.expires_at_ms)
                .ok_or(STALE)?;
            state.while_current(&engine, || ()).ok_or(STALE)?;
            let expiry =
                time::OffsetDateTime::from_unix_timestamp((offer.expires_at_ms / 1000) as i64)
                    .ok()
                    .and_then(|time| {
                        time.format(&time::format_description::well_known::Rfc3339)
                            .ok()
                    })
                    .ok_or(STALE)?;
            let confirmed = crate::endpoint_pairing_consent::confirm(&window, "Schedule local candidate evaluation?", format!(
                "Endpoint {}\nCandidate SHA-256 {}\nManifest SHA-256 {}\nIndependent plan SHA-256 {}\nBaseline SHA-256 {}\n\nRun {} isolated evaluation cycles, at least {} seconds apart, until {expiry}. Model activation requires separate approval.",
                endpoint_id, offer.candidate_digest, offer.manifest_id, offer.plan_sha256, offer.baseline_sha256,
                offer.operation_count, offer.cadence_ms / 1000,
            ), "Schedule evaluation").await.map_err(|_| "training_confirmation_unavailable")?;
            if !confirmed {
                return Ok(None);
            }
            state.while_current(&engine, || ()).ok_or(STALE)?;
            let current = send(read()).await?;
            if !current.valid(generation, &endpoint_id)
                || current.offer.as_ref() != Some(&offer)
                || now_ms() >= offer.expires_at_ms
            {
                return Err(STALE.into());
            }
            let body = offer.arm_request(&endpoint_id);
            reviewed_offer = Some(offer);
            body
        }
        _ => return Err(STALE.into()),
    };
    state.while_current(&engine, || ()).ok_or(STALE)?;
    let reply = send(body).await?;
    if !reply.valid(generation, &endpoint_id) {
        return Err(STALE.into());
    }
    if let Some(offer) = reviewed_offer {
        if !reply.schedule.as_ref().is_some_and(|schedule| {
            matches!(schedule.state, Phase::Scheduled)
                && schedule
                    .plan
                    .as_ref()
                    .is_some_and(|plan| plan.offer == offer)
        }) {
            return Err(STALE.into());
        }
    }
    if let Some(id) = schedule_id {
        if !reply
            .schedule
            .as_ref()
            .and_then(|schedule| schedule.plan.as_ref())
            .is_some_and(|plan| plan.schedule_id == id)
        {
            return Err(STALE.into());
        }
    }
    state
        .while_current(&engine, || Some(reply))
        .ok_or_else(|| STALE.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ENDPOINT: &str = "10000000-0000-4000-a000-000000000001";
    const CONSENT: &str = "20000000-0000-4000-a000-000000000002";
    const SCHEDULE: &str = "30000000-0000-4000-a000-000000000003";

    fn offer() -> Value {
        json!({"consent_id":CONSENT, "manifest_id":"a".repeat(64), "candidate_digest":"b".repeat(64),
               "plan_sha256":"c".repeat(64), "baseline_sha256":"d".repeat(64), "cadence_ms":60_000,
               "expires_at_ms":1_800_001_000_000_u64, "operation_count":2})
    }

    #[test]
    fn arm_selector_binds_exact_review_without_accepting_renderer_cohorts() {
        let offer: Offer = serde_json::from_value(offer()).unwrap();
        assert!(offer.valid());
        let request = offer.arm_request(ENDPOINT);
        assert_eq!(request["endpoint_id"], ENDPOINT);
        assert_eq!(request["baseline_sha256"], "d".repeat(64));
        assert_eq!(request["plan_sha256"], "c".repeat(64));
        assert!(request.get("cohorts").is_none());
        assert!(request.get("operation_count").is_none());
    }

    #[test]
    fn scheduled_reply_rejects_foreign_scope_bad_expiry_and_extra_offer_fields() {
        let wire = json!({"version":1, "runtime_generation":7, "endpoint_id":ENDPOINT, "offer":null,
            "schedule":{"state":"scheduled", "reason":null, "next_at_ms":1_800_000_060_000_u64,
                         "started_count":0, "cycles":[], "plan":{"schedule_id":SCHEDULE,
                            "endpoint_id":ENDPOINT, "runtime_generation":7, "cutoff_ms":1_800_000_000_000_u64,
                            "baseline":{"digest":"e".repeat(64), "revision":0, "reference_digest":"f".repeat(64),
                                        "witness_digest":"1".repeat(64)}, "offer":offer()}}});
        let valid = |value| {
            serde_json::from_value::<ScheduleReply>(value)
                .is_ok_and(|reply| reply.valid(7, ENDPOINT))
        };
        assert!(valid(wire.clone()));
        let mut foreign = wire.clone();
        foreign["schedule"]["plan"]["endpoint_id"] = json!(CONSENT);
        assert!(!valid(foreign));
        let mut expired = wire.clone();
        expired["schedule"]["next_at_ms"] =
            wire["schedule"]["plan"]["offer"]["expires_at_ms"].clone();
        assert!(!valid(expired));
        let mut expanded = wire;
        expanded["schedule"]["plan"]["offer"]["cohort_data"] = json!([]);
        assert!(!valid(expanded));
    }
}
