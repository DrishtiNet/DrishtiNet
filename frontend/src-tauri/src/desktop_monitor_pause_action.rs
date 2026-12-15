//! [INPUT]: Uses the primary ready engine, native monitor pause lifecycle and named confirmation.
//! [OUTPUT]: Previews one local monitor pause, executes once after durable admission and replays the latest exact terminal outcome.
//! [POS]: Owns the native approval slot and the exact local audit exchange. Advisory output has no authority here.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{
    sync::{Arc, Mutex, MutexGuard, PoisonError, Weak},
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tauri::{async_runtime, AppHandle, Manager, WebviewWindow};
use tauri_plugin_dialog::MessageDialogResult;

use crate::{
    desktop_features::NativeFileActions,
    desktop_monitor::audited_pause::{self, PauseCancellation, PauseTarget},
    native_confirmation,
    runtime_status::EngineStatus,
    sidecar_supervisor::ReadyEngine,
    telemetry_journal::random_uuid,
};

const ACTION: &str = "Pause monitoring";
const PREVIEW_TTL: Duration = Duration::from_secs(60);
const EXECUTION_TTL: Duration = Duration::from_secs(5);
const AUDIT_TTL: Duration = Duration::from_secs(2);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    generation: u64,
    action: PauseAction,
    revision: u8,
    parameters: Parameters,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum PauseAction {
    PauseOwnMonitor,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Parameters {}

#[derive(Serialize)]
pub(crate) struct Preview {
    proposal_id: String,
    message: String,
}

struct Proposal {
    id: String,
    engine: Arc<ReadyEngine>,
    target: PauseTarget,
    message: String,
    expires: Instant,
}

#[derive(Clone)]
struct Attempt {
    id: String,
    engine: Arc<ReadyEngine>,
    monitor_epoch: u64,
    journal_session_id: String,
}

impl Attempt {
    fn request(&self, operation: &str) -> Value {
        json!({"operation": operation, "operation_id": self.id, "generation": self.engine.generation(),
               "monitor_epoch": self.monitor_epoch, "journal_session_id": self.journal_session_id})
    }

    fn reply_matches(&self, reply: &Value) -> bool {
        reply.as_object().is_some_and(|object| object.len() == 5)
            && reply["operation_id"].as_str() == Some(self.id.as_str())
            && reply["generation"].as_u64() == Some(self.engine.generation())
            && reply["monitor_epoch"].as_u64() == Some(self.monitor_epoch)
            && reply["journal_session_id"].as_str() == Some(self.journal_session_id.as_str())
    }

    async fn exchange(&self, request: Value, deadline: Instant) -> Result<Value, &'static str> {
        let engine = Arc::clone(&self.engine);
        let response = async_runtime::spawn_blocking(move || {
            engine.monitor_pause_audit(request.to_string().as_bytes(), deadline)
        })
        .await
        .map_err(|_| "monitor_pause_audit_unavailable")?
        .map_err(|_| "monitor_pause_audit_unavailable")?;
        if !self.reply_matches(&response) {
            return Err("monitor_pause_audit_unavailable");
        }
        Ok(response)
    }

    async fn finish(&self, terminal: Terminal, deadline: Instant) -> Result<Outcome, &'static str> {
        let mut request = self.request("finish");
        let (state, reason, receipt_id) = match terminal {
            Terminal::Completed {
                paused_epoch,
                receipt_id,
            } => {
                request["paused_epoch"] = json!(paused_epoch);
                request["receipt_id"] = json!(receipt_id);
                ("completed", None, Some(receipt_id))
            }
            Terminal::Failed(reason) | Terminal::Uncertain(reason) => {
                let state = if matches!(terminal, Terminal::Failed(_)) {
                    "failed"
                } else {
                    "uncertain"
                };
                request["reason"] = json!(reason);
                (state, Some(reason), None)
            }
        };
        request["state"] = json!(state);
        let reply = self.exchange(request, deadline).await?;
        let record = read_record(&reply)?;
        if record.state != state
            || record.reason.as_deref() != reason
            || record.receipt_id != receipt_id
        {
            return Err("monitor_pause_audit_unavailable");
        }
        record.outcome().ok_or("monitor_pause_audit_unavailable")
    }

    async fn reconcile(&self) -> Result<Outcome, &'static str> {
        let deadline = Instant::now() + AUDIT_TTL;
        let reply = self.exchange(self.request("read"), deadline).await?;
        let record = read_record(&reply)?;
        if let Some(outcome) = record.outcome() {
            return Ok(outcome);
        }
        self.finish(Terminal::Uncertain("interrupted"), deadline)
            .await
    }
}

enum Terminal {
    Completed {
        paused_epoch: u64,
        receipt_id: String,
    },
    Failed(&'static str),
    Uncertain(&'static str),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuditRecord {
    state: String,
    requested_at_ms: u64,
    finished_at_ms: Option<u64>,
    reason: Option<String>,
    receipt_id: Option<String>,
}

fn read_record(response: &Value) -> Result<AuditRecord, &'static str> {
    let record: AuditRecord = serde_json::from_value(response["record"].clone())
        .map_err(|_| "monitor_pause_audit_unavailable")?;
    let terminal_time = record
        .finished_at_ms
        .is_some_and(|time| time >= record.requested_at_ms);
    let valid = match record.state.as_str() {
        "requested" => {
            record.finished_at_ms.is_none()
                && record.reason.is_none()
                && record.receipt_id.is_none()
        }
        "completed" => {
            terminal_time
                && record.reason.is_none()
                && record
                    .receipt_id
                    .as_deref()
                    .is_some_and(crate::telemetry_delivery::is_uuid)
        }
        "failed" => {
            terminal_time
                && record.receipt_id.is_none()
                && matches!(
                    record.reason.as_deref(),
                    Some(
                        "stale_scope"
                            | "cancelled"
                            | "deadline_expired"
                            | "handler_failed"
                            | "verification_failed"
                    )
                )
        }
        "uncertain" => {
            terminal_time
                && record.receipt_id.is_none()
                && matches!(
                    record.reason.as_deref(),
                    Some(
                        "interrupted"
                            | "deadline_expired"
                            | "worker_exit_unconfirmed"
                            | "audit_unavailable"
                    )
                )
        }
        _ => false,
    };
    valid
        .then_some(record)
        .ok_or("monitor_pause_audit_unavailable")
}

impl AuditRecord {
    fn outcome(self) -> Option<Outcome> {
        match self.state.as_str() {
            "completed" => Some(Outcome::Verified {
                receipt_id: self.receipt_id?,
            }),
            "failed" => Some(Outcome::Failed {
                reason: self.reason?,
            }),
            "uncertain" => Some(Outcome::Interrupted {
                reason: self.reason?,
            }),
            _ => None,
        }
    }
}

#[derive(Clone, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub(crate) enum Outcome {
    Rejected { reason: &'static str },
    Verified { receipt_id: String },
    Failed { reason: String },
    Interrupted { reason: String },
    AuditUnavailable,
}

enum Slot {
    Idle,
    Preview(Proposal),
    Running {
        id: String,
        generation: u64,
        cancellation: PauseCancellation,
    },
    Unresolved(Attempt),
}

struct TerminalReplay<Engine> {
    id: String,
    engine: Weak<Engine>,
    outcome: Outcome,
}

impl<Engine> TerminalReplay<Engine> {
    fn new(id: String, engine: &Arc<Engine>, outcome: Outcome) -> Self {
        Self {
            id,
            engine: Arc::downgrade(engine),
            outcome,
        }
    }

    fn read(&self, id: &str, engine: &Arc<Engine>) -> Option<Outcome> {
        (self.id == id && self.engine.ptr_eq(&Arc::downgrade(engine))).then(|| self.outcome.clone())
    }
}

struct PauseActionState {
    slot: Slot,
    terminal: Option<TerminalReplay<ReadyEngine>>,
}

pub(crate) struct PauseActions(Mutex<PauseActionState>);

impl Default for PauseActions {
    fn default() -> Self {
        Self(Mutex::new(PauseActionState {
            slot: Slot::Idle,
            terminal: None,
        }))
    }
}

impl PauseActions {
    fn state(&self) -> MutexGuard<'_, PauseActionState> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn reject(&self, proposal: Proposal, reason: &'static str) -> Outcome {
        self.settle(
            proposal.id,
            &proposal.engine,
            Outcome::Rejected { reason },
            Slot::Idle,
        )
    }

    fn settle(
        &self,
        id: String,
        engine: &Arc<ReadyEngine>,
        outcome: Outcome,
        slot: Slot,
    ) -> Outcome {
        let mut state = self.state();
        if !matches!(outcome, Outcome::AuditUnavailable) {
            state.terminal = Some(TerminalReplay::new(id, engine, outcome.clone()));
        }
        state.slot = slot;
        outcome
    }
}

pub(crate) fn cancel(app: &AppHandle) {
    let state = app.state::<PauseActions>();
    let mut state = state.state();
    let slot = &mut state.slot;
    match &*slot {
        Slot::Running { cancellation, .. } => {
            cancellation.cancel_before_effect();
        }
        Slot::Preview(_) => *slot = Slot::Idle,
        _ => (),
    }
}

fn current(window: &WebviewWindow, generation: u64) -> Result<Arc<ReadyEngine>, &'static str> {
    if window.label() != "main" {
        return Err("monitor_pause_workspace_unavailable");
    }
    window
        .state::<EngineStatus>()
        .connection()
        .filter(|engine| engine.generation() == generation && engine.allows_pairing())
        .ok_or("monitor_pause_workspace_unavailable")
}

#[tauri::command]
pub(crate) fn monitor_pause_preview(
    window: WebviewWindow,
    request: Request,
) -> Result<Preview, &'static str> {
    let Request {
        generation,
        action: PauseAction::PauseOwnMonitor,
        revision,
        parameters: Parameters {},
    } = request;
    if revision != 1 {
        return Err("monitor_pause_revision_unavailable");
    }
    let engine = current(&window, generation)?;
    let actions = window.state::<PauseActions>();
    let mut state = actions.state();
    let slot = &mut state.slot;
    match &*slot {
        Slot::Preview(proposal)
            if proposal.expires > Instant::now() && Arc::ptr_eq(&proposal.engine, &engine) =>
        {
            return Err("monitor_pause_busy");
        }
        Slot::Running { .. } => return Err("monitor_pause_busy"),
        Slot::Unresolved(attempt) if Arc::ptr_eq(&attempt.engine, &engine) => {
            return Err("monitor_pause_audit_unavailable")
        }
        _ => (),
    }
    let target =
        audited_pause::capture(window.app_handle(), &engine).map_err(|error| error.reason())?;
    let id = random_uuid().map_err(|_| "monitor_pause_identity_unavailable")?;
    let message = format!(
        "Pause DrishtiNet monitoring on {} for this local workspace? New sampling stops and existing observations stay saved. \
         Pending observations can finish delivery. Coverage is interrupted until you start a new session with fresh approval.",
        target.interface_id(),
    );
    *slot = Slot::Preview(Proposal {
        id: id.clone(),
        engine,
        target,
        message: message.clone(),
        expires: Instant::now() + PREVIEW_TTL,
    });
    Ok(Preview {
        proposal_id: id,
        message,
    })
}

struct CancelOnDrop(PauseCancellation);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.cancel_before_effect();
    }
}

#[tauri::command]
pub(crate) fn monitor_pause_cancel(
    window: WebviewWindow,
    generation: u64,
    proposal_id: String,
) -> Result<(), &'static str> {
    let engine = current(&window, generation)?;
    let actions = window.state::<PauseActions>();
    let mut state = actions.state();
    let slot = &mut state.slot;
    match &*slot {
        Slot::Preview(proposal)
            if proposal.id == proposal_id && Arc::ptr_eq(&proposal.engine, &engine) =>
        {
            *slot = Slot::Idle;
        }
        Slot::Running {
            id,
            generation: owner,
            cancellation,
        } if id == &proposal_id && *owner == generation => {
            cancellation.cancel_before_effect();
        }
        _ => (),
    }
    Ok(())
}

#[tauri::command]
pub(crate) async fn monitor_pause_confirm(
    window: WebviewWindow,
    generation: u64,
    proposal_id: String,
) -> Result<Outcome, &'static str> {
    let engine = current(&window, generation)?;
    let cancellation = PauseCancellation::default();
    let proposal = {
        let actions = window.state::<PauseActions>();
        let mut state = actions.state();
        let slot = &mut state.slot;
        if !matches!(&*slot, Slot::Preview(proposal) if proposal.id == proposal_id
            && Arc::ptr_eq(&proposal.engine, &engine) && Instant::now() < proposal.expires)
        {
            return Err("monitor_pause_stale");
        }
        let running = Slot::Running {
            id: proposal_id,
            generation,
            cancellation: cancellation.clone(),
        };
        let Slot::Preview(proposal) = std::mem::replace(slot, running) else {
            unreachable!()
        };
        proposal
    };
    let _cancel = CancelOnDrop(cancellation.clone());
    let (reply, mut result) = async_runtime::channel(1);
    async_runtime::spawn(run_confirmation(window, proposal, cancellation, reply));
    result.recv().await.ok_or("monitor_pause_unavailable")
}

async fn run_confirmation(
    window: WebviewWindow,
    proposal: Proposal,
    cancellation: PauseCancellation,
    reply: async_runtime::Sender<Outcome>,
) {
    let actions = window.state::<PauseActions>();
    if cancellation.is_cancelled()
        || !audited_pause::capture(window.app_handle(), &proposal.engine)
            .is_ok_and(|target| target == proposal.target)
    {
        let _ = reply.try_send(actions.reject(proposal, "stale_scope"));
        return;
    }
    let dialog = window.state::<NativeFileActions>();
    let Ok(dialog_guard) = dialog.0.try_lock() else {
        let _ = reply.try_send(actions.reject(proposal, "busy"));
        return;
    };
    let (decision, mut result) = async_runtime::channel(1);
    native_confirmation::show(
        &window,
        "Pause this monitoring session?",
        &proposal.message,
        ACTION,
        move |button| {
            let accepted = matches!(button, MessageDialogResult::Custom(label) if label == ACTION);
            let _ = decision.try_send(accepted.then(Instant::now));
        },
    );
    let decision = tokio::time::timeout_at(
        tokio::time::Instant::from_std(proposal.expires),
        result.recv(),
    )
    .await;
    if decision.is_err() {
        cancellation.cancel_before_effect();
        let outcome = Outcome::Rejected {
            reason: "deadline_expired",
        };
        actions.state().terminal = Some(TerminalReplay::new(
            proposal.id,
            &proposal.engine,
            outcome.clone(),
        ));
        let _ = reply.try_send(outcome);
        let _ = result.recv().await;
        drop(dialog_guard);
        actions.state().slot = Slot::Idle;
        return;
    }
    drop(dialog_guard);
    let Ok(Some(Some(accepted_at))) = decision else {
        let _ = reply.try_send(actions.reject(proposal, "cancelled"));
        return;
    };
    let deadline = proposal.expires.min(accepted_at + EXECUTION_TTL);
    let id = proposal.id.clone();
    let engine = Arc::clone(&proposal.engine);
    let (outcome, slot) = execute(&window, proposal, cancellation, deadline).await;
    let _ = reply.try_send(actions.settle(id, &engine, outcome, slot));
}

async fn execute(
    window: &WebviewWindow,
    proposal: Proposal,
    cancellation: PauseCancellation,
    deadline: Instant,
) -> (Outcome, Slot) {
    if cancellation.is_cancelled() {
        return (
            Outcome::Rejected {
                reason: "cancelled",
            },
            Slot::Idle,
        );
    }
    if Instant::now() >= deadline {
        return (
            Outcome::Rejected {
                reason: "deadline_expired",
            },
            Slot::Idle,
        );
    }
    if !current(window, proposal.target.generation())
        .is_ok_and(|engine| Arc::ptr_eq(&engine, &proposal.engine))
        || !audited_pause::capture(window.app_handle(), &proposal.engine)
            .is_ok_and(|target| target == proposal.target)
    {
        return (
            Outcome::Rejected {
                reason: "stale_scope",
            },
            Slot::Idle,
        );
    }
    let attempt = Attempt {
        id: proposal.id,
        engine: Arc::clone(&proposal.engine),
        monitor_epoch: proposal.target.monitor_epoch(),
        journal_session_id: proposal.target.journal_session_id().into(),
    };
    let admitted = attempt.exchange(attempt.request("admit"), deadline).await;
    if !matches!(admitted, Ok(reply) if reply["inserted"].as_bool() == Some(true)) {
        return audited_outcome(&attempt, attempt.reconcile().await);
    }
    let receipt_id = random_uuid();
    if let Ok(receipt_id) = receipt_id {
        match audited_pause::effect(
            window.app_handle().clone(),
            proposal.engine,
            proposal.target,
            deadline,
            cancellation,
        )
        .await
        {
            Ok(verified) => {
                let terminal = Terminal::Completed {
                    paused_epoch: verified.paused_epoch,
                    receipt_id,
                };
                let result = attempt.finish(terminal, verified.finish_by).await;
                let resolved = audited_outcome(&attempt, result);
                drop(verified);
                return resolved;
            }
            Err(failure) => {
                let terminal = if failure.uncertain() {
                    Terminal::Uncertain(failure.reason())
                } else {
                    Terminal::Failed(failure.reason())
                };
                return audited_outcome(
                    &attempt,
                    attempt.finish(terminal, Instant::now() + AUDIT_TTL).await,
                );
            }
        }
    }
    audited_outcome(
        &attempt,
        attempt
            .finish(
                Terminal::Failed("handler_failed"),
                Instant::now() + AUDIT_TTL,
            )
            .await,
    )
}

fn audited_outcome(attempt: &Attempt, result: Result<Outcome, &'static str>) -> (Outcome, Slot) {
    match result {
        Ok(outcome) => (outcome, Slot::Idle),
        Err(_) => (Outcome::AuditUnavailable, Slot::Unresolved(attempt.clone())),
    }
}

#[tauri::command]
pub(crate) async fn monitor_pause_check_audit(
    window: WebviewWindow,
    generation: u64,
    proposal_id: String,
) -> Result<Outcome, &'static str> {
    let engine = current(&window, generation)?;
    let actions = window.state::<PauseActions>();
    let attempt = {
        let mut state = actions.state();
        if let Some(outcome) = window
            .state::<EngineStatus>()
            .while_current(&engine, || {
                state
                    .terminal
                    .as_ref()
                    .and_then(|terminal| terminal.read(&proposal_id, &engine))
            })
            .ok_or("monitor_pause_workspace_unavailable")?
        {
            return Ok(outcome);
        }
        let slot = &mut state.slot;
        let Slot::Unresolved(attempt) = &*slot else {
            return Err("monitor_pause_stale");
        };
        if attempt.id != proposal_id || !Arc::ptr_eq(&attempt.engine, &engine) {
            return Err("monitor_pause_stale");
        }
        let attempt = attempt.clone();
        *slot = Slot::Running {
            id: proposal_id,
            generation,
            cancellation: PauseCancellation::default(),
        };
        attempt
    };
    let app = window.app_handle().clone();
    async_runtime::spawn(async move {
        let (outcome, slot) = audited_outcome(&attempt, attempt.reconcile().await);
        app.state::<PauseActions>()
            .settle(attempt.id, &attempt.engine, outcome, slot)
    })
    .await
    .map_err(|_| "monitor_pause_unavailable")
}

#[cfg(test)]
mod tests {
    use super::*;

    const RECEIPT: &str = "65bb7d3b-4e3a-494b-a820-6d36bd918fbb";

    #[test]
    fn terminal_outcome_survives_lost_confirmation_and_check_replies() {
        let engine = Arc::new(7);
        let replacement = Arc::new(7);
        let outcome = Outcome::Verified {
            receipt_id: RECEIPT.into(),
        };
        let terminal = TerminalReplay::new("first".into(), &engine, outcome);

        // Dropping a returned outcome does not consume the stored receipt.
        drop(terminal.read("first", &engine).unwrap());
        let retry = terminal.read("first", &engine).unwrap();
        assert_eq!(
            serde_json::to_value(retry).unwrap(),
            json!({"status": "verified", "receipt_id": RECEIPT})
        );
        assert!(terminal.read("foreign", &engine).is_none());
        assert!(terminal.read("first", &replacement).is_none());

        let terminal = TerminalReplay::new(
            "next".into(),
            &engine,
            Outcome::Rejected {
                reason: "cancelled",
            },
        );
        assert!(terminal.read("first", &engine).is_none());
        assert!(matches!(
            terminal.read("next", &engine),
            Some(Outcome::Rejected {
                reason: "cancelled"
            })
        ));
    }

    #[test]
    fn only_a_well_formed_completed_record_reports_verification() {
        let completed = json!({"record": {
            "state": "completed", "requested_at_ms": 10, "finished_at_ms": 11,
            "reason": null, "receipt_id": RECEIPT,
        }});
        let verified = read_record(&completed).unwrap().outcome().unwrap();
        assert_eq!(
            serde_json::to_value(verified).unwrap(),
            json!({"status": "verified", "receipt_id": RECEIPT})
        );
        for (key, value) in [
            ("receipt_id", Value::Null),
            ("finished_at_ms", json!(9)),
            ("reason", json!("interrupted")),
        ] {
            let mut changed = completed.clone();
            changed["record"][key] = value;
            assert!(read_record(&changed).is_err());
        }
        assert!(read_record(&json!({"record": null})).is_err());
    }

    #[test]
    fn a_requested_record_has_no_terminal_outcome_or_receipt() {
        let requested = json!({"record": {
            "state": "requested", "requested_at_ms": 10, "finished_at_ms": null,
            "reason": null, "receipt_id": null,
        }});
        assert!(read_record(&requested).unwrap().outcome().is_none());
        let mut interrupted = requested;
        interrupted["record"]["state"] = json!("uncertain");
        interrupted["record"]["finished_at_ms"] = json!(11);
        interrupted["record"]["reason"] = json!("worker_exit_unconfirmed");
        assert!(matches!(
            read_record(&interrupted).unwrap().outcome(),
            Some(Outcome::Interrupted { .. })
        ));
    }
}
