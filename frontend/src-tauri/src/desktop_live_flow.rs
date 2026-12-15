//! [INPUT]: Uses the running desktop monitor, ready engine, and separate native capture and storage approvals.
//! [OUTPUT]: Exposes transient or recorded start, status, stop, and read-only workspace flow history.
//! [POS]: Fences source publication and replacement starts against monitor retirement and worker cleanup.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use super::{lock, ready_generation, DesktopMonitor, MonitorCleanup, MonitorRuntime};
use crate::{
    desktop_features::NativeFileActions,
    live_flow_session::{LiveFlowSession, LiveFlowSessionStatus},
    live_flow_source::{LiveFlowInterface, LiveFlowSourceError},
    live_flow_window::{LiveFlowCoverage, LiveFlowDirection, LiveFlowScope, LiveFlowWindow},
    runtime_status::EngineStatus,
};
use serde_json::{json, Value};
use std::sync::Arc;
use tauri::{async_runtime, Manager, State, WebviewWindow};
use tauri_plugin_dialog::MessageDialogResult;

impl MonitorRuntime {
    pub(super) fn begin_flow_start(
        &self,
        generation: u64,
    ) -> Result<(LiveFlowScope, String, u64), &'static str> {
        if self.cleanup_in_progress() {
            return Err("unavailable");
        }
        if self.live_flow.is_some() {
            return Err("already_running");
        }
        let (scope, name) = self.flow_scope(generation).ok_or("stale_scope")?;
        Ok((scope, name, self.live_flow_intent))
    }

    fn flow_scope(&self, generation: u64) -> Option<(LiveFlowScope, String)> {
        let session = self.state.epoch();
        if !self.state.is_running(session)
            || !self
                .telemetry
                .as_ref()
                .is_some_and(|journal| journal.generation == generation)
        {
            return None;
        }
        let id = self.state.snapshot().interface_id?;
        let (index, name) = id.split_once(':')?;
        Some((
            LiveFlowScope {
                engine_generation: generation,
                session,
                interface_index: index.parse().ok()?,
            },
            name.into(),
        ))
    }

    pub(super) fn detach_live_flow(&mut self) -> Option<LiveFlowSession> {
        self.live_flow_intent = self.live_flow_intent.wrapping_add(1);
        let session = self.live_flow.take()?;
        session.request_stop();
        Some(session)
    }

    pub(super) fn flow_intent_matches(&self, scope: LiveFlowScope, intent: u64) -> bool {
        !self.cleanup_in_progress()
            && self.live_flow.is_none()
            && self.live_flow_intent == intent
            && self
                .flow_scope(scope.engine_generation)
                .map(|(current, _)| current)
                == Some(scope)
    }
}

fn source_code(error: LiveFlowSourceError) -> &'static str {
    match error {
        LiveFlowSourceError::PermissionDenied => "permission_denied",
        LiveFlowSourceError::InterfaceChanged => "interface_changed",
        LiveFlowSourceError::UnsupportedInterface | LiveFlowSourceError::UnsupportedLinkType => {
            "unsupported_interface"
        }
        _ => "unavailable",
    }
}

#[tauri::command]
pub(crate) async fn monitor_start_live_flow(
    window: WebviewWindow,
    generation: u64,
    save_history: Option<bool>,
    monitor: State<'_, DesktopMonitor>,
    engine_state: State<'_, EngineStatus>,
    native_dialogs: State<'_, NativeFileActions>,
) -> Result<bool, &'static str> {
    let save_history = save_history.unwrap_or(false);
    let engine = ready_generation(&engine_state, generation)?;
    let _dialog = native_dialogs
        .0
        .try_lock()
        .map_err(|_| "native_dialog_busy")?;
    let (scope, name, intent) = lock(&monitor.runtime).begin_flow_start(generation)?;
    let interface_name = name.clone();
    let interface = async_runtime::spawn_blocking(move || {
        LiveFlowInterface::for_review(scope, &interface_name)
    })
    .await
    .map_err(|_| "unavailable")?
    .map_err(source_code)?;
    {
        let runtime = lock(&monitor.runtime);
        if !runtime.flow_intent_matches(scope, intent)
            || engine_state.while_current(&engine, || ()).is_none()
        {
            return Err("stale_scope");
        }
    }
    let addresses = interface
        .addresses()
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    let (sender, mut receiver) = async_runtime::channel(1);
    const APPROVE: &str = "Start Live Flows";
    crate::native_confirmation::show(
        &window,
        "Allow live flow monitoring?",
        format!(
            "Read TCP and UDP flow metadata for {name} and these local addresses:\n{addresses}\n\nSaving requires separate approval. Stop live flows, pause monitoring, or quit to stop the capture.",
        ),
        APPROVE,
        move |result| {
            let _ = sender.try_send(matches!(result, MessageDialogResult::Custom(label) if label == APPROVE));
        },
    );
    if !receiver.recv().await.ok_or("unavailable")? {
        return Ok(false);
    }
    if save_history {
        {
            let runtime = lock(&monitor.runtime);
            if !runtime.flow_intent_matches(scope, intent)
                || engine_state.while_current(&engine, || ()).is_none()
            {
                return Err("stale_scope");
            }
        }
        let (sender, mut receiver) = async_runtime::channel(1);
        const SAVE: &str = "Save Flow History";
        crate::native_confirmation::show(
            &window,
            "Save live flow history?",
            format!(
                "Save TCP and UDP address and port pairs, times, and packet and byte counts from {name} to this local workspace. Approved local addresses:\n{addresses}\n\nWorkspace retention limits apply. Stop live flows, pause monitoring, or quit to end this approval.",
            ),
            SAVE,
            move |result| {
                let _ = sender.try_send(matches!(result, MessageDialogResult::Custom(label) if label == SAVE));
            },
        );
        if !receiver.recv().await.ok_or("unavailable")? {
            return Ok(false);
        }
    }

    let monitor_runtime = Arc::clone(&monitor.runtime);
    let app = window.app_handle().clone();
    async_runtime::spawn_blocking(move || {
        let state = app.try_state::<EngineStatus>().ok_or("stale_scope")?;
        let runtime_ref = Arc::downgrade(&monitor_runtime);
        let engine_ref = Arc::downgrade(&engine);
        let worker_app = app.clone();
        let mut runtime = lock(&monitor_runtime);
        if !runtime.flow_intent_matches(scope, intent) {
            return Err("stale_scope");
        }
        let mut storage = None;
        let result = state.while_current(&engine, || {
            if save_history {
                storage = Some(engine.approve_live_flow_storage(scope, interface.addresses())
                    .map_err(|_| "live_flow_storage_unavailable")?);
            }
            LiveFlowSession::start_after_approval(scope, interface, storage.as_ref(), move |action| {
                let (Some(runtime), Some(engine), Some(state)) = (
                    runtime_ref.upgrade(),
                    engine_ref.upgrade(),
                    worker_app.try_state::<EngineStatus>(),
                ) else {
                    action(None);
                    return;
                };
                let runtime = lock(&runtime);
                let scope = if runtime.live_flow_intent == intent {
                    runtime.flow_scope(generation).map(|(scope, _)| scope)
                } else {
                    None
                };
                if state.while_current(&engine, || action(scope)).is_none() {
                    action(None);
                }
            }).map_err(|_| "unavailable")
        }).ok_or("stale_scope")?;
        match result {
            Ok(session) => {
                runtime.live_flow = Some(session);
                Ok(true)
            }
            Err(error) => {
                drop(runtime);
                if let Some(storage) = storage {
                    let _ = storage.retire();
                }
                Err(error)
            }
        }
    }).await.map_err(|_| "unavailable")?
}

#[tauri::command]
pub(crate) async fn monitor_stop_live_flow(
    generation: u64,
    monitor: State<'_, DesktopMonitor>,
    engine_state: State<'_, EngineStatus>,
) -> Result<(), &'static str> {
    let engine = ready_generation(&engine_state, generation)?;
    let cleanup = {
        let mut runtime = lock(&monitor.runtime);
        engine_state
            .while_current(&engine, || MonitorCleanup::detach(&monitor, &mut runtime, false))
            .ok_or("stale_scope")?
    };
    if cleanup.flow.is_some() {
        async_runtime::spawn_blocking(move || cleanup.stop())
            .await
            .map_err(|_| "unavailable")?;
    }
    Ok(())
}

#[tauri::command]
pub(crate) fn monitor_live_flow_status(
    generation: u64,
    monitor: State<'_, DesktopMonitor>,
    engine_state: State<'_, EngineStatus>,
) -> Result<Value, &'static str> {
    let engine = ready_generation(&engine_state, generation)?;
    let runtime = lock(&monitor.runtime);
    engine_state.while_current(&engine, || {
        let scope = runtime.flow_scope(generation).map(|(scope, _)| scope);
        runtime.live_flow.as_ref().and_then(|session| session.with_status(scope, |status| match status {
            LiveFlowSessionStatus::Opening => json!({"phase": "opening"}),
            LiveFlowSessionStatus::Active { window, delivery_gap } => json!({
                "phase": "active", "window": window.as_ref().map(project_window),
                "saving_history": session.saves_history(), "delivery_gap": delivery_gap,
            }),
            LiveFlowSessionStatus::Unavailable(error) => json!({"phase": "unavailable", "issue": source_code(*error)}),
        })).unwrap_or_else(|| json!({"phase": "idle"}))
    }).ok_or("stale_scope")
}

#[tauri::command]
pub(crate) async fn monitor_live_flow_history(
    generation: u64,
    before: Option<String>,
    engine_state: State<'_, EngineStatus>,
) -> Result<Value, &'static str> {
    let before = before
        .as_deref()
        .map(|cursor| {
            cursor.parse::<i64>().ok().filter(|value| *value > 0 && cursor == value.to_string())
                .ok_or("invalid_live_flow_cursor")
        })
        .transpose()?;
    let engine = ready_generation(&engine_state, generation)?;
    let reader = Arc::clone(&engine);
    let page = async_runtime::spawn_blocking(move || reader.live_flow_history(before, 8))
        .await.map_err(|_| "live_flow_history_unavailable")?;
    if engine_state.while_current(&engine, || ()).is_none() {
        return Err("stale_scope");
    }
    let page = page.map_err(|error| match error.as_str() {
        "live_flow_history_busy" => "live_flow_history_busy",
        "live_flow_history_unsupported" => "live_flow_history_unsupported",
        _ => "live_flow_history_unavailable",
    })?;
    Ok(json!({
        "windows": page.windows,
        "next_cursor": page.next_cursor.map(|cursor| cursor.to_string()),
    }))
}

fn project_window(window: &LiveFlowWindow) -> Value {
    let coverage = match window.coverage {
        LiveFlowCoverage::Complete => "complete",
        LiveFlowCoverage::Partial(_) => "partial",
        LiveFlowCoverage::Unavailable => "unavailable",
    };
    let flows: Vec<_> = window.flows.iter().map(|flow| json!({
        "source_address": flow.source.address,
        "source_port": flow.source.port,
        "destination_address": flow.destination.address,
        "destination_port": flow.destination.port,
        "protocol": flow.protocol,
        "direction": if flow.direction == LiveFlowDirection::Inbound { "inbound" } else { "outbound" },
        "packets": flow.packet_count.to_string(),
        "captured_bytes": flow.observed_bytes.to_string(),
    })).collect();
    json!({
        "start_ms": window.start_ms,
        "end_ms": window.end_ms,
        "coverage": coverage,
        "flows": flows,
    })
}
