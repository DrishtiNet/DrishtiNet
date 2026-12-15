//! [INPUT]: Receives the engine phase, generation, and authenticated connection from the supervisor.
//! [OUTPUT]: Provides EnginePhase, RuntimeStatus, EngineStatus, and the runtime_status command.
//! [POS]: Closes admission on retirement and fences native operations against the ready engine.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::sync::{Arc, Mutex, PoisonError};

use crate::sidecar_supervisor::ReadyEngine;
use serde::Serialize;
use tauri::State;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EnginePhase {
    Starting,
    Ready,
    Restarting,
    Unavailable,
    Stopping,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct RuntimeStatus {
    pub phase: EnginePhase,
    pub generation: u64,
}

struct RuntimeState {
    status: RuntimeStatus,
    ready: Option<Arc<ReadyEngine>>,
}

pub struct EngineStatus(Mutex<RuntimeState>);

impl Default for EngineStatus {
    fn default() -> Self {
        Self(Mutex::new(RuntimeState {
            status: RuntimeStatus {
                phase: EnginePhase::Starting,
                generation: 1,
            },
            ready: None,
        }))
    }
}

impl EngineStatus {
    pub fn update(&self, phase: EnginePhase, generation: u64) -> bool {
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if state.status.phase == EnginePhase::Stopping {
            return false;
        }
        if let Some(ready) = state.ready.take() {
            ready.retire_renderer();
        }
        state.status = RuntimeStatus { phase, generation };
        true
    }

    pub(crate) fn publish(&self, ready: Arc<ReadyEngine>) -> bool {
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if state.status.phase == EnginePhase::Stopping {
            return false;
        }
        state.status = RuntimeStatus {
            phase: EnginePhase::Ready,
            generation: ready.generation(),
        };
        if let Some(previous) = state.ready.replace(ready) {
            previous.retire_renderer();
        }
        true
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn retire_for_capture(&self, generation: u64) -> bool {
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if state.status.phase != EnginePhase::Ready || state.status.generation != generation {
            return false;
        }
        let Some(ready) = state.ready.take() else {
            return false;
        };
        ready.retire_renderer();
        state.status.phase = EnginePhase::Unavailable;
        true
    }

    pub(crate) fn connection(&self) -> Option<Arc<ReadyEngine>> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .ready
            .clone()
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn while_current<T>(
        &self,
        engine: &Arc<ReadyEngine>,
        action: impl FnOnce() -> T,
    ) -> Option<T> {
        let state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        state
            .ready
            .as_ref()
            .is_some_and(|ready| Arc::ptr_eq(ready, engine))
            .then(action)
    }

    pub fn snapshot(&self) -> RuntimeStatus {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).status
    }
}

#[tauri::command]
pub fn runtime_status(state: State<'_, EngineStatus>) -> RuntimeStatus {
    state.snapshot()
}
