//! [INPUT]: Receives engine generations from the native caller and run ID entropy from getrandom.
//! [OUTPUT]: Provides CounterfactualState and owned CounterfactualRun tokens with cancellation status.
//! [POS]: Owns the native simulation slot and decides whether a completion can publish.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex, PoisonError,
};

pub(crate) struct CounterfactualRun {
    id: String,
    cancelled: AtomicBool,
}

impl CounterfactualRun {
    pub(crate) fn id(&self) -> &str {
        &self.id
    }

    pub(crate) fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }
}

#[derive(Default)]
struct RunState {
    generation: u64,
    invalidated: bool,
    active: Option<Arc<CounterfactualRun>>,
}

#[derive(Default)]
pub(crate) struct CounterfactualState(Mutex<RunState>);

impl CounterfactualState {
    pub(crate) fn admit(&self, generation: u64) -> Result<Arc<CounterfactualRun>, &'static str> {
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if generation < state.generation || (generation == state.generation && state.invalidated) {
            return Err("Local engine generation changed");
        }
        if state.active.is_some() {
            return Err("Local engine is busy");
        }

        let mut bytes = [0; 16];
        getrandom::fill(&mut bytes).map_err(|_| "Simulation run ID is unavailable")?;
        let run = Arc::new(CounterfactualRun {
            id: format!("{:032x}", u128::from_be_bytes(bytes)),
            cancelled: AtomicBool::new(false),
        });
        state.generation = generation;
        state.invalidated = false;
        state.active = Some(Arc::clone(&run));
        Ok(run)
    }

    pub(crate) fn cancel(&self, generation: u64) -> Option<String> {
        let state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if state.generation != generation {
            return None;
        }
        let run = state.active.as_ref()?;
        run.cancelled.store(true, Ordering::Release);
        Some(run.id.clone())
    }

    /// Releases the matching slot and returns whether its result can publish.
    pub(crate) fn finalize(&self, run: &Arc<CounterfactualRun>) -> bool {
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if !state.active.as_ref().is_some_and(|active| Arc::ptr_eq(active, run)) {
            return false;
        }
        state.active = None;
        !run.is_cancelled()
    }

    /// Retires the supplied engine generation and all earlier generations.
    pub(crate) fn invalidate_generation(&self, generation: u64) {
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if generation < state.generation {
            return;
        }
        if let Some(run) = state.active.take() {
            run.cancelled.store(true, Ordering::Release);
        }
        state.generation = generation;
        state.invalidated = true;
    }
}
