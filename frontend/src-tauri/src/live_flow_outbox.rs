//! [INPUT]: Takes a broker-approved storage UUID, its exact native scope, and completed flow windows.
//! [OUTPUT]: Queues bounded batches, delivers them in order, and reports a latched delivery gap.
//! [POS]: Holds prepared bytes in memory until the native caller confirms a validated commit or retires the approval.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::collections::VecDeque;

use crate::{
    live_flow_delivery::LiveFlowBatch,
    live_flow_window::{LiveFlowScope, LiveFlowWindow},
};

const MAX_PENDING_BATCHES: usize = 4;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum LiveFlowOutboxError {
    Retired,
    StaleScope,
    InvalidWindow,
    WindowOutOfOrder,
    DeliveryGap,
    SequenceExhausted,
    Prepare(String),
    Commit(String),
}

pub(crate) struct LiveFlowOutbox {
    session_id: String,
    scope: LiveFlowScope,
    pending: VecDeque<LiveFlowBatch>,
    last_seq: i64,
    last_end_ms: Option<u64>,
    delivery_gap: bool,
    retired: bool,
}

impl LiveFlowOutbox {
    /// Use the UUID returned by the broker after separate storage approval for this scope.
    pub(crate) fn after_approval(session_id: String, scope: LiveFlowScope) -> Self {
        Self {
            session_id,
            scope,
            pending: VecDeque::with_capacity(MAX_PENDING_BATCHES),
            last_seq: 0,
            last_end_ms: None,
            delivery_gap: false,
            retired: false,
        }
    }

    pub(crate) fn session_id(&self) -> &str {
        &self.session_id
    }

    pub(crate) fn has_delivery_gap(&self) -> bool {
        self.delivery_gap
    }

    /// Return the sequence assigned to the newly queued window.
    pub(crate) fn enqueue(&mut self, window: &LiveFlowWindow) -> Result<i64, LiveFlowOutboxError> {
        self.require_scope(Some(window.scope))?;
        if self.delivery_gap {
            return Err(LiveFlowOutboxError::DeliveryGap);
        }
        if window.start_ms >= window.end_ms {
            return Err(LiveFlowOutboxError::InvalidWindow);
        }
        if self.last_end_ms.is_some_and(|end_ms| window.start_ms < end_ms) {
            return Err(LiveFlowOutboxError::WindowOutOfOrder);
        }
        if self.pending.len() == MAX_PENDING_BATCHES {
            self.delivery_gap = true;
            return Err(LiveFlowOutboxError::DeliveryGap);
        }

        let seq = self
            .last_seq
            .checked_add(1)
            .ok_or(LiveFlowOutboxError::SequenceExhausted)?;
        let batch = LiveFlowBatch::prepare(&self.session_id, seq, window)
            .map_err(LiveFlowOutboxError::Prepare)?;
        self.pending.push_back(batch);
        self.last_seq = seq;
        self.last_end_ms = Some(window.end_ms);
        Ok(seq)
    }

    /// The trusted callback returns the result of LiveFlowBatch::commit. An error retains
    /// the prepared batch for retry. Ok(false) means the queue is empty.
    pub(crate) fn deliver_next(
        &mut self,
        current_scope: Option<LiveFlowScope>,
        commit: impl FnOnce(&LiveFlowBatch) -> Result<(), String>,
    ) -> Result<bool, LiveFlowOutboxError> {
        self.require_scope(current_scope)?;
        let Some(batch) = self.pending.front() else {
            return Ok(false);
        };
        commit(batch).map_err(LiveFlowOutboxError::Commit)?;
        self.pending.pop_front();
        Ok(true)
    }

    pub(crate) fn retire(&mut self) {
        self.retired = true;
        self.pending.clear();
    }

    fn require_scope(&self, current_scope: Option<LiveFlowScope>) -> Result<(), LiveFlowOutboxError> {
        if self.retired {
            return Err(LiveFlowOutboxError::Retired);
        }
        if current_scope != Some(self.scope) {
            return Err(LiveFlowOutboxError::StaleScope);
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "live_flow_outbox_tests.rs"]
mod tests;
