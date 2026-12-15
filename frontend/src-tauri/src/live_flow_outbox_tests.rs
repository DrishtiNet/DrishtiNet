//! [INPUT]: Supplies synthetic approvals, timed windows, and commit callback outcomes.
//! [OUTPUT]: Verifies retry identity, FIFO capacity, window order, scope fencing, and retirement.
//! [POS]: Exercises outbox transitions in memory.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use super::*;
use crate::{
    live_flow_window::{LiveFlowCoverage, LiveFlowSource},
    monitor_state::MonitorState,
};

const SESSION_ID: &str = "8b0a3282-3c64-42bb-830e-c73ecaa1ff02";
const WINDOW_MS: u64 = 5_000;

fn scope(monitor: &mut MonitorState) -> LiveFlowScope {
    let pending = monitor.begin_start().unwrap();
    LiveFlowScope {
        engine_generation: 2,
        session: monitor.start(pending, "fixture".into(), [0; 4]).unwrap(),
        interface_index: 7,
    }
}

fn window(scope: LiveFlowScope, start_ms: u64) -> LiveFlowWindow {
    LiveFlowWindow {
        version: 1,
        source: LiveFlowSource::MacosPcapBpf,
        scope,
        start_ms,
        end_ms: start_ms + WINDOW_MS,
        coverage: LiveFlowCoverage::Complete,
        flows: Vec::new(),
    }
}

#[test]
fn retries_the_same_prepared_batch_after_a_lost_ack() {
    let scope = scope(&mut MonitorState::new(true));
    let mut outbox = LiveFlowOutbox::after_approval(SESSION_ID.into(), scope);
    assert_eq!(outbox.session_id(), SESSION_ID);
    assert_eq!(outbox.enqueue(&window(scope, 0)), Ok(1));
    assert_eq!(outbox.enqueue(&window(scope, WINDOW_MS)), Ok(2));

    let mut attempted = None;
    assert_eq!(
        outbox.deliver_next(Some(scope), |batch| {
            attempted = Some(std::ptr::from_ref(batch));
            Err("lost ACK".into())
        }),
        Err(LiveFlowOutboxError::Commit("lost ACK".into()))
    );
    assert_eq!(
        outbox.deliver_next(Some(scope), |batch| {
            assert_eq!(Some(std::ptr::from_ref(batch)), attempted);
            Ok(())
        }),
        Ok(true)
    );
    assert_eq!(
        outbox.deliver_next(Some(scope), |batch| {
            assert_ne!(Some(std::ptr::from_ref(batch)), attempted);
            Ok(())
        }),
        Ok(true)
    );
    assert_eq!(
        outbox.deliver_next(Some(scope), |_| panic!("queue is empty")),
        Ok(false)
    );
}

#[test]
fn overflow_latches_a_gap_and_allows_the_first_four_batches_to_drain() {
    let scope = scope(&mut MonitorState::new(true));
    let mut outbox = LiveFlowOutbox::after_approval(SESSION_ID.into(), scope);
    for index in 0..4 {
        assert_eq!(
            outbox.enqueue(&window(scope, index * WINDOW_MS)),
            Ok(index as i64 + 1)
        );
    }
    assert!(!outbox.has_delivery_gap());
    assert_eq!(
        outbox.enqueue(&window(scope, 4 * WINDOW_MS)),
        Err(LiveFlowOutboxError::DeliveryGap)
    );
    for _ in 0..4 {
        assert_eq!(outbox.deliver_next(Some(scope), |_| Ok(())), Ok(true));
    }
    assert_eq!(
        outbox.deliver_next(Some(scope), |_| panic!("queue is empty")),
        Ok(false)
    );
    assert!(outbox.has_delivery_gap());
    assert_eq!(
        outbox.enqueue(&window(scope, 5 * WINDOW_MS)),
        Err(LiveFlowOutboxError::DeliveryGap)
    );
}

#[test]
fn rejects_changed_generation_epoch_and_interface() {
    let mut monitor = MonitorState::new(true);
    let previous = scope(&mut monitor);
    monitor.pause();
    let current = scope(&mut monitor);
    let mut outbox = LiveFlowOutbox::after_approval(SESSION_ID.into(), current);

    for stale in [
        previous,
        LiveFlowScope {
            engine_generation: 1,
            ..current
        },
        LiveFlowScope {
            interface_index: 8,
            ..current
        },
    ] {
        assert_eq!(
            outbox.enqueue(&window(stale, WINDOW_MS)),
            Err(LiveFlowOutboxError::StaleScope)
        );
    }
    assert_eq!(outbox.enqueue(&window(current, 0)), Ok(1));
    for stale in [Some(previous), None] {
        assert_eq!(
            outbox.deliver_next(stale, |_| panic!("approval is stale")),
            Err(LiveFlowOutboxError::StaleScope)
        );
    }
    assert_eq!(outbox.deliver_next(Some(current), |_| Ok(())), Ok(true));
}

#[test]
fn rejects_repeated_and_overlapping_windows_after_delivery() {
    let scope = scope(&mut MonitorState::new(true));
    let mut outbox = LiveFlowOutbox::after_approval(SESSION_ID.into(), scope);
    assert_eq!(outbox.enqueue(&window(scope, 0)), Ok(1));
    assert_eq!(outbox.deliver_next(Some(scope), |_| Ok(())), Ok(true));
    for start_ms in [0, WINDOW_MS - 1] {
        assert_eq!(
            outbox.enqueue(&window(scope, start_ms)),
            Err(LiveFlowOutboxError::WindowOutOfOrder)
        );
    }
    assert_eq!(outbox.enqueue(&window(scope, WINDOW_MS)), Ok(2));
}

#[test]
fn retirement_clears_pending_batches_and_rejects_delivery() {
    let scope = scope(&mut MonitorState::new(true));
    let mut outbox = LiveFlowOutbox::after_approval(SESSION_ID.into(), scope);
    assert_eq!(outbox.enqueue(&window(scope, 0)), Ok(1));
    outbox.retire();

    assert!(outbox.pending.is_empty());
    assert_eq!(
        outbox.deliver_next(Some(scope), |_| panic!("approval is retired")),
        Err(LiveFlowOutboxError::Retired)
    );
    assert_eq!(
        outbox.enqueue(&window(scope, WINDOW_MS)),
        Err(LiveFlowOutboxError::Retired)
    );
}
