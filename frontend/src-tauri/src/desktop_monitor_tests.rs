//! [INPUT]: Synthetic native monitor state and a disposable telemetry spool.
//! [OUTPUT]: Tests neighbor scope, cleanup ownership, and serialized monitor and flow restart admission.
//! [POS]: Verifies native monitor ownership without collecting traffic.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{sync::mpsc, thread, time::Duration};

use super::*;
use crate::{telemetry_journal::random_uuid, telemetry_spool};

#[test]
fn neighbor_save_candidate_requires_the_exact_running_scope() {
    let monitor = DesktopMonitor::default();
    let mut runtime = lock(&monitor.runtime);
    let interface_id = "7:fixture".to_owned();
    let consent = runtime.state.begin_start().unwrap();
    let epoch = runtime
        .state
        .start(consent, interface_id.clone(), [0; 4])
        .unwrap();
    let snapshot_id = "0".repeat(32);
    runtime.neighbor_candidate = Some(NeighborCandidate {
        epoch,
        generation: 8,
        interface_id,
        snapshot: MonitorNeighbors {
            version: 1,
            source: "ipv4_neighbor_cache".into(),
            snapshot_id: snapshot_id.clone(),
            interface_index: 7,
            acquired_at_ms: 42,
            observed_at_ms: (),
            observations: vec![],
            truncated: false,
        },
    });
    let current = runtime.neighbor_candidate(8, &snapshot_id).unwrap();
    let payload = serde_json::to_value(&current.snapshot).unwrap();
    assert_eq!(payload["observed_at_ms"], serde_json::Value::Null);
    assert!(runtime.neighbor_candidate(9, &snapshot_id).is_err());
    assert!(runtime.neighbor_candidate(8, "other").is_err());
    runtime.state.revoke();
    assert!(runtime.neighbor_candidate(8, &snapshot_id).is_err());
}

#[test]
fn capture_keeps_pending_telemetry_and_ordinary_quit_attempts_delivery() {
    let root = std::env::temp_dir().join(format!("drishti-capture-stop-{}", std::process::id()));
    std::fs::create_dir(&root).unwrap();
    let id = "01234567-89ab-4cde-8abc-0123456789ab";
    let spool = telemetry_spool::TelemetrySpool::open(&root, id, false).unwrap();
    spool.enqueue(id, 1, b"pending").unwrap();
    let acknowledged_delivery = || spool.acknowledge(id, 1).unwrap();
    NativeStop::Capture
        .drain(None, || Ok(()), acknowledged_delivery)
        .unwrap();
    assert_eq!(spool.pending().unwrap()[0].payload.as_slice(), b"pending");
    NativeStop::Quit
        .drain(None, || Ok(()), acknowledged_delivery)
        .unwrap();
    assert!(spool.pending().unwrap().is_empty());
    drop(spool);
    std::fs::remove_dir_all(root).unwrap();
}

struct CleanupFixture {
    monitor: DesktopMonitor,
    root: std::path::PathBuf,
}

impl CleanupFixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "drishti-monitor-cleanup-{}",
            random_uuid().unwrap()
        ));
        std::fs::create_dir(&root).unwrap();
        let monitor = DesktopMonitor::default();
        let journal = TelemetryJournal::fixture(&root, &random_uuid().unwrap(), 5);
        lock(&monitor.runtime).telemetry = Some(Arc::new(journal));
        Self { monitor, root }
    }
}

impl Drop for CleanupFixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

#[test]
fn detached_monitor_worker_fences_new_consent_until_it_joins() {
    let fixture = CleanupFixture::new();
    let monitor = &fixture.monitor;
    let (active, started) = mpsc::channel();
    let (release, released) = mpsc::channel();
    let worker =
        MonitorWorker::start_periodic("drishti-cleanup-fixture", Duration::ZERO, move || {
            active.send(()).unwrap();
            let _ = released.recv_timeout(Duration::from_secs(4));
            false
        })
        .unwrap();
    started.recv_timeout(Duration::from_secs(2)).unwrap();
    let (old_epoch, old_intent, cleanup) = {
        let mut runtime = lock(&monitor.runtime);
        let (consent, _) = runtime.begin_monitor_start(5).unwrap();
        let old_epoch = runtime
            .state
            .start(consent, "7:fixture".into(), [0; 4])
            .unwrap();
        let (_, _, old_intent) = runtime.begin_flow_start(5).unwrap();
        runtime.worker = Some(worker);
        runtime.state.pause();
        let cleanup = MonitorCleanup::detach(monitor, &mut runtime, true);
        (old_epoch, old_intent, cleanup)
    };
    thread::scope(|threads| {
        let join = threads.spawn(move || cleanup.stop());
        {
            let mut runtime = lock(&monitor.runtime);
            assert!(runtime.cleanup_in_progress());
            assert_eq!(
                runtime.begin_monitor_start(5).err(),
                Some("The previous monitoring session is still stopping")
            );
            assert_eq!(runtime.begin_flow_start(5).err(), Some("unavailable"));
            assert!(!runtime.state.sample(old_epoch, "7:fixture", [100; 4]));
        }
        release.send(()).unwrap();
        join.join().unwrap();
    });

    let mut runtime = lock(&monitor.runtime);
    assert!(!runtime.cleanup_in_progress());
    assert_eq!(runtime.state.snapshot().phase, MonitorPhase::Paused);
    assert_eq!(runtime.begin_flow_start(5).err(), Some("stale_scope"));
    let (fresh_consent, _) = runtime.begin_monitor_start(5).unwrap();
    assert_ne!(fresh_consent, old_epoch);
    runtime
        .state
        .start(fresh_consent, "7:fixture".into(), [0; 4])
        .unwrap();
    let (_, _, fresh_intent) = runtime.begin_flow_start(5).unwrap();
    assert_ne!(fresh_intent, old_intent);
}

#[test]
fn flow_start_stays_closed_until_every_cleanup_owner_releases() {
    let fixture = CleanupFixture::new();
    let monitor = &fixture.monitor;
    let (first, second, epoch, scope, intent) = {
        let mut runtime = lock(&monitor.runtime);
        let (consent, _) = runtime.begin_monitor_start(5).unwrap();
        let epoch = runtime
            .state
            .start(consent, "7:fixture".into(), [0; 4])
            .unwrap();
        let (scope, _, intent) = runtime.begin_flow_start(5).unwrap();
        assert!(runtime.flow_intent_matches(scope, intent));
        let first = MonitorCleanupFence::reserve(&mut runtime, &monitor.runtime);
        let second = MonitorCleanupFence::reserve(&mut runtime, &monitor.runtime);
        assert_eq!(runtime.begin_flow_start(5).err(), Some("unavailable"));
        assert!(!runtime.flow_intent_matches(scope, intent));
        (first, second, epoch, scope, intent)
    };
    drop(first);
    assert_eq!(
        lock(&monitor.runtime).begin_flow_start(5).err(),
        Some("unavailable")
    );
    drop(second);
    let runtime = lock(&monitor.runtime);
    assert!(runtime.begin_flow_start(5).is_ok());
    assert!(runtime.flow_intent_matches(scope, intent));
    assert!(runtime.state.is_running(epoch));
}
