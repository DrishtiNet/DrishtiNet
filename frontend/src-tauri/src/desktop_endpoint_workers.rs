//! [INPUT]: Uses native consent, the current workspace generation and an enrolled telemetry scope.
//! [OUTPUT]: Starts, inspects and drains bounded host and publishing workers.
//! [POS]: Isolates each enrolled host peer and source. A local publisher uses one enrollment across its sources.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{
    collections::BTreeSet,
    io,
    net::IpAddr,
    sync::{Arc, Condvar, Mutex},
    thread::{self, JoinHandle},
};

use serde::Deserialize;

use crate::{
    endpoint_counter_wire::uuid_bytes,
    endpoint_telemetry::{Control, Phase, SessionDescriptor},
    endpoint_telemetry_wire::{hex, Scope},
};

const MAX_HOST_PEERS: usize = 4;
const MAX_TERMINAL_WORKERS: usize = 8;

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum PeerMode {
    Counters,
    Flows,
}

impl PeerMode {
    fn busy_error(self) -> &'static str {
        match self {
            Self::Counters => "counter_session_busy",
            Self::Flows => "flow_session_busy",
        }
    }

    fn thread_name(self) -> &'static str {
        match self {
            Self::Counters => "endpoint-counter-session",
            Self::Flows => "endpoint-flow-session",
        }
    }
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum PeerRole {
    Host,
    Endpoint,
}

pub(super) enum WorkerSelection<'a> {
    Host {
        endpoint: &'a str,
        credential: &'a str,
    },
    Publisher,
    Unique,
}

impl<'a> WorkerSelection<'a> {
    pub(super) fn from_command(
        role: Option<PeerRole>,
        endpoint: Option<&'a str>,
        credential: Option<&'a str>,
    ) -> Result<Self, &'static str> {
        match (role, endpoint, credential) {
            (None | Some(PeerRole::Host), Some(endpoint), Some(credential))
                if uuid_bytes(endpoint).is_some() && hex::<32>(credential).is_some() =>
            {
                Ok(Self::Host {
                    endpoint,
                    credential,
                })
            }
            (Some(PeerRole::Endpoint), None, None) => Ok(Self::Publisher),
            (None, None, None) => Ok(Self::Unique),
            _ => Err("peer_session_invalid_selector"),
        }
    }

    fn matches(&self, worker: &Worker) -> bool {
        match self {
            Self::Host {
                endpoint,
                credential,
            } => {
                worker.host()
                    && worker.scope.enrollment.endpoint_id == *endpoint
                    && worker.scope.enrollment.fingerprint == *credential
            }
            Self::Publisher => !worker.host(),
            Self::Unique => true,
        }
    }
}

#[derive(PartialEq, Eq)]
pub(crate) struct WorkerScope {
    generation: u64,
    enrollment: Scope,
    interface_id: String,
    address: IpAddr,
    pin: String,
}

impl WorkerScope {
    pub(crate) fn new(
        generation: u64,
        descriptor: &SessionDescriptor,
        interface_id: String,
    ) -> Self {
        Self {
            generation,
            enrollment: descriptor.scope.clone(),
            interface_id,
            address: descriptor.address.ip(),
            pin: descriptor.leaf_pin.clone(),
        }
    }
}

#[derive(Default)]
pub(crate) struct EndpointTelemetry {
    workers: Mutex<Vec<Worker>>,
    drained: Condvar,
}

pub(crate) struct HostPhase {
    pub(crate) endpoint_id: String,
    pub(crate) credential_revision: String,
    pub(crate) mode: PeerMode,
    pub(crate) phase: Phase,
}

struct Worker {
    mode: PeerMode,
    scope: WorkerScope,
    control: Arc<Control>,
    role: PeerRole,
    // A worker being joined stays reserved so another worker cannot replace it early.
    thread: Option<JoinHandle<()>>,
}

impl Worker {
    fn host(&self) -> bool {
        self.role == PeerRole::Host
    }

    fn active(&self) -> bool {
        self.thread
            .as_ref()
            .is_none_or(|thread| !thread.is_finished())
    }

    fn phase(&self) -> Phase {
        match self.control.phase() {
            Phase::Disconnected if self.active() => Phase::Reconnecting,
            phase => phase,
        }
    }
}

impl EndpointTelemetry {
    pub(crate) fn host_phases(&self, generation: u64) -> Vec<HostPhase> {
        let workers = self
            .workers
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        workers
            .iter()
            .filter(|worker| worker.host() && worker.scope.generation == generation)
            .map(|worker| HostPhase {
                endpoint_id: worker.scope.enrollment.endpoint_id.clone(),
                credential_revision: worker.scope.enrollment.fingerprint.clone(),
                mode: worker.mode,
                phase: worker.phase(),
            })
            .collect()
    }

    pub(crate) fn check_host(
        &self,
        generation: u64,
        mode: PeerMode,
        endpoint_id: &str,
    ) -> Result<(), &'static str> {
        let workers = self
            .workers
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        check_host_capacity(&workers, generation, mode, endpoint_id)
    }

    pub(crate) fn publisher_busy(&self, generation: u64, mode: PeerMode) -> bool {
        self.workers
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .iter()
            .any(|worker| {
                !worker.host()
                    && worker.mode == mode
                    && worker.scope.generation == generation
                    && worker.active()
            })
    }

    pub(crate) fn start(
        &self,
        mode: PeerMode,
        role: PeerRole,
        scope: WorkerScope,
        run: impl FnOnce(&Control) -> io::Result<()> + Send + 'static,
    ) -> Result<(), &'static str> {
        let mut workers = self
            .workers
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let endpoint_id = &scope.enrollment.endpoint_id;
        if role == PeerRole::Host {
            check_host_capacity(&workers, scope.generation, mode, endpoint_id)?;
        }
        let same_target = |worker: &Worker| {
            worker.role == role
                && (role == PeerRole::Endpoint
                    || worker.scope.enrollment.endpoint_id == *endpoint_id)
        };
        for worker in workers.iter().filter(|worker| worker.active()) {
            if same_target(worker) && worker.mode == mode {
                return Err(mode.busy_error());
            }
            if worker.scope.generation != scope.generation
                || (same_target(worker) && worker.scope != scope)
                || (!same_target(worker) && worker.scope.enrollment == scope.enrollment)
            {
                return Err("peer_session_scope_conflict");
            }
        }

        // Retain a bounded set of terminal phases for recent sessions.
        workers.retain(|worker| worker.active() || !(same_target(worker) && worker.mode == mode));
        while workers.iter().filter(|worker| !worker.active()).count() >= MAX_TERMINAL_WORKERS {
            if let Some(index) = workers.iter().position(|worker| !worker.active()) {
                workers.remove(index);
            }
        }

        let control = Arc::new(Control::new(match role {
            PeerRole::Host => Phase::AwaitingEndpoint,
            PeerRole::Endpoint => Phase::Connecting,
        }));
        let runner = Arc::clone(&control);
        let thread = thread::Builder::new()
            .name(mode.thread_name().into())
            .spawn(move || {
                let result = run(&runner);
                if !matches!(
                    runner.phase(),
                    Phase::PermissionDenied | Phase::SourceUnavailable | Phase::ConsentExpired
                ) {
                    runner.publish(if result.is_err() {
                        Phase::Disconnected
                    } else {
                        Phase::Retired
                    });
                }
            })
            .map_err(|_| "peer_session_unavailable")?;
        workers.push(Worker {
            mode,
            scope,
            control,
            role,
            thread: Some(thread),
        });
        Ok(())
    }

    pub(super) fn status(
        &self,
        generation: u64,
        mode: PeerMode,
        selection: WorkerSelection<'_>,
    ) -> Result<Phase, &'static str> {
        let workers = self
            .workers
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let mut eligible = workers.iter().filter(|worker| {
            worker.scope.generation == generation
                && worker.mode == mode
                && selection.matches(worker)
        });
        let Some(first) = eligible.next() else {
            return Ok(Phase::Off);
        };
        if eligible.next().is_some() {
            return Err("peer_session_ambiguous");
        }
        Ok(first.phase())
    }

    pub(super) fn stop(
        &self,
        generation: u64,
        mode: PeerMode,
        selection: WorkerSelection<'_>,
    ) -> Result<(), &'static str> {
        self.drain(
            |worker| {
                worker.scope.generation == generation
                    && worker.mode == mode
                    && selection.matches(worker)
            },
            true,
            true,
        )
    }

    pub(super) fn retire_all(&self) {
        let _ = self.drain(|_| true, false, false);
    }

    pub(super) fn retire_publisher(&self, generation: u64) {
        let _ = self.drain(
            |worker| worker.scope.generation == generation && !worker.host(),
            false,
            false,
        );
    }

    pub(super) fn retire_host(&self, generation: u64, endpoint: &str, credential: &str) {
        let selected = WorkerSelection::Host {
            endpoint,
            credential,
        };
        let _ = self.drain(
            |worker| worker.scope.generation == generation && selected.matches(worker),
            false,
            false,
        );
    }

    fn drain(
        &self,
        select: impl Fn(&Worker) -> bool,
        graceful_publisher: bool,
        unique: bool,
    ) -> Result<(), &'static str> {
        let (joining, controls) = {
            let mut workers = self
                .workers
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            if unique && workers.iter().filter(|worker| select(worker)).count() > 1 {
                return Err("peer_session_ambiguous");
            }
            let mut joining = Vec::new();
            let mut controls = Vec::new();
            for worker in workers.iter_mut().filter(|worker| select(worker)) {
                if graceful_publisher && !worker.host() {
                    worker.control.stop_after_exchange();
                } else {
                    worker.control.retire();
                }
                controls.push(Arc::clone(&worker.control));
                if let Some(thread) = worker.thread.take() {
                    joining.push((Arc::clone(&worker.control), thread));
                }
            }
            (joining, controls)
        };
        for (joined, thread) in joining {
            let _ = thread.join();
            let mut workers = self
                .workers
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            workers.retain(|worker| !Arc::ptr_eq(&worker.control, &joined));
            self.drained.notify_all();
        }
        let workers = self
            .workers
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        drop(self.drained.wait_while(workers, |workers| {
            workers.iter().any(|worker| {
                controls
                    .iter()
                    .any(|control| Arc::ptr_eq(control, &worker.control))
            })
        }));
        Ok(())
    }
}

fn check_host_capacity(
    workers: &[Worker],
    generation: u64,
    mode: PeerMode,
    endpoint_id: &str,
) -> Result<(), &'static str> {
    let hosts = workers
        .iter()
        .filter(|worker| worker.scope.generation == generation && worker.host() && worker.active());
    let mut enrolled = BTreeSet::new();
    for worker in hosts {
        let peer = worker.scope.enrollment.endpoint_id.as_str();
        if peer == endpoint_id && mode == worker.mode {
            return Err(mode.busy_error());
        }
        enrolled.insert(peer);
    }
    if enrolled.len() >= MAX_HOST_PEERS && !enrolled.contains(endpoint_id) {
        return Err("peer_fleet_capacity");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::mpsc, time::Duration};

    fn scope(peer: u8) -> WorkerScope {
        WorkerScope {
            generation: 5,
            enrollment: Scope {
                installation_id: "b39389b2-6819-453a-be31-b3d9f5ddc282".into(),
                workspace_id: "b39389b2-6819-453a-be31-b3d9f5ddc283".into(),
                organization_id: "b39389b2-6819-453a-be31-b3d9f5ddc284".into(),
                endpoint_id: format!("b39389b2-6819-453a-be31-b3d9f5ddc3{peer:02x}"),
                fingerprint: format!("{peer:02x}").repeat(32),
            },
            interface_id: "7:en7".into(),
            address: "192.0.2.7".parse().unwrap(),
            pin: "ab".repeat(32),
        }
    }

    fn target(scope: &WorkerScope) -> WorkerSelection<'_> {
        WorkerSelection::from_command(
            Some(PeerRole::Host),
            Some(&scope.enrollment.endpoint_id),
            Some(&scope.enrollment.fingerprint),
        )
        .unwrap()
    }

    fn wait_for_stop(control: &Control) -> io::Result<()> {
        while control.live() {
            thread::sleep(Duration::from_millis(1));
        }
        Ok(())
    }

    #[test]
    fn peers_run_concurrently_and_only_the_exact_credential_and_source_stop() {
        let workers = EndpointTelemetry::default();
        let a = scope(1);
        let b = scope(2);
        for (mode, peer) in [
            (PeerMode::Counters, 1),
            (PeerMode::Flows, 1),
            (PeerMode::Counters, 2),
        ] {
            workers
                .start(mode, PeerRole::Host, scope(peer), wait_for_stop)
                .unwrap();
        }
        let mut stale = scope(1);
        stale.enrollment.fingerprint = scope(3).enrollment.fingerprint;
        workers.stop(5, PeerMode::Counters, target(&stale)).unwrap();
        workers.stop(4, PeerMode::Counters, target(&a)).unwrap();
        assert_eq!(
            workers.stop(5, PeerMode::Counters, WorkerSelection::Unique),
            Err("peer_session_ambiguous")
        );
        assert_eq!(
            workers.status(5, PeerMode::Counters, WorkerSelection::Unique),
            Err("peer_session_ambiguous")
        );
        assert_eq!(
            workers.status(5, PeerMode::Counters, target(&a)),
            Ok(Phase::AwaitingEndpoint)
        );
        workers.stop(5, PeerMode::Counters, target(&a)).unwrap();
        assert_eq!(
            workers.status(5, PeerMode::Counters, target(&a)),
            Ok(Phase::Off)
        );
        assert_eq!(
            workers.status(5, PeerMode::Flows, target(&a)),
            Ok(Phase::AwaitingEndpoint)
        );
        workers.retire_host(5, &a.enrollment.endpoint_id, &a.enrollment.fingerprint);
        assert_eq!(
            workers.status(5, PeerMode::Flows, target(&a)),
            Ok(Phase::Off)
        );
        assert_eq!(
            workers.status(5, PeerMode::Counters, target(&b)),
            Ok(Phase::AwaitingEndpoint)
        );
        workers.retire_all();
        assert_eq!(
            workers.status(5, PeerMode::Counters, target(&b)),
            Ok(Phase::Off)
        );
    }

    #[test]
    fn limits_host_peers_and_keeps_one_publishing_enrollment() {
        let workers = EndpointTelemetry::default();
        for peer in 1..=4 {
            workers
                .start(
                    PeerMode::Counters,
                    PeerRole::Host,
                    scope(peer),
                    wait_for_stop,
                )
                .unwrap();
        }
        let mut wrong_plan = scope(1);
        wrong_plan.interface_id = "8:en8".into();
        assert_eq!(
            workers.start(PeerMode::Flows, PeerRole::Host, wrong_plan, wait_for_stop),
            Err("peer_session_scope_conflict")
        );
        workers
            .start(PeerMode::Flows, PeerRole::Host, scope(1), wait_for_stop)
            .unwrap();
        assert_eq!(
            workers.start(PeerMode::Flows, PeerRole::Host, scope(5), wait_for_stop),
            Err("peer_fleet_capacity")
        );
        workers
            .start(
                PeerMode::Counters,
                PeerRole::Endpoint,
                scope(6),
                wait_for_stop,
            )
            .unwrap();
        assert_eq!(
            workers.start(PeerMode::Flows, PeerRole::Endpoint, scope(7), wait_for_stop),
            Err("peer_session_scope_conflict")
        );
        let mut wrong_plan = scope(6);
        wrong_plan.interface_id = "8:en8".into();
        assert_eq!(
            workers.start(
                PeerMode::Flows,
                PeerRole::Endpoint,
                wrong_plan,
                wait_for_stop
            ),
            Err("peer_session_scope_conflict")
        );
        workers
            .start(PeerMode::Flows, PeerRole::Endpoint, scope(6), wait_for_stop)
            .unwrap();
        assert!(workers.host_phases(4).is_empty());
        let host_phases = workers.host_phases(5);
        assert_eq!(host_phases.len(), 5);
        assert!(host_phases
            .iter()
            .all(|row| row.phase == Phase::AwaitingEndpoint));
        assert_eq!(
            host_phases
                .iter()
                .filter(|row| row.endpoint_id == scope(1).enrollment.endpoint_id
                    && row.credential_revision == scope(1).enrollment.fingerprint)
                .count(),
            2
        );
        workers.retire_publisher(5);
        assert_eq!(
            workers.status(5, PeerMode::Flows, WorkerSelection::Publisher),
            Ok(Phase::Off)
        );
        assert_eq!(
            workers.status(5, PeerMode::Flows, target(&scope(1))),
            Ok(Phase::AwaitingEndpoint)
        );
        workers.retire_all();
    }

    #[test]
    fn reserves_draining_worker_while_another_endpoint_can_open() {
        let workers = EndpointTelemetry::default();
        let (ready, read_ready) = mpsc::channel();
        let (stopping, read_stopping) = mpsc::channel();
        let (release, read_release) = mpsc::channel();
        workers
            .start(
                PeerMode::Counters,
                PeerRole::Host,
                scope(1),
                move |control| {
                    control.publish(Phase::Disconnected);
                    ready.send(()).unwrap();
                    wait_for_stop(control)?;
                    stopping.send(()).unwrap();
                    let _ = read_release.recv_timeout(Duration::from_secs(5));
                    Ok(())
                },
            )
            .unwrap();
        read_ready.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(
            workers.status(5, PeerMode::Counters, target(&scope(1))),
            Ok(Phase::Reconnecting)
        );
        thread::scope(|threads| {
            let stop = threads.spawn(|| workers.stop(5, PeerMode::Counters, target(&scope(1))));
            read_stopping.recv_timeout(Duration::from_secs(2)).unwrap();
            assert_eq!(
                workers.start(PeerMode::Counters, PeerRole::Host, scope(1), wait_for_stop),
                Err("counter_session_busy")
            );
            workers
                .start(PeerMode::Counters, PeerRole::Host, scope(2), wait_for_stop)
                .unwrap();
            release.send(()).unwrap();
            stop.join().unwrap().unwrap();
        });
        workers
            .start(PeerMode::Counters, PeerRole::Host, scope(1), wait_for_stop)
            .unwrap();
        workers.retire_all();
    }
}
