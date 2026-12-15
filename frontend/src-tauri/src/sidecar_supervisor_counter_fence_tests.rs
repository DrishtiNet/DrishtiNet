//! [INPUT]: Uses the native engine gate and a synthetic authenticated loopback responder.
//! [OUTPUT]: Measures production mutex contention, typed status dispatch and capture retirement ordering.
//! [POS]: Exercises authenticated private transport and the runtime status command with the Tauri mock runtime.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{
    io::{ErrorKind, Write},
    net::{Ipv4Addr, TcpListener, TcpStream},
};

use super::*;
use crate::{
    runtime_status::{EnginePhase, EngineStatus},
    sidecar_protocol::EndpointPeerPost,
};

const GENERATION: u64 = 51;
const SYNCHRONIZE: Duration = Duration::from_secs(2);
const OBSERVE_WAIT: Duration = Duration::from_millis(60);
const A: &[u8] =
    br#"{"operation":"submit","session_id":"01234567-89ab-4cde-8abc-0123456789ab","frame":"QUFB"}"#;
const B: &[u8] =
    br#"{"operation":"submit","session_id":"01234567-89ab-4cde-8abc-0123456789ac","frame":"QkJC"}"#;

struct Fixture {
    listener: TcpListener,
    status: EngineStatus,
    engine: Arc<ReadyEngine>,
    first_frame: Vec<u8>,
    second_frame: Vec<u8>,
}

impl Fixture {
    fn new() -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let session = EngineSession::new(GENERATION).unwrap();
        let mut bootstrap = Vec::new();
        session.write_bootstrap(&mut bootstrap).unwrap();
        let wire: serde_json::Value = serde_json::from_slice(&bootstrap).unwrap();
        let token = wire["token"].as_str().unwrap();
        let first_frame = authenticated_request(port, token, A);
        let second_frame = authenticated_request(port, token, B);
        let engine = Arc::new(ReadyEngine {
            pairing_primary: true,
            ..ReadyEngine::new(port, session)
        });
        let status = EngineStatus::default();
        assert!(status.publish(Arc::clone(&engine)));
        Self {
            listener,
            status,
            engine,
            first_frame,
            second_frame,
        }
    }

    // Mirror Broker::fenced below the Tauri window and native TLS peer session.
    fn counter(&self, frame: &[u8]) -> Option<Result<Vec<u8>, String>> {
        self.status.while_current(&self.engine, || {
            self.engine
                .peer_telemetry(EndpointPeerPost::PeerCounters, frame)
        })
    }
}

fn authenticated_request(port: u16, token: &str, frame: &[u8]) -> Vec<u8> {
    let mut wire = format!(
        "POST /desktop/v1/danie/counters HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nX-Drishti-Generation: {GENERATION}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        frame.len(),
    ).into_bytes();
    wire.extend_from_slice(frame);
    wire
}

fn accept_exact(listener: &TcpListener, expected: &[u8]) -> TcpStream {
    let deadline = Instant::now() + SYNCHRONIZE;
    let mut stream = loop {
        match listener.accept() {
            Ok((stream, peer)) if peer.ip().is_loopback() => break stream,
            Err(error) if error.kind() == ErrorKind::WouldBlock && Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(1));
            }
            _ => panic!("synthetic private broker did not admit the expected request"),
        }
    };
    stream.set_read_timeout(Some(SYNCHRONIZE)).unwrap();
    stream.set_write_timeout(Some(SYNCHRONIZE)).unwrap();
    let mut frame = vec![0; expected.len()];
    stream.read_exact(&mut frame).unwrap();
    assert!(
        frame == expected,
        "private broker request differed from the authenticated fixture"
    );
    stream
}

fn acknowledge(stream: &mut TcpStream) {
    stream
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
        .unwrap();
}

#[test]
fn native_counter_fence_blocks_another_peer_and_status_while_the_first_reply_waits() {
    let fixture = Fixture::new();
    let fixture = &fixture;
    thread::scope(|threads| {
        let first = threads.spawn(|| fixture.counter(A));
        let mut a = accept_exact(&fixture.listener, &fixture.first_frame);
        let parked_at = Instant::now();
        assert_eq!(fixture.engine.renderer_in_flight(), 1);

        let (started, starting) = mpsc::channel();
        let status_started = started.clone();
        let (peer_done, peer_result) = mpsc::channel();
        let (status_done, status_result) = mpsc::channel();
        threads.spawn(move || {
            let begun = Instant::now();
            started.send(()).unwrap();
            peer_done
                .send((fixture.counter(B), begun.elapsed()))
                .unwrap();
        });
        threads.spawn(move || {
            let begun = Instant::now();
            status_started.send(()).unwrap();
            status_done
                .send((fixture.status.snapshot(), begun.elapsed()))
                .unwrap();
        });
        starting.recv_timeout(SYNCHRONIZE).unwrap();
        starting.recv_timeout(SYNCHRONIZE).unwrap();
        let status_waited = matches!(
            status_result.recv_timeout(OBSERVE_WAIT),
            Err(RecvTimeoutError::Timeout)
        );
        let peer_waited = matches!(peer_result.try_recv(), Err(mpsc::TryRecvError::Empty));
        let peer_socket_absent = matches!(fixture.listener.accept(), Err(error) if error.kind() == ErrorKind::WouldBlock);
        let parked = parked_at.elapsed();
        acknowledge(&mut a);

        assert!(status_waited && peer_waited && peer_socket_absent);
        assert_eq!(first.join().unwrap().unwrap().unwrap().as_slice(), b"{}");
        let mut b = accept_exact(&fixture.listener, &fixture.second_frame);
        acknowledge(&mut b);
        let (peer, peer_elapsed) = peer_result.recv_timeout(SYNCHRONIZE).unwrap();
        let (status, status_elapsed) = status_result.recv_timeout(SYNCHRONIZE).unwrap();
        assert_eq!(peer.unwrap().unwrap().as_slice(), b"{}");
        assert_eq!(
            (status.phase, status.generation),
            (EnginePhase::Ready, GENERATION)
        );
        eprintln!("synthetic counter fence A parked {parked:?}; B wait+reply {peer_elapsed:?}; status wait {status_elapsed:?}");
    });
}

#[test]
fn native_counter_fence_defers_capture_retirement_and_closes_stale_wire_admission() {
    let fixture = Fixture::new();
    let fixture = &fixture;
    thread::scope(|threads| {
        let first = threads.spawn(|| fixture.counter(A));
        let mut a = accept_exact(&fixture.listener, &fixture.first_frame);
        let (attempt, started) = mpsc::channel();
        let (finished, retirement) = mpsc::channel();
        threads.spawn(move || {
            let begun = Instant::now();
            attempt.send(()).unwrap();
            let retired = fixture.status.retire_for_capture(GENERATION);
            finished.send((retired, begun.elapsed())).unwrap();
        });
        started.recv_timeout(SYNCHRONIZE).unwrap();
        let retirement_waited = matches!(
            retirement.recv_timeout(OBSERVE_WAIT),
            Err(RecvTimeoutError::Timeout)
        );
        assert_eq!(fixture.engine.renderer_in_flight(), 1);
        acknowledge(&mut a);

        assert!(retirement_waited);
        assert_eq!(first.join().unwrap().unwrap().unwrap().as_slice(), b"{}");
        let (retired, elapsed) = retirement.recv_timeout(SYNCHRONIZE).unwrap();
        assert!(retired);
        assert_eq!(fixture.status.snapshot().phase, EnginePhase::Unavailable);
        assert!(fixture.counter(B).is_none());
        assert_eq!(
            fixture
                .engine
                .peer_telemetry(EndpointPeerPost::PeerCounters, B),
            Err("Local engine generation changed".into()),
        );
        assert!(
            matches!(fixture.listener.accept(), Err(error) if error.kind() == ErrorKind::WouldBlock)
        );
        assert_eq!(
            fixture
                .engine
                .retire_and_drain(Instant::now() + SYNCHRONIZE),
            Ok(())
        );
        assert_eq!(fixture.engine.renderer_in_flight(), 0);
        eprintln!("synthetic counter fence delayed capture retirement by {elapsed:?}");
    });
}

fn invoke_status(
    window: &tauri::WebviewWindow<tauri::test::MockRuntime>,
) -> (serde_json::Value, Duration) {
    use tauri::{ipc::CallbackFn, test, webview::InvokeRequest};

    let request = InvokeRequest {
        cmd: "runtime_status".into(),
        callback: CallbackFn(0),
        error: CallbackFn(1),
        url: "tauri://localhost".parse().unwrap(),
        body: Default::default(),
        headers: Default::default(),
        invoke_key: test::INVOKE_KEY.into(),
    };
    let started = Instant::now();
    let reply = test::get_ipc_response(window, request)
        .expect("runtime status command")
        .deserialize()
        .expect("typed status JSON");
    (reply, started.elapsed())
}

fn latency_percentiles(samples: &mut [u64]) -> serde_json::Value {
    samples.sort_unstable();
    let at = |percent: usize| samples[(samples.len() * percent).div_ceil(100) - 1];
    serde_json::json!({"samples": samples.len(), "p50_ns": at(50), "p95_ns": at(95), "p99_ns": at(99)})
}

#[test]
fn runtime_status_ipc_latency_with_a_parked_counter_reply() {
    use tauri::{test, Manager, WebviewWindowBuilder};

    const UNCONTESTED_SAMPLES: usize = 256;
    const CONTESTED_SAMPLES: usize = 8;
    let Fixture {
        listener,
        status,
        engine,
        first_frame,
        ..
    } = Fixture::new();
    let app = test::mock_builder()
        .manage(status)
        .invoke_handler(tauri::generate_handler![
            crate::runtime_status::runtime_status
        ])
        .build(test::mock_context(test::noop_assets()))
        .expect("disposable native command app");
    let window = WebviewWindowBuilder::new(&app, "main", Default::default())
        .build()
        .expect("mock desktop window");
    let state = app.state::<EngineStatus>();
    let ready = serde_json::json!({"phase": "ready", "generation": GENERATION});
    let (first, cold) = invoke_status(&window);
    assert_eq!(first, ready);
    let mut idle = [0; UNCONTESTED_SAMPLES];
    for elapsed in &mut idle {
        let (reply, latency) = invoke_status(&window);
        assert_eq!(reply, ready);
        *elapsed = latency.as_nanos().try_into().unwrap();
    }

    let mut contended = [0; CONTESTED_SAMPLES];
    for elapsed in &mut contended {
        thread::scope(|threads| {
            let sender = threads.spawn(|| {
                state.while_current(&engine, || {
                    engine.peer_telemetry(EndpointPeerPost::PeerCounters, A)
                })
            });
            let mut transport = accept_exact(&listener, &first_frame);
            let (finished, completion) = mpsc::channel();
            let (begun, starting) = mpsc::channel();
            let window = &window;
            threads.spawn(move || {
                begun.send(()).unwrap();
                finished.send(invoke_status(window)).unwrap();
            });
            starting.recv_timeout(SYNCHRONIZE).unwrap();
            let waited = matches!(
                completion.recv_timeout(OBSERVE_WAIT),
                Err(RecvTimeoutError::Timeout)
            );
            acknowledge(&mut transport);
            assert!(
                waited,
                "status must wait for the parked native engine fence"
            );
            assert_eq!(sender.join().unwrap().unwrap().unwrap().as_slice(), b"{}");
            let (reply, latency) = completion.recv_timeout(SYNCHRONIZE).unwrap();
            assert_eq!(reply, ready);
            *elapsed = latency.as_nanos().try_into().unwrap();
        });
    }
    assert!(state.retire_for_capture(GENERATION));
    assert_eq!(
        invoke_status(&window).0,
        serde_json::json!({"phase": "unavailable", "generation": GENERATION})
    );
    eprintln!(
        "{}",
        serde_json::json!({
            "scope": "tauri_mock_runtime_status_with_real_loopback_fence",
            "first_dispatch_ns": u64::try_from(cold.as_nanos()).unwrap(),
            "minimum_park_ms": u64::try_from(OBSERVE_WAIT.as_millis()).unwrap(),
            "uncontested": latency_percentiles(&mut idle),
            "contended": latency_percentiles(&mut contended),
        })
    );
}
