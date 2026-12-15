//! [INPUT]: Uses the native workspace path, consented samples, and the current broker transport.
//! [OUTPUT]: Spools observations, delivers bounded batches, and gates new sampling on replay and recovery.
//! [POS]: Separates local disk admission from the engine I/O performed by the supervisor worker.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{
    path::Path,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};

use crate::{
    sidecar_protocol::STORAGE_PRESSURE,
    sidecar_supervisor::ReadyEngine,
    telemetry_delivery::{DeliveryEvent, SessionEncoder},
};

#[cfg(target_os = "macos")]
use crate::{
    telemetry_delivery::validate_ack,
    telemetry_spool::{SpoolError, SpoolRecord, TelemetrySpool},
};

#[cfg(target_os = "macos")]
const EXCHANGE_TIMEOUT: Duration = Duration::from_millis(800);
const MAX_OBSERVATION_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum CoverageGap {
    SpoolFull,
    StorageUnavailable,
    StoragePressure,
    CounterDiscontinuity,
}

#[derive(Deserialize)]
pub(crate) struct MonitorIdentity {
    pub(crate) sensor_id: String,
}

pub(crate) struct TelemetryJournal {
    #[cfg(target_os = "macos")]
    spool: TelemetrySpool,
    pub(crate) generation: u64,
    recovery_requested: AtomicU64,
    recovery_completed: AtomicU64,
    interrupted: AtomicBool,
    pressured: AtomicBool,
}

impl TelemetryJournal {
    #[cfg(all(test, target_os = "macos"))]
    pub(crate) fn fixture(root: &Path, installation_id: &str, generation: u64) -> Self {
        Self {
            spool: TelemetrySpool::open(root, installation_id, false).unwrap(),
            generation,
            recovery_requested: AtomicU64::new(1),
            recovery_completed: AtomicU64::new(1),
            interrupted: AtomicBool::new(false),
            pressured: AtomicBool::new(false),
        }
    }

    pub(crate) fn open(
        root: &Path,
        recovered: bool,
        engine: &ReadyEngine,
    ) -> Result<Self, CoverageGap> {
        #[cfg(target_os = "macos")]
        {
            let identity: MonitorIdentity = engine
                .monitor_identity(EXCHANGE_TIMEOUT)
                .ok()
                .and_then(|reply| serde_json::from_value(reply).ok())
                .ok_or(CoverageGap::StorageUnavailable)?;
            Ok(Self {
                spool: TelemetrySpool::open(root, &identity.sensor_id, recovered)
                    .map_err(spool_error)?,
                generation: engine.generation(),
                recovery_requested: AtomicU64::new(1),
                recovery_completed: AtomicU64::new(0),
                interrupted: AtomicBool::new(false),
                pressured: AtomicBool::new(false),
            })
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (root, recovered, engine);
            Err(CoverageGap::StorageUnavailable)
        }
    }

    pub(crate) fn ready(&self) -> bool {
        !self.pressured()
            && self.recovery_completed.load(Ordering::Acquire)
                == self.recovery_requested.load(Ordering::Acquire)
    }

    pub(crate) fn require_recovery(&self) {
        self.recovery_requested.fetch_add(1, Ordering::Release);
    }

    pub(crate) fn interrupted(&self) -> bool {
        self.interrupted.load(Ordering::Acquire)
    }

    pub(crate) fn pressured(&self) -> bool {
        self.pressured.load(Ordering::Acquire)
    }

    fn delivery_failure(&self, error: String) {
        if error == STORAGE_PRESSURE && !self.pressured.swap(true, Ordering::AcqRel) {
            self.require_recovery();
        }
    }

    fn append(
        &self,
        encoder: &mut SessionEncoder,
        observed_at_ms: u128,
        event: DeliveryEvent,
    ) -> Result<(), CoverageGap> {
        #[cfg(target_os = "macos")]
        {
            let record = encoder
                .prepare(observed_at_ms, event)
                .map_err(|_| CoverageGap::StorageUnavailable)?;
            self.spool
                .enqueue(record.session_id(), record.seq() as u64, record.bytes())
                .map_err(spool_error)?;
            record.commit();
            Ok(())
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (encoder, observed_at_ms, event);
            Err(CoverageGap::StorageUnavailable)
        }
    }

    /// Called by one delivery worker for this engine, or once more after its shutdown join.
    pub(crate) fn deliver(&self, engine: &ReadyEngine) -> Result<(), ()> {
        #[cfg(target_os = "macos")]
        {
            let recovery_id = self.recovery_requested.load(Ordering::Acquire);
            let pending = self.spool.pending().map_err(|_| ())?;
            if !pending.is_empty() {
                return flush_prefix(&self.spool, &pending, |body| {
                    engine
                        .submit_telemetry(body, EXCHANGE_TIMEOUT)
                        .map_err(|error| self.delivery_failure(error))
                });
            }
            if self.recovery_completed.load(Ordering::Acquire) != recovery_id {
                // No sampler can start until both replay and interruption handling have succeeded.
                let reply = engine
                    .recover_telemetry(recovery_id, EXCHANGE_TIMEOUT)
                    .map_err(|error| self.delivery_failure(error))?;
                if reply["recovery_id"].as_u64() != Some(recovery_id) {
                    return Err(());
                }
                let interrupted = reply["interrupted_sessions"].as_u64().ok_or(())?;
                if interrupted != 0 {
                    self.interrupted.store(true, Ordering::Release);
                }
                self.recovery_completed
                    .store(recovery_id, Ordering::Release);
                self.pressured.store(false, Ordering::Release);
            }
            Ok(())
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = engine;
            Err(())
        }
    }
}

#[cfg(target_os = "macos")]
fn spool_error(error: SpoolError) -> CoverageGap {
    match error {
        SpoolError::Full => CoverageGap::SpoolFull,
        _ => CoverageGap::StorageUnavailable,
    }
}

#[cfg(target_os = "macos")]
fn flush_prefix(
    spool: &TelemetrySpool,
    pending: &[SpoolRecord],
    send: impl FnOnce(&[u8]) -> Result<Vec<u8>, ()>,
) -> Result<(), ()> {
    let first = pending.first().ok_or(())?;
    let mut records = Vec::new();
    let mut last = first.seq;
    for (offset, stored) in pending.iter().take(60).enumerate() {
        if stored.session_id != first.session_id
            || first.seq.checked_add(offset as u64) != Some(stored.seq)
        {
            break;
        }
        let batch: serde_json::Value = serde_json::from_slice(&stored.payload).map_err(|_| ())?;
        let entries = batch["records"].as_array().ok_or(())?;
        if batch["version"].as_u64() != Some(1)
            || batch["session_id"].as_str() != Some(stored.session_id.as_str())
            || entries.len() != 1
            || entries[0]["seq"].as_u64() != Some(stored.seq)
            || stored.payload.len() > crate::telemetry_delivery::MAX_DELIVERY_BYTES
        {
            return Err(());
        }
        records.push(entries[0].clone());
        last = stored.seq;
    }
    let payload = serde_json::to_vec(&serde_json::json!({
        "version": 1, "session_id": first.session_id, "records": records,
    }))
    .map_err(|_| ())?;
    let start = i64::try_from(first.seq).map_err(|_| ())?;
    let end = i64::try_from(last).map_err(|_| ())?;
    let response = send(&payload)?;
    let ack = validate_ack(&first.session_id, start..=end, &response).map_err(|_| ())?;
    let (session, committed) = ack.into_parts();
    spool
        .acknowledge(session, *committed.end() as u64)
        .map_err(|_| ())
}

pub(crate) struct JournalSession {
    encoder: SessionEncoder,
    began_at: Instant,
    utc_baseline_ms: u128,
    last_sample: Instant,
    previous: [u64; 4],
}

impl JournalSession {
    #[cfg(target_os = "macos")]
    pub(crate) fn session_id(&self) -> &str {
        self.encoder.session_id()
    }

    pub(crate) fn start(
        journal: &TelemetryJournal,
        counters: [u64; 4],
    ) -> Result<Self, CoverageGap> {
        let mut session = Self {
            encoder: SessionEncoder::new(&random_uuid()?)
                .map_err(|_| CoverageGap::StorageUnavailable)?,
            began_at: Instant::now(),
            utc_baseline_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| CoverageGap::StorageUnavailable)?
                .as_millis(),
            last_sample: Instant::now(),
            previous: counters,
        };
        session.record(journal, DeliveryEvent::Start)?;
        Ok(session)
    }

    pub(crate) fn sample(
        &mut self,
        journal: &TelemetryJournal,
        counters: [u64; 4],
    ) -> Result<u64, CoverageGap> {
        let now = Instant::now();
        if now.duration_since(self.last_sample) > MAX_OBSERVATION_INTERVAL
            || counters
                .iter()
                .zip(self.previous)
                .any(|(current, previous)| *current < previous)
        {
            return Err(CoverageGap::CounterDiscontinuity);
        }
        let [rx_bytes, tx_bytes, rx_packets, tx_packets] =
            std::array::from_fn(|index| counters[index] - self.previous[index]);
        let observed_at_ms = self.record(
            journal,
            DeliveryEvent::Sample {
                rx_bytes,
                tx_bytes,
                rx_packets,
                tx_packets,
            },
        )?;
        self.last_sample = now;
        self.previous = counters;
        Ok(observed_at_ms)
    }

    pub(crate) fn record(
        &mut self,
        journal: &TelemetryJournal,
        event: DeliveryEvent,
    ) -> Result<u64, CoverageGap> {
        let observed_at_ms = self.utc_baseline_ms + self.began_at.elapsed().as_millis();
        journal.append(&mut self.encoder, observed_at_ms, event)?;
        Ok(observed_at_ms as u64)
    }
}

pub(crate) fn random_uuid() -> Result<String, CoverageGap> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| CoverageGap::StorageUnavailable)?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex = u128::from_be_bytes(bytes);
    Ok(format!(
        "{:08x}-{:04x}-{:04x}-{:04x}-{:012x}",
        hex >> 96,
        (hex >> 80) & 0xffff,
        (hex >> 64) & 0xffff,
        (hex >> 48) & 0xffff,
        hex & 0xffffffffffff,
    ))
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::DirBuilderExt, path::PathBuf};

    struct Scratch(PathBuf);

    impl Scratch {
        fn new() -> Self {
            let dir =
                std::env::temp_dir().join(format!("drishtinet-l11-{}", random_uuid().unwrap()));
            fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn append(spool: &TelemetrySpool, encoder: &mut SessionEncoder, event: DeliveryEvent) {
        let record = encoder.prepare(100, event).unwrap();
        spool
            .enqueue(record.session_id(), record.seq() as u64, record.bytes())
            .unwrap();
        record.commit();
    }

    #[test]
    fn replay_keeps_lost_and_unrelated_acks_and_retires_only_the_sent_prefix() {
        let root = Scratch::new();
        let installation = random_uuid().unwrap();
        let session = random_uuid().unwrap();
        let other = random_uuid().unwrap();
        let spool = TelemetrySpool::open(&root.0, &installation, false).unwrap();
        let mut encoder = SessionEncoder::new(&session).unwrap();
        append(&spool, &mut encoder, DeliveryEvent::Start);
        append(
            &spool,
            &mut encoder,
            DeliveryEvent::Sample {
                rx_bytes: 3,
                tx_bytes: 0,
                rx_packets: 1,
                tx_packets: 0,
            },
        );
        append(&spool, &mut encoder, DeliveryEvent::Pause);
        let pending = spool.pending().unwrap();
        assert_eq!(pending.len(), 3);
        assert!(flush_prefix(&spool, &pending, |_| Err(())).is_err());
        drop(spool);

        let spool = TelemetrySpool::open(&root.0, &installation, false).unwrap();
        let pending = spool.pending().unwrap();
        for (id, seq) in [(&other, 3), (&session, 4), (&session, 0)] {
            assert!(flush_prefix(&spool, &pending, |_| Ok(ack(id, seq))).is_err());
        }
        assert_eq!(spool.pending().unwrap().len(), 3);
        assert!(TelemetrySpool::open(&root.0, &other, false)
            .unwrap()
            .pending()
            .unwrap()
            .is_empty());

        flush_prefix(&spool, &pending, |body| {
            let sent: serde_json::Value = serde_json::from_slice(body).unwrap();
            assert_eq!(sent["session_id"], session);
            assert_eq!(sent["records"].as_array().unwrap().len(), 3);
            Ok(ack(&session, 2))
        })
        .unwrap();
        let prefix = spool.pending().unwrap();
        assert_eq!(prefix.len(), 1);
        assert_eq!(prefix[0].seq, 3);
        flush_prefix(&spool, &prefix, |_| Ok(ack(&session, 3))).unwrap();
        assert!(spool.pending().unwrap().is_empty());
    }

    #[test]
    fn full_spool_preserves_records_and_capacity_returns_after_ack() {
        let root = Scratch::new();
        let installation = random_uuid().unwrap();
        let session = random_uuid().unwrap();
        let spool = TelemetrySpool::open(&root.0, &installation, false).unwrap();
        let full_record = vec![b'1'; 8 * 1024];
        for seq in 1..=256 {
            spool.enqueue(&session, seq, &full_record).unwrap();
        }
        assert!(matches!(
            spool.enqueue(&session, 257, b"record"),
            Err(SpoolError::Full)
        ));
        assert_eq!(
            spool
                .pending()
                .unwrap()
                .iter()
                .map(|r| r.payload.len())
                .sum::<usize>(),
            2 * 1024 * 1024
        );
        assert!(matches!(
            spool.enqueue(&session, 256, b"different"),
            Err(SpoolError::ConflictingRecord)
        ));
        spool.acknowledge(&session, 1).unwrap();
        spool.enqueue(&session, 257, b"record").unwrap();
        let pending = spool.pending().unwrap();
        assert_eq!(pending.len(), 256);
        assert_eq!(pending[0].seq, 2);
        assert_eq!(pending[255].seq, 257);
    }

    #[test]
    fn counter_reset_or_missed_interval_does_not_create_a_zero_sample() {
        let root = Scratch::new();
        let journal = TelemetryJournal::fixture(&root.0, &random_uuid().unwrap(), 1);
        let mut session = JournalSession::start(&journal, [10; 4]).unwrap();
        assert!(matches!(
            session.sample(&journal, [9; 4]),
            Err(CoverageGap::CounterDiscontinuity)
        ));
        session.last_sample = Instant::now() - (MAX_OBSERVATION_INTERVAL + Duration::from_secs(1));
        assert!(matches!(
            session.sample(&journal, [11; 4]),
            Err(CoverageGap::CounterDiscontinuity)
        ));
        assert_eq!(journal.spool.pending().unwrap().len(), 1);
    }

    #[test]
    fn capture_stopped_distinguishes_missing_empty_and_ordered_records() {
        let scratch = Scratch::new();
        let root = scratch.0.canonicalize().unwrap();
        let installation = random_uuid().unwrap();
        assert!(TelemetrySpool::capture_stopped(&root, &installation, false)
            .unwrap()
            .is_none());
        assert_eq!(fs::read_dir(&root).unwrap().count(), 0);

        let recovered = TelemetrySpool::open(&root, &installation, true).unwrap();
        assert!(TelemetrySpool::capture_stopped(&root, &installation, true)
            .unwrap()
            .unwrap()
            .is_empty());
        let primary = TelemetrySpool::open(&root, &installation, false).unwrap();
        let earlier_session = "00000000-0000-4000-8000-000000000001";
        let later_session = "00000000-0000-4000-8000-000000000002";
        primary.enqueue(later_session, 1, b"later").unwrap();
        primary
            .enqueue(earlier_session, 10, b"raw bytes\n")
            .unwrap();
        primary.enqueue(earlier_session, 2, b"earlier").unwrap();
        drop(primary);
        drop(recovered);

        let captured = TelemetrySpool::capture_stopped(&root, &installation, false)
            .unwrap()
            .unwrap();
        assert_eq!(
            captured
                .iter()
                .map(|record| (
                    record.session_id.as_str(),
                    record.seq,
                    record.payload.as_slice()
                ))
                .collect::<Vec<_>>(),
            [
                (earlier_session, 2, b"earlier".as_slice()),
                (earlier_session, 10, b"raw bytes\n".as_slice()),
                (later_session, 1, b"later".as_slice()),
            ]
        );
        assert_eq!(
            TelemetrySpool::open(&root, &installation, false)
                .unwrap()
                .pending()
                .unwrap()
                .len(),
            3
        );
    }

    #[test]
    fn capture_stopped_preserves_unpublished_files_and_rejects_unsafe_roots() {
        use std::os::unix::fs::{symlink, OpenOptionsExt};

        let scratch = Scratch::new();
        let root = scratch.0.canonicalize().unwrap();
        let installation = random_uuid().unwrap();
        drop(TelemetrySpool::open(&root, &installation, false).unwrap());
        let unpublished = root.join(format!("telemetry-spool-{installation}/.unpublished"));
        fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&unpublished)
            .unwrap();
        assert!(TelemetrySpool::capture_stopped(&root, &installation, false).is_err());
        assert!(unpublished.is_file());

        let unsafe_root = root.join("unsafe");
        fs::DirBuilder::new()
            .mode(0o755)
            .create(&unsafe_root)
            .unwrap();
        assert!(TelemetrySpool::capture_stopped(&unsafe_root, &installation, false).is_err());
        let alias = root.join("alias");
        symlink(&root, &alias).unwrap();
        assert!(TelemetrySpool::capture_stopped(&alias, &installation, false).is_err());
    }

    #[test]
    fn recovered_spool_leaves_copied_primary_backlog_untouched() {
        let root = Scratch::new();
        let installation = random_uuid().unwrap();
        let session = random_uuid().unwrap();
        let primary = TelemetrySpool::open(&root.0, &installation, false).unwrap();
        primary.enqueue(&session, 1, b"original").unwrap();

        let recovered = TelemetrySpool::open(&root.0, &installation, true).unwrap();
        assert!(recovered.pending().unwrap().is_empty());
        recovered.enqueue(&session, 1, b"recovered").unwrap();
        drop(recovered);

        assert_eq!(
            TelemetrySpool::open(&root.0, &installation, true)
                .unwrap()
                .pending()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(primary.pending().unwrap().len(), 1);
    }

    fn ack(session: &str, seq: u64) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "session_id": session, "committed_through_seq": seq,
        }))
        .unwrap()
    }
}
