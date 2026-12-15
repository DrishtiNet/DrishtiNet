//! [INPUT]: Uses a parented native picker, the native file-action lock, and the ready engine identity.
//! [OUTPUT]: Provides managed preview state and IPC commands for status, preview, and request cancellation.
//! [POS]: Projects metadata from one native file grant. Packet parsing is local to Rust and flow CSV uses the private sidecar.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex, OnceLock, PoisonError, Weak,
    },
};

use serde::{Deserialize, Serialize};
use tauri::{async_runtime, Manager, State, WebviewWindow};
use tauri_plugin_dialog::{DialogExt, FilePath};

use crate::{
    capture_flow_metadata::{CaptureFlowAccumulator, CaptureFlowMetadata},
    desktop_features::{ensure_current, NativeFileActions},
    runtime_status::EngineStatus,
    sidecar_protocol::IntelligencePost,
    sidecar_supervisor::ReadyEngine,
};

#[path = "capture_preview_pcapng.rs"]
mod pcapng;

const MAX_CAPTURE_BYTES: u64 = 32 * 1024 * 1024;
const MAX_PACKETS: u32 = 250_000;
const READ_CHUNK_BYTES: usize = 8 * 1024;
const MAX_FLOW_CSV_ROWS: u32 = 5120;

#[derive(Default)]
pub(crate) struct CapturePreviewState {
    active: Mutex<Weak<PreviewRequest>>,
    saveable: Mutex<Option<SaveableCapture>>,
}

struct SaveableCapture {
    id: String,
    generation: u64,
    summary: CaptureSummary,
}

struct PreviewRequest {
    id: String,
    cancelled: AtomicBool,
    bytes_read: AtomicU64,
    total_bytes: OnceLock<u64>,
}

impl CapturePreviewState {
    fn begin(&self) -> Result<Arc<PreviewRequest>, CapturePreviewError> {
        let mut active = self.active.lock().unwrap_or_else(PoisonError::into_inner);
        if active.upgrade().is_some() {
            return Err(CapturePreviewError::Busy);
        }
        let mut bytes = [0; 16];
        getrandom::fill(&mut bytes).map_err(|_| CapturePreviewError::RequestIdUnavailable)?;
        let request = Arc::new(PreviewRequest {
            id: format!("{:032x}", u128::from_be_bytes(bytes)),
            cancelled: AtomicBool::new(false),
            bytes_read: AtomicU64::new(0),
            total_bytes: OnceLock::new(),
        });
        *active = Arc::downgrade(&request);
        Ok(request)
    }

    fn status(&self) -> CapturePreviewStatus {
        let active = self.active.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(request) = active.upgrade() else {
            return CapturePreviewStatus {
                phase: CapturePreviewPhase::Idle,
                request_id: None,
                bytes_read: 0,
                total_bytes: None,
            };
        };
        let total_bytes = request.total_bytes.get().copied();
        let (phase, bytes_read) = match total_bytes {
            Some(_) => (
                CapturePreviewPhase::Reading,
                request.bytes_read.load(Ordering::Relaxed),
            ),
            None => (CapturePreviewPhase::Choosing, 0),
        };
        CapturePreviewStatus {
            phase,
            request_id: Some(request.id.clone()),
            bytes_read,
            total_bytes,
        }
    }

    fn cancel(&self, request_id: &str) {
        let active = self.active.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(request) = active.upgrade().filter(|request| request.id == request_id) {
            request.cancelled.store(true, Ordering::Release);
        }
    }

    fn finish(&self, request: &Arc<PreviewRequest>) -> bool {
        let mut active = self.active.lock().unwrap_or_else(PoisonError::into_inner);
        if !active.ptr_eq(&Arc::downgrade(request)) {
            return false;
        }
        *active = Weak::new();
        !request.is_cancelled()
    }
}

impl PreviewRequest {
    fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum CapturePreviewPhase {
    Idle,
    Choosing,
    Reading,
}

#[derive(Serialize)]
pub(crate) struct CapturePreviewStatus {
    phase: CapturePreviewPhase,
    request_id: Option<String>,
    bytes_read: u64,
    total_bytes: Option<u64>,
}

#[derive(Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub(crate) enum CapturePreviewOutcome {
    Cancelled,
    Completed {
        summary: CaptureSummary,
        preview_id: String,
        flow_metadata: CaptureFlowMetadata,
    },
    FlowCsv {
        summary: FlowCsvSummary,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "code", rename_all = "snake_case")]
pub(crate) enum CapturePreviewError {
    Busy,
    EngineUnavailable,
    StaleGeneration,
    RequestIdUnavailable,
    PickerFailed,
    InvalidFile,
    ReadFailed,
    FileChanged,
    FileTooLarge,
    TooManyPackets,
    TooManyInterfaces,
    InvalidPcap,
    InvalidFlowCsv,
    CsvPreviewUnavailable,
    CsvWorkspaceFull,
    TruncatedCapture,
    UnsupportedFormat,
    UnsupportedVersion,
    UnsupportedLinkType,
    PreviewExpired,
    HistoryUnavailable,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FlowCsvSummary {
    format: FlowCsvFormat,
    row_count: u32,
    protocols: Vec<FlowCsvProtocolCount>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum FlowCsvFormat {
    FlowCsv,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct FlowCsvProtocolCount {
    name: FlowCsvProtocol,
    flow_count: u32,
}

#[derive(Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
enum FlowCsvProtocol {
    #[serde(rename = "TCP")]
    Tcp,
    #[serde(rename = "UDP")]
    Udp,
    #[serde(rename = "ICMP")]
    Icmp,
    #[serde(rename = "ICMPv6")]
    IcmpV6,
    Other,
    Unknown,
}

impl FlowCsvSummary {
    fn decode(value: serde_json::Value) -> Result<Self, CapturePreviewError> {
        let invalid = CapturePreviewError::CsvPreviewUnavailable;
        let summary: Self = serde_json::from_value(value).map_err(|_| invalid)?;
        if !(1..=MAX_FLOW_CSV_ROWS).contains(&summary.row_count)
            || summary.protocols.iter().any(|entry| entry.flow_count == 0)
            || summary
                .protocols
                .windows(2)
                .any(|pair| pair[0].name >= pair[1].name)
            || summary
                .protocols
                .iter()
                .map(|entry| u64::from(entry.flow_count))
                .sum::<u64>()
                != u64::from(summary.row_count)
        {
            return Err(invalid);
        }
        Ok(summary)
    }
}

enum ParsedCapture {
    Packet(CaptureSummary),
    FlowCsv(FlowCsvSummary),
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct CaptureSummary {
    source: &'static str,
    format: &'static str,
    packet_count: u32,
    captured_bytes: u64,
    original_bytes: u64,
    truncated_packets: u32,
    first_timestamp_ms: Option<u64>,
    last_timestamp_ms: Option<u64>,
    protocols: Vec<ProtocolCount>,
    #[serde(skip)]
    flow_metadata: CaptureFlowMetadata,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct ProtocolCount {
    name: PacketProtocol,
    packet_count: u32,
}

#[tauri::command]
pub(crate) fn desktop_capture_preview_status(
    previews: State<'_, CapturePreviewState>,
) -> CapturePreviewStatus {
    previews.status()
}

#[tauri::command]
pub(crate) fn desktop_capture_preview_cancel(
    previews: State<'_, CapturePreviewState>,
    request_id: String,
) {
    previews.cancel(&request_id);
}

#[tauri::command]
pub(crate) async fn desktop_capture_preview(
    window: WebviewWindow,
    state: State<'_, EngineStatus>,
    actions: State<'_, NativeFileActions>,
    previews: State<'_, CapturePreviewState>,
    generation: u64,
) -> Result<CapturePreviewOutcome, CapturePreviewError> {
    let engine = state
        .connection()
        .ok_or(CapturePreviewError::EngineUnavailable)?;
    if engine.generation() != generation {
        return Err(CapturePreviewError::StaleGeneration);
    }
    let _action = actions
        .0
        .try_lock()
        .map_err(|_| CapturePreviewError::Busy)?;
    let request = previews.begin()?;
    *previews
        .saveable
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = None;
    let result = run_preview(&window, &state, &engine, &request).await;
    if !previews.finish(&request) {
        return Ok(CapturePreviewOutcome::Cancelled);
    }
    check_generation(&state, &engine)?;
    Ok(match result? {
        Some(ParsedCapture::Packet(mut summary)) => {
            let flow_metadata = std::mem::take(&mut summary.flow_metadata);
            let preview_id = request.id.clone();
            *previews
                .saveable
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(SaveableCapture {
                id: preview_id.clone(),
                generation,
                summary: summary.clone(),
            });
            CapturePreviewOutcome::Completed {
                summary,
                preview_id,
                flow_metadata,
            }
        }
        Some(ParsedCapture::FlowCsv(summary)) => CapturePreviewOutcome::FlowCsv { summary },
        None => CapturePreviewOutcome::Cancelled,
    })
}

#[derive(Deserialize, Serialize)]
pub(crate) struct CaptureHistoryRecord {
    record_id: String,
    imported_at_ms: u64,
    format: String,
    packet_count: u32,
    captured_bytes: u64,
    original_bytes: u64,
    truncated_packets: u32,
    first_timestamp_ms: Option<u64>,
    last_timestamp_ms: Option<u64>,
    protocols: Vec<ProtocolCount>,
}

#[derive(Deserialize, Serialize)]
pub(crate) struct CaptureHistoryPage {
    records: Vec<CaptureHistoryRecord>,
    next_cursor: Option<String>,
}

#[tauri::command]
pub(crate) async fn desktop_save_capture(
    state: State<'_, EngineStatus>,
    previews: State<'_, CapturePreviewState>,
    actions: State<'_, NativeFileActions>,
    generation: u64,
    preview_id: String,
) -> Result<CaptureHistoryRecord, CapturePreviewError> {
    let engine = ready_generation(&state, generation)?;
    let _action = actions
        .0
        .try_lock()
        .map_err(|_| CapturePreviewError::Busy)?;
    let payload = {
        let candidate = previews
            .saveable
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let candidate = candidate
            .as_ref()
            .filter(|candidate| candidate.id == preview_id && candidate.generation == generation)
            .ok_or(CapturePreviewError::PreviewExpired)?;
        serde_json::json!({"record_id": candidate.id, "summary": candidate.summary})
    };
    let saved: CaptureHistoryRecord =
        history_request(&state, &engine, IntelligencePost::SaveCapture, payload).await?;
    if saved.record_id != preview_id {
        return Err(CapturePreviewError::HistoryUnavailable);
    }
    Ok(saved)
}

#[tauri::command]
pub(crate) async fn desktop_capture_history(
    state: State<'_, EngineStatus>,
    generation: u64,
    after: Option<String>,
) -> Result<CaptureHistoryPage, CapturePreviewError> {
    if after.as_ref().is_some_and(|cursor| {
        cursor.len() != 32
            || !cursor
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    }) {
        return Err(CapturePreviewError::HistoryUnavailable);
    }
    let engine = ready_generation(&state, generation)?;
    history_request(
        &state,
        &engine,
        IntelligencePost::CaptureHistory,
        serde_json::json!({
            "limit": 20,
            "after": after,
        }),
    )
    .await
}

fn ready_generation(
    state: &EngineStatus,
    generation: u64,
) -> Result<Arc<ReadyEngine>, CapturePreviewError> {
    let engine = state
        .connection()
        .ok_or(CapturePreviewError::EngineUnavailable)?;
    if engine.generation() != generation {
        return Err(CapturePreviewError::StaleGeneration);
    }
    Ok(engine)
}

async fn history_request<T: serde::de::DeserializeOwned + Send + 'static>(
    state: &EngineStatus,
    engine: &Arc<ReadyEngine>,
    operation: IntelligencePost,
    payload: serde_json::Value,
) -> Result<T, CapturePreviewError> {
    let ready = Arc::clone(engine);
    let result = async_runtime::spawn_blocking(move || {
        let raw =
            serde_json::to_vec(&payload).map_err(|_| CapturePreviewError::HistoryUnavailable)?;
        let value = ready
            .intelligence_post(operation, &raw)
            .map_err(|_| CapturePreviewError::HistoryUnavailable)?;
        serde_json::from_value(value).map_err(|_| CapturePreviewError::HistoryUnavailable)
    })
    .await
    .map_err(|_| CapturePreviewError::HistoryUnavailable)?;
    check_generation(state, engine)?;
    result
}

fn check_generation(
    state: &EngineStatus,
    engine: &Arc<ReadyEngine>,
) -> Result<(), CapturePreviewError> {
    ensure_current(state, engine).map_err(|_| CapturePreviewError::StaleGeneration)
}

async fn run_preview(
    window: &WebviewWindow,
    state: &EngineStatus,
    engine: &Arc<ReadyEngine>,
    request: &Arc<PreviewRequest>,
) -> Result<Option<ParsedCapture>, CapturePreviewError> {
    check_generation(state, engine)?;
    let (sender, mut receiver) = async_runtime::channel(1);
    let picker_request = Arc::clone(request);
    window
        .dialog()
        .file()
        .set_parent(window)
        .set_title("Preview capture")
        .add_filter(
            "Packet captures and flow CSV",
            &["pcap", "cap", "pcapng", "csv"],
        )
        .pick_file(move |selection| {
            let _keep_slot = picker_request;
            let _ = sender.try_send(selection);
        });

    let selection = receiver
        .recv()
        .await
        .ok_or(CapturePreviewError::PickerFailed)?;
    if request.is_cancelled() {
        return Ok(None);
    }
    let path = match selection {
        None => return Ok(None),
        Some(FilePath::Path(path)) if path.is_absolute() => path,
        Some(_) => return Err(CapturePreviewError::InvalidFile),
    };
    let window = window.clone();
    let engine = Arc::clone(engine);
    let request = Arc::clone(request);
    async_runtime::spawn_blocking(move || {
        if request.is_cancelled() {
            return Ok(None);
        }
        let state = window.state::<EngineStatus>();
        check_generation(&state, &engine)?;
        let (mut file, opened) = open_capture(&path)?;
        let length = opened.len();
        if length > MAX_CAPTURE_BYTES {
            return Err(CapturePreviewError::FileTooLarge);
        }
        let _ = request.total_bytes.set(length);
        let is_csv = path
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("csv"));
        let summary = if is_csv {
            let mut upload = PreviewUpload {
                file: &mut file,
                request: &request,
            };
            let result = engine.preview_flow_csv(&mut upload, length, &|| {
                request.is_cancelled() || check_generation(&state, &engine).is_err()
            });
            check_generation(&state, &engine)?;
            if request.is_cancelled() {
                return Ok(None);
            }
            let value = result.map_err(|error| match error.as_str() {
                "invalid_flow_csv" => CapturePreviewError::InvalidFlowCsv,
                "file_too_large" => CapturePreviewError::FileTooLarge,
                "engine_unavailable" => CapturePreviewError::EngineUnavailable,
                "csv_workspace_full" => CapturePreviewError::CsvWorkspaceFull,
                "csv_preview_busy" => CapturePreviewError::Busy,
                _ => CapturePreviewError::CsvPreviewUnavailable,
            })?;
            Some(ParsedCapture::FlowCsv(FlowCsvSummary::decode(value)?))
        } else {
            parse_capture(&mut file, length, |bytes_read| {
                request.bytes_read.store(bytes_read, Ordering::Relaxed);
                if request.is_cancelled() {
                    return Ok(true);
                }
                check_generation(&state, &engine)?;
                Ok(false)
            })?
            .map(ParsedCapture::Packet)
        };
        if summary.is_some() {
            let metadata = file
                .metadata()
                .map_err(|_| CapturePreviewError::ReadFailed)?;
            if metadata.len() != length
                || metadata.mtime() != opened.mtime()
                || metadata.mtime_nsec() != opened.mtime_nsec()
                || metadata.ctime() != opened.ctime()
                || metadata.ctime_nsec() != opened.ctime_nsec()
            {
                return Err(CapturePreviewError::FileChanged);
            }
        }
        Ok(summary)
    })
    .await
    .map_err(|_| CapturePreviewError::ReadFailed)?
}

struct PreviewUpload<'a> {
    file: &'a mut File,
    request: &'a PreviewRequest,
}

impl Read for PreviewUpload<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let count = self.file.read(buffer)?;
        self.request
            .bytes_read
            .fetch_add(count as u64, Ordering::Relaxed);
        Ok(count)
    }
}

fn open_capture(path: &Path) -> Result<(File, fs::Metadata), CapturePreviewError> {
    let selected = fs::symlink_metadata(path).map_err(|_| CapturePreviewError::ReadFailed)?;
    if !selected.is_file() {
        return Err(CapturePreviewError::InvalidFile);
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| CapturePreviewError::ReadFailed)?;
    let opened = file
        .metadata()
        .map_err(|_| CapturePreviewError::ReadFailed)?;
    if !opened.is_file() || opened.dev() != selected.dev() || opened.ino() != selected.ino() {
        return Err(CapturePreviewError::InvalidFile);
    }
    Ok((file, opened))
}

#[derive(Clone, Copy)]
enum ByteOrder {
    Big,
    Little,
}

impl ByteOrder {
    fn u16(self, bytes: [u8; 2]) -> u16 {
        match self {
            Self::Big => u16::from_be_bytes(bytes),
            Self::Little => u16::from_le_bytes(bytes),
        }
    }

    fn u32(self, bytes: [u8; 4]) -> u32 {
        match self {
            Self::Big => u32::from_be_bytes(bytes),
            Self::Little => u32::from_le_bytes(bytes),
        }
    }
}

struct CaptureReader<R> {
    reader: R,
    length: u64,
    bytes_read: u64,
}

impl<R: Read> CaptureReader<R> {
    fn remaining(&self) -> u64 {
        self.length - self.bytes_read
    }

    fn read_exact(&mut self, buffer: &mut [u8]) -> Result<(), CapturePreviewError> {
        if buffer.len() as u64 > self.remaining() {
            return Err(CapturePreviewError::TruncatedCapture);
        }
        self.reader
            .read_exact(buffer)
            .map_err(|error| match error.kind() {
                io::ErrorKind::UnexpectedEof => CapturePreviewError::TruncatedCapture,
                _ => CapturePreviewError::ReadFailed,
            })?;
        self.bytes_read += buffer.len() as u64;
        Ok(())
    }
}

fn parse_capture(
    reader: impl Read,
    length: u64,
    mut stop: impl FnMut(u64) -> Result<bool, CapturePreviewError>,
) -> Result<Option<CaptureSummary>, CapturePreviewError> {
    if length > MAX_CAPTURE_BYTES {
        return Err(CapturePreviewError::FileTooLarge);
    }
    let mut capture = CaptureReader {
        reader,
        length,
        bytes_read: 0,
    };
    if stop(capture.bytes_read)? {
        return Ok(None);
    }
    let mut magic = [0; 4];
    capture.read_exact(&mut magic)?;
    let (order, fraction_limit) = match magic {
        [0xa1, 0xb2, 0xc3, 0xd4] => (ByteOrder::Big, 1_000_000),
        [0xd4, 0xc3, 0xb2, 0xa1] => (ByteOrder::Little, 1_000_000),
        [0xa1, 0xb2, 0x3c, 0x4d] => (ByteOrder::Big, 1_000_000_000),
        [0x4d, 0x3c, 0xb2, 0xa1] => (ByteOrder::Little, 1_000_000_000),
        [0x0a, 0x0d, 0x0d, 0x0a] => return pcapng::parse_pcapng(&mut capture, &mut stop),
        _ => return Err(CapturePreviewError::InvalidPcap),
    };
    let mut global = [0; 20];
    capture.read_exact(&mut global)?;
    if (
        order.u16([global[0], global[1]]),
        order.u16([global[2], global[3]]),
    ) != (2, 4)
    {
        return Err(CapturePreviewError::UnsupportedVersion);
    }
    let snaplen = order.u32(global[12..16].try_into().unwrap());
    let link_info = order.u32(global[16..20].try_into().unwrap());
    if link_info & 0xffff != 1 {
        return Err(CapturePreviewError::UnsupportedLinkType);
    }
    if snaplen == 0 {
        return Err(CapturePreviewError::InvalidPcap);
    }

    let mut summary = CaptureSummary {
        source: "imported_pcap",
        format: "pcap",
        packet_count: 0,
        captured_bytes: 0,
        original_bytes: 0,
        truncated_packets: 0,
        first_timestamp_ms: None,
        last_timestamp_ms: None,
        protocols: Vec::new(),
        flow_metadata: CaptureFlowMetadata::default(),
    };
    let mut counts = [0; PacketProtocol::ALL.len()];
    let mut scratch = [0; READ_CHUNK_BYTES];
    let mut flows = CaptureFlowAccumulator::default();

    while capture.remaining() != 0 {
        if stop(capture.bytes_read)? {
            return Ok(None);
        }
        if summary.packet_count == MAX_PACKETS {
            return Err(CapturePreviewError::TooManyPackets);
        }
        let mut header = [0; 16];
        capture.read_exact(&mut header)?;
        let seconds = order.u32(header[0..4].try_into().unwrap());
        let fraction = order.u32(header[4..8].try_into().unwrap());
        let included = order.u32(header[8..12].try_into().unwrap());
        let original = order.u32(header[12..16].try_into().unwrap());
        if fraction >= fraction_limit || included > snaplen || included > original {
            return Err(CapturePreviewError::InvalidPcap);
        }
        if u64::from(included) > capture.remaining() {
            return Err(CapturePreviewError::TruncatedCapture);
        }

        let timestamp_ms =
            u64::from(seconds) * 1_000 + u64::from(fraction / (fraction_limit / 1_000));
        let mut unread = included as usize;
        let mut protocol = PacketProtocol::Other;
        while unread != 0 {
            if stop(capture.bytes_read)? {
                return Ok(None);
            }
            let bytes = unread.min(scratch.len());
            capture.read_exact(&mut scratch[..bytes])?;
            if unread == included as usize {
                protocol = packet_protocol(&scratch[..bytes]);
                flows.observe(&scratch[..bytes], included, original, timestamp_ms);
            }
            unread -= bytes;
        }

        summary.first_timestamp_ms = Some(
            summary
                .first_timestamp_ms
                .map_or(timestamp_ms, |first| first.min(timestamp_ms)),
        );
        summary.last_timestamp_ms = Some(
            summary
                .last_timestamp_ms
                .map_or(timestamp_ms, |last| last.max(timestamp_ms)),
        );
        summary.packet_count += 1;
        summary.captured_bytes += u64::from(included);
        summary.original_bytes += u64::from(original);
        summary.truncated_packets += (included < original) as u32;
        counts[protocol as usize] += 1;
    }

    if stop(capture.bytes_read)? {
        return Ok(None);
    }
    summary.protocols = PacketProtocol::ALL
        .into_iter()
        .zip(counts)
        .filter_map(|(name, packet_count)| {
            (packet_count > 0).then_some(ProtocolCount { name, packet_count })
        })
        .collect();
    summary.flow_metadata = flows.finish();
    Ok(Some(summary))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
enum PacketProtocol {
    #[serde(rename = "TCP")]
    Tcp,
    #[serde(rename = "UDP")]
    Udp,
    #[serde(rename = "ICMP")]
    Icmp,
    #[serde(rename = "ICMPv6")]
    IcmpV6,
    #[serde(rename = "ARP")]
    Arp,
    #[serde(rename = "IPv4")]
    Ipv4,
    #[serde(rename = "IPv6")]
    Ipv6,
    Other,
}

impl PacketProtocol {
    const ALL: [Self; 8] = [
        Self::Tcp,
        Self::Udp,
        Self::Icmp,
        Self::IcmpV6,
        Self::Arp,
        Self::Ipv4,
        Self::Ipv6,
        Self::Other,
    ];
}

fn packet_protocol(frame: &[u8]) -> PacketProtocol {
    use PacketProtocol::*;

    let Some((header, mut payload)) = frame.split_at_checked(14) else {
        return Other;
    };
    let mut ether_type = u16::from_be_bytes([header[12], header[13]]);
    for _ in 0..2 {
        if !matches!(ether_type, 0x8100 | 0x88a8) {
            break;
        }
        let Some((tag, rest)) = payload.split_at_checked(4) else {
            return Other;
        };
        ether_type = u16::from_be_bytes([tag[2], tag[3]]);
        payload = rest;
    }

    match ether_type {
        0x0806 => Arp,
        0x0800 => {
            if payload.len() < 20 || payload[0] >> 4 != 4 {
                return Ipv4;
            }
            let header_size = usize::from(payload[0] & 0x0f) * 4;
            if header_size < 20 || header_size > payload.len() {
                return Ipv4;
            }
            match payload[9] {
                1 => Icmp,
                6 => Tcp,
                17 => Udp,
                _ => Ipv4,
            }
        }
        0x86dd if payload.len() >= 40 && payload[0] >> 4 == 6 => match payload[6] {
            6 => Tcp,
            17 => Udp,
            58 => IcmpV6,
            _ => Ipv6,
        },
        0x86dd => Ipv6,
        _ => Other,
    }
}

#[cfg(test)]
#[path = "capture_preview_tests.rs"]
mod tests;
