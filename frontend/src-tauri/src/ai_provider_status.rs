//! [INPUT]: Uses the native provider mode switch, explicit consent, an owned Ollama daemon and an exact installed model.
//! [OUTPUT]: Provides local settings, exact cancellation, and shared guarded Ollama dispatch.
//! [POS]: Owns a single provider operation and rejects responses after cancellation or settings changes.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{
    collections::VecDeque,
    net::TcpStream,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tauri::{async_runtime, Manager, State, WebviewWindow};
use tauri_plugin_dialog::MessageDialogResult;

use crate::{
    desktop_features::NativeFileActions,
    gemini_broker::{ExternalProviders, ProviderModeSwitch},
    ollama_catalog::{
        verify_selected_model, OllamaCatalogError, OllamaModelDescriptor, MAX_CATALOG_BYTES,
    },
    ollama_daemon::{OllamaDaemonError, OwnedOllamaSession},
    ollama_endpoint::{OllamaEndpoint, OllamaOperation},
    ollama_http::{fetch_metadata_guarded, fetch_show_guarded},
    ollama_probe::{probe_catalog, OllamaProbeError},
};

type Failure = &'static str;
const CANCELLED: Failure = "cancelled";
const UNAVAILABLE: Failure = "transport_unavailable";
const CONTAINMENT: Failure = "containment_unavailable";
const MODEL_MISSING: Failure = "model_missing";
const MODEL_CHANGED: Failure = "model_changed";
const METADATA_TIMEOUT: Duration = Duration::from_secs(5);
const GENERATION_TIMEOUT: Duration = Duration::from_secs(45);
const METADATA_RESERVE: usize = 16 * 1024;
const MAX_PROMPT_BYTES: usize = 1024;
const MAX_TEXT_BYTES: usize = 4096;
const DISPATCH_WINDOW: Duration = Duration::from_secs(60);
const MAX_DISPATCHES: usize = 10;

#[path = "ai_provider_generation.rs"]
mod generation;

#[path = "ai_ollama_advisory.rs"]
pub(crate) mod advisory;

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
struct Model {
    name: String,
    digest: String,
    size_bytes: u64,
}

impl From<OllamaModelDescriptor> for Model {
    fn from(model: OllamaModelDescriptor) -> Self {
        Self {
            name: model.name,
            digest: model.digest,
            size_bytes: model.declared_size_bytes,
        }
    }
}

#[derive(Serialize)]
pub(crate) struct OllamaStatus {
    enabled: bool,
    host: String,
    port: u16,
    phase: &'static str,
    models: Vec<Model>,
    selected_model: Option<Model>,
    request_id: Option<String>,
    received_bytes: usize,
    reason: Option<Failure>,
}

#[derive(Serialize)]
pub(crate) struct OllamaGeneration {
    text: String,
    model: String,
    digest: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Action {
    Check,
    Select,
    Generate,
    Propose,
}

struct Operation {
    request_id: String,
    action: Action,
    cancelled: AtomicBool,
    bytes: AtomicUsize,
}

struct Settings {
    enabled: bool,
    endpoint: OllamaEndpoint,
    models: Vec<Model>,
    selected: Option<Model>,
    connected: bool,
    reason: Option<Failure>,
    operation: Option<Arc<Operation>>,
    next_id: u64,
    dispatches: VecDeque<Instant>,
    quitting: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            enabled: false,
            endpoint: OllamaEndpoint::new("127.0.0.1", 11434).expect("default loopback endpoint"),
            models: Vec::new(),
            selected: None,
            connected: false,
            reason: None,
            operation: None,
            next_id: 1,
            dispatches: VecDeque::new(),
            quitting: false,
        }
    }
}

impl Settings {
    fn snapshot(&self) -> OllamaStatus {
        let operation = self
            .operation
            .as_deref()
            .filter(|operation| !operation.cancelled.load(Ordering::Acquire));
        let phase = match (self.enabled, operation.map(|active| active.action)) {
            (false, _) => "off",
            (_, Some(Action::Generate | Action::Propose)) => "generating",
            (_, Some(_)) => "checking",
            _ if self.connected => "connected",
            _ if self.reason.is_some() => "unavailable",
            _ => "configured",
        };
        OllamaStatus {
            enabled: self.enabled,
            host: self.endpoint.socket_addr().ip().to_string(),
            port: self.endpoint.socket_addr().port(),
            phase,
            models: self.models.clone(),
            selected_model: self.selected.clone(),
            request_id: operation
                .filter(|active| active.action == Action::Generate)
                .map(|active| active.request_id.clone()),
            received_bytes: operation.map_or(0, |active| active.bytes.load(Ordering::Acquire)),
            reason: self.reason,
        }
    }

    fn disconnect(&mut self, reason: Option<Failure>) {
        self.connected = false;
        self.selected = None;
        self.models.clear();
        self.reason = reason;
    }

    fn cancel_current(&self) {
        if let Some(active) = &self.operation {
            active.cancelled.store(true, Ordering::Release);
        }
    }
}

#[derive(Clone, Default)]
pub(crate) struct OllamaProvider(Arc<Provider>);

#[derive(Default)]
struct Provider {
    settings: Mutex<Settings>,
    session: Mutex<Option<OwnedOllamaSession>>,
    // Serialize session replacement with quit and configuration changes. No UI waits under this lock.
    session_start: Mutex<()>,
}

impl OllamaProvider {
    pub(crate) fn leave_for_external(&self) -> Result<(), Failure> {
        let _start = self.0.session_start.lock().unwrap();
        let mut settings = self.0.settings.lock().unwrap();
        if settings.quitting {
            return Err(CANCELLED);
        }
        settings.cancel_current();
        settings.enabled = false;
        settings.disconnect(None);
        let busy = settings.operation.is_some();
        drop(settings);
        let session = self.0.session.lock().unwrap().take();
        drop(session);
        if busy {
            return Err("provider_busy");
        }
        Ok(())
    }

    pub(crate) fn stop(&self) {
        {
            let mut settings = self.0.settings.lock().unwrap();
            settings.quitting = true;
            settings.cancel_current();
        }
        self.close_session();
    }

    fn close_session(&self) {
        let _start = self.0.session_start.lock().unwrap();
        let session = self.0.session.lock().unwrap().take();
        drop(session);
    }

    fn snapshot(&self) -> OllamaStatus {
        self.0.settings.lock().unwrap().snapshot()
    }

    fn configure(&self, enabled: bool, endpoint: OllamaEndpoint) -> Result<OllamaStatus, Failure> {
        let _start = self.0.session_start.lock().unwrap();
        let mut settings = self.0.settings.lock().unwrap();
        if settings.quitting {
            return Err(CANCELLED);
        }
        if settings.enabled != enabled || settings.endpoint != endpoint {
            settings.cancel_current();
            settings.enabled = enabled;
            settings.endpoint = endpoint;
            settings.disconnect(None);
            let session = self.0.session.lock().unwrap().take();
            drop(settings);
            drop(session);
            return Ok(self.snapshot());
        }
        Ok(settings.snapshot())
    }

    fn begin(&self, action: Action, identity: Option<(&str, &str)>) -> Result<Work, Failure> {
        self.begin_work(action, identity, None)
    }

    fn begin_work(
        &self,
        action: Action,
        identity: Option<(&str, &str)>,
        nonce: Option<String>,
    ) -> Result<Work, Failure> {
        let mut settings = self.0.settings.lock().unwrap();
        if settings.quitting || !settings.enabled {
            return Err("provider_disabled");
        }
        if settings.operation.is_some() {
            return Err("provider_busy");
        }
        if action != Action::Check && !settings.connected {
            return Err(UNAVAILABLE);
        }
        let model = match action {
            Action::Check => None,
            Action::Select => {
                let (name, digest) = identity.ok_or("invalid_model")?;
                Some(
                    settings
                        .models
                        .iter()
                        .find(|model| model.name == name && model.digest == digest)
                        .cloned()
                        .ok_or("invalid_model")?,
                )
            }
            Action::Generate | Action::Propose => {
                Some(settings.selected.clone().ok_or(MODEL_MISSING)?)
            }
        };
        let active = Arc::new(Operation {
            request_id: nonce.unwrap_or_else(|| settings.next_id.to_string()),
            action,
            cancelled: AtomicBool::new(false),
            bytes: AtomicUsize::new(0),
        });
        settings.next_id = settings.next_id.checked_add(1).ok_or(UNAVAILABLE)?;
        settings.operation = Some(Arc::clone(&active));
        settings.reason = None;
        Ok(Work {
            provider: self.clone(),
            active,
            endpoint: settings.endpoint,
            model,
        })
    }

    fn cancel(&self, request_id: &str) {
        let settings = self.0.settings.lock().unwrap();
        if let Some(active) = &settings.operation {
            if matches!(active.action, Action::Generate | Action::Propose)
                && active.request_id == request_id
            {
                active.cancelled.store(true, Ordering::Release);
            }
        }
    }
}

struct Work {
    provider: OllamaProvider,
    active: Arc<Operation>,
    endpoint: OllamaEndpoint,
    model: Option<Model>,
}

impl Drop for Work {
    fn drop(&mut self) {
        let mut settings = self.provider.0.settings.lock().unwrap();
        if settings
            .operation
            .as_ref()
            .is_some_and(|active| Arc::ptr_eq(active, &self.active))
        {
            settings.operation = None;
        }
    }
}

impl Work {
    fn cancelled(&self) -> &AtomicBool {
        &self.active.cancelled
    }

    fn checkpoint(&self) -> Result<(), Failure> {
        if self.cancelled().load(Ordering::Acquire) {
            Err(CANCELLED)
        } else {
            Ok(())
        }
    }

    fn update(&self, update: impl FnOnce(&mut Settings)) -> Result<(), Failure> {
        let mut state = self.provider.0.settings.lock().unwrap();
        self.checkpoint()?;
        update(&mut state);
        Ok(())
    }

    fn admit_dispatch(&self) -> Result<(), Failure> {
        let mut state = self.provider.0.settings.lock().unwrap();
        self.checkpoint()?;
        let now = Instant::now();
        while state
            .dispatches
            .front()
            .is_some_and(|oldest| now.duration_since(*oldest) >= DISPATCH_WINDOW)
        {
            state.dispatches.pop_front();
        }
        if state.dispatches.len() >= MAX_DISPATCHES {
            return Err("rate_limited");
        }
        state.dispatches.push_back(now);
        Ok(())
    }

    fn finish<T>(self, result: Result<T, Failure>) -> Result<T, Failure> {
        let result = self.checkpoint().and(result);
        if let Err(reason) = result {
            self.record_failure(reason);
        }
        let mut state = self.provider.0.settings.lock().unwrap();
        let result = self.checkpoint().and(result);
        state.operation = None;
        result
    }

    fn start_session(&self, deadline: Instant) -> Result<(), Failure> {
        let owner = &self.provider.0;
        let _start = owner.session_start.lock().unwrap();
        self.checkpoint()?;
        let mut session = owner.session.lock().unwrap();
        if session
            .as_ref()
            .is_some_and(|session| session.endpoint() == self.endpoint)
        {
            return Ok(());
        }
        *session = Some(
            OwnedOllamaSession::start(self.endpoint, self.cancelled(), deadline)
                .map_err(daemon_failure)?,
        );
        self.checkpoint()
    }

    fn authorize(&self, stream: &TcpStream, deadline: Instant) -> bool {
        let mut session = self.provider.0.session.lock().unwrap();
        session.as_mut().is_some_and(|session| {
            session
                .authorize_socket(stream, self.cancelled(), deadline)
                .is_ok()
        })
    }

    fn has_session(&self, endpoint: OllamaEndpoint) -> bool {
        self.provider
            .0
            .session
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|session| session.endpoint() == endpoint)
    }

    fn configure_connection(&self) -> Result<(), Failure> {
        self.update(|state| state.disconnect(None))?;
        self.start_session(Instant::now() + Duration::from_secs(10))?;
        let catalog = probe_catalog(
            self.endpoint,
            supported_protocol,
            self.cancelled(),
            |endpoint| self.has_session(endpoint),
            |endpoint, operation, deadline, budget| {
                fetch_metadata_guarded(
                    endpoint,
                    operation,
                    deadline,
                    budget,
                    self.cancelled(),
                    |stream| self.authorize(stream, deadline),
                )
            },
        )
        .map_err(probe_failure)?;
        self.update(|state| {
            state.connected = true;
            state.models = catalog.models.into_iter().map(Model::from).collect();
        })
    }

    fn fetch_tags(&self, deadline: Instant, budget: usize) -> Result<Vec<u8>, Failure> {
        let request_deadline = deadline.min(Instant::now() + METADATA_TIMEOUT);
        fetch_metadata_guarded(
            self.endpoint,
            OllamaOperation::Tags,
            request_deadline,
            budget,
            self.cancelled(),
            |stream| self.authorize(stream, request_deadline),
        )
        .map_err(probe_failure)
    }

    fn verify_model(&self, model: &Model, deadline: Instant) -> Result<usize, Failure> {
        let tags = self.fetch_tags(deadline, MAX_CATALOG_BYTES)?;
        let fresh =
            verify_selected_model(&tags, &model.name, &model.digest).map_err(catalog_failure)?;
        if model.size_bytes != fresh.declared_size_bytes {
            return Err(MODEL_CHANGED);
        }
        check_memory(model.size_bytes)?;
        let request_deadline = deadline.min(Instant::now() + METADATA_TIMEOUT);
        let details = fetch_show_guarded(
            self.endpoint,
            &model.name,
            request_deadline,
            MAX_CATALOG_BYTES - tags.len(),
            self.cancelled(),
            |stream| self.authorize(stream, request_deadline),
        )
        .map_err(probe_failure)?;
        check_model_details(&details)?;
        Ok(tags.len() + details.len())
    }

    fn select_model(&self) -> Result<(), Failure> {
        let model = self.model.as_ref().ok_or(MODEL_MISSING)?;
        self.verify_model(model, Instant::now() + 2 * METADATA_TIMEOUT)?;
        self.update(|state| state.selected = Some(model.clone()))
    }

    fn record_failure(&self, reason: Failure) {
        let lost_connection = !matches!(
            reason,
            CANCELLED
                | MODEL_MISSING
                | MODEL_CHANGED
                | "invalid_model"
                | "incompatible_model"
                | "resource_limited"
                | "invalid_output"
                | "advisory_workspace_unavailable"
                | "rate_limited"
        );
        if lost_connection {
            self.provider.close_session();
        }
        let _ = self.update(|state| {
            if lost_connection {
                state.disconnect(Some(reason));
            } else {
                if matches!(reason, MODEL_MISSING | MODEL_CHANGED) {
                    state.selected = None;
                }
                state.reason = Some(reason);
            }
        });
    }
}

fn supported_protocol(version: &str) -> bool {
    let mut parts = version.split('.');
    let numeric = |part: &str| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit());
    parts.next() == Some("0")
        && parts.next().is_some_and(numeric)
        && parts.next().is_some_and(numeric)
        && parts.next().is_none()
}

fn check_model_details(bytes: &[u8]) -> Result<(), Failure> {
    #[derive(Deserialize)]
    struct ModelDetails {
        capabilities: Vec<String>,
        details: Details,
        model_info: serde_json::Map<String, Value>,
        #[serde(default)]
        remote_model: String,
        #[serde(default)]
        remote_host: String,
    }
    #[derive(Deserialize)]
    struct Details {
        format: String,
    }
    let model: ModelDetails = serde_json::from_slice(bytes).map_err(|_| "incompatible_model")?;
    let architecture = model
        .model_info
        .get("general.architecture")
        .and_then(Value::as_str)
        .ok_or("incompatible_model")?;
    if !model
        .capabilities
        .iter()
        .any(|capability| capability == "completion")
        || model.details.format != "gguf"
        || !model.remote_model.is_empty()
        || !model.remote_host.is_empty()
        || model
            .model_info
            .get(&format!("{architecture}.context_length"))
            .and_then(Value::as_u64)
            .is_none_or(|tokens| tokens < 2048)
    {
        return Err("incompatible_model");
    }
    Ok(())
}

#[allow(deprecated)]
fn check_memory(size: u64) -> Result<(), Failure> {
    const GIB: u64 = 1024 * 1024 * 1024;
    // Include runner overhead and reserve memory for the native workspace.
    let required = size
        .checked_mul(2)
        .and_then(|bytes| bytes.checked_add(2 * GIB))
        .filter(|_| size > 0)
        .ok_or("resource_limited")?;
    let mut stats = std::mem::MaybeUninit::<libc::vm_statistics64_data_t>::zeroed();
    let mut count = libc::HOST_VM_INFO64_COUNT;
    unsafe extern "C" {
        fn mach_port_deallocate(task: libc::mach_port_t, port: libc::mach_port_t) -> libc::c_int;
    }
    // The kernel fills a buffer of the declared count. Release the host port after use.
    let (status, page_size) = unsafe {
        let host = libc::mach_host_self();
        let status = libc::host_statistics64(
            host,
            libc::HOST_VM_INFO64,
            stats.as_mut_ptr().cast(),
            &mut count,
        );
        mach_port_deallocate(libc::mach_task_self(), host);
        (status, libc::sysconf(libc::_SC_PAGESIZE))
    };
    if status != libc::KERN_SUCCESS || count != libc::HOST_VM_INFO64_COUNT || page_size <= 0 {
        return Err("resource_limited");
    }
    let stats = unsafe { stats.assume_init() };
    let available =
        (u64::from(stats.free_count) + u64::from(stats.inactive_count)) * page_size as u64;
    if required > available {
        Err("resource_limited")
    } else {
        Ok(())
    }
}

fn daemon_failure(error: OllamaDaemonError) -> Failure {
    match error {
        OllamaDaemonError::ExecutableUnavailable => "runtime_unavailable",
        OllamaDaemonError::EndpointOccupied => "endpoint_occupied",
        OllamaDaemonError::Cancelled => CANCELLED,
        OllamaDaemonError::DeadlineExceeded => "deadline_exceeded",
        _ => CONTAINMENT,
    }
}

fn probe_failure(error: OllamaProbeError) -> Failure {
    match error {
        OllamaProbeError::Cancelled => CANCELLED,
        OllamaProbeError::DeadlineExceeded => "deadline_exceeded",
        OllamaProbeError::ContainmentUnavailable => CONTAINMENT,
        OllamaProbeError::ResponseTooLarge => "response_too_large",
        OllamaProbeError::InvalidVersion | OllamaProbeError::UnsupportedVersion => {
            "unsupported_version"
        }
        OllamaProbeError::InvalidCatalog(error) => catalog_failure(error),
        _ => UNAVAILABLE,
    }
}

fn catalog_failure(error: OllamaCatalogError) -> Failure {
    match error {
        OllamaCatalogError::ModelMissing => MODEL_MISSING,
        OllamaCatalogError::ModelChanged => MODEL_CHANGED,
        _ => UNAVAILABLE,
    }
}

async fn approve(
    window: &WebviewWindow,
    title: &str,
    description: String,
    action: &'static str,
) -> Result<(), Failure> {
    let actions = window.state::<NativeFileActions>();
    let _dialog = actions.0.try_lock().map_err(|_| "provider_busy")?;
    let (send, mut receive) = async_runtime::channel(1);
    crate::native_confirmation::show(window, title, description, action, move |result| {
        let _ = send.try_send(result);
    });
    match receive.recv().await {
        Some(MessageDialogResult::Custom(label)) if label == action => Ok(()),
        _ => Err(CANCELLED),
    }
}

#[tauri::command]
pub(crate) fn ai_ollama_status(provider: State<'_, OllamaProvider>) -> OllamaStatus {
    provider.snapshot()
}

#[tauri::command]
pub(crate) async fn ai_ollama_configure(
    window: WebviewWindow,
    provider: State<'_, OllamaProvider>,
    enabled: bool,
    host: String,
    port: u16,
) -> Result<OllamaStatus, Failure> {
    let endpoint = OllamaEndpoint::new(&host, port).ok_or("invalid_endpoint")?;
    let owner = provider.inner().clone();
    async_runtime::spawn_blocking(move || {
        let mode = window.state::<ProviderModeSwitch>();
        let _switch = mode.0.lock().unwrap();
        if enabled {
            window.state::<ExternalProviders>().leave_for_ollama()?;
        }
        owner.configure(enabled, endpoint)
    })
    .await
    .map_err(|_| UNAVAILABLE)?
}

#[tauri::command]
pub(crate) async fn ai_ollama_check(
    window: WebviewWindow,
    provider: State<'_, OllamaProvider>,
) -> Result<OllamaStatus, Failure> {
    let work = provider.begin(Action::Check, None)?;
    approve(
        &window,
        "Check local Ollama?",
        format!(
            "Start or check the isolated Ollama session at {} and read its installed model list.",
            work.endpoint.authority(),
        ),
        "Check Connection",
    )
    .await?;
    async_runtime::spawn_blocking(move || {
        let result = work
            .admit_dispatch()
            .and_then(|()| work.configure_connection());
        let owner = work.provider.clone();
        work.finish(result).map(|()| owner.snapshot())
    })
    .await
    .map_err(|_| UNAVAILABLE)?
}

#[tauri::command]
pub(crate) async fn ai_ollama_select_model(
    provider: State<'_, OllamaProvider>,
    name: String,
    digest: String,
) -> Result<OllamaStatus, Failure> {
    let work = provider.begin(Action::Select, Some((&name, &digest)))?;
    async_runtime::spawn_blocking(move || {
        let result = work.admit_dispatch().and_then(|()| work.select_model());
        let owner = work.provider.clone();
        work.finish(result).map(|()| owner.snapshot())
    })
    .await
    .map_err(|_| UNAVAILABLE)?
}

#[tauri::command]
pub(crate) async fn ai_ollama_generate(
    window: WebviewWindow,
    provider: State<'_, OllamaProvider>,
    prompt: String,
) -> Result<OllamaGeneration, Failure> {
    if prompt.trim().is_empty() || prompt.len() > MAX_PROMPT_BYTES || prompt.contains('\0') {
        return Err("invalid_prompt");
    }
    let work = provider.begin(Action::Generate, None)?;
    let model = work.model.as_ref().ok_or(MODEL_MISSING)?;
    approve(
        &window,
        "Send prompt to local Ollama?",
        format!(
            "Model: {}\nEndpoint: {}\n\nPrompt:\n{}",
            model.name,
            work.endpoint.authority(),
            prompt,
        ),
        "Send Local Prompt",
    )
    .await?;
    async_runtime::spawn_blocking(move || {
        let result = work.admit_dispatch().and_then(|()| work.generate(&prompt));
        work.finish(result)
    })
    .await
    .map_err(|_| UNAVAILABLE)?
}

#[tauri::command]
pub(crate) fn ai_ollama_cancel(provider: State<'_, OllamaProvider>, request_id: String) {
    provider.cancel(&request_id);
}

#[cfg(test)]
#[path = "ai_provider_status_tests.rs"]
mod tests;
