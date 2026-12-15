//! [INPUT]: Uses trusted workspace identity, native dialogs, scoped Keychain storage and the fixed external-provider transport.
//! [OUTPUT]: Provides shared macOS BYOK settings, credential lifecycle and cancellable generation commands.
//! [POS]: Owns the launch-scoped outbound grant and binds each dispatch to the ready workspace and credential revision.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{
    collections::VecDeque,
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant},
};

use serde::Serialize;
use sha2::{Digest, Sha256};
use tauri::{async_runtime, Manager, WebviewWindow};
use tauri_plugin_dialog::MessageDialogResult;
use tokio_util::sync::CancellationToken;

use crate::{
    ai_provider_approval::{
        ConnectionRevision, CredentialRevision, EngineGeneration, ExactModelId, OsUserId,
        ProviderApproval, ProviderConnectionId, ProviderDestination, ProviderOperation,
        ProviderOperationId, ProviderRequestBinding, ProviderSessionId, SchemaVersion,
        TemplateVersion, WorkspacePrincipal,
    },
    ai_provider_keychain::{self as keychain, ProviderKeychainError, ProviderSecret},
    ai_provider_status::OllamaProvider,
    byok_provider::{
        Catalog, GeneratedText, ModelStatus, ProviderKind, Request, Response, WireRequest,
    },
    byok_workspace::{hex, workspace, Workspace},
    chat_completions_api::Provider as ChatProvider,
    custom_provider_endpoint::CustomProviderEndpoint,
    desktop_features::NativeFileActions,
    gemini_audit, gemini_https, gemini_input,
    gemini_profile::{GeminiProfile, GeminiProfileChange},
};

type Failure = &'static str;
const BUSY: Failure = "provider_busy";
const CANCELLED: Failure = "cancelled";

#[derive(Default)]
pub(crate) struct ProviderModeSwitch(pub(crate) Mutex<()>);

pub(crate) struct ExternalProviders {
    pub(super) gemini: Provider,
    pub(super) openai: Provider,
    pub(super) anthropic: Provider,
    pub(super) groq: Provider,
    pub(super) nvidia: Provider,
    pub(super) custom: Provider,
    dispatches: Mutex<VecDeque<Instant>>,
}

impl Default for ExternalProviders {
    fn default() -> Self {
        Self {
            gemini: Provider::new(ProviderKind::Gemini),
            openai: Provider::new(ProviderKind::OpenAi),
            anthropic: Provider::new(ProviderKind::Anthropic),
            groq: Provider::new(ProviderKind::Chat(ChatProvider::Groq)),
            nvidia: Provider::new(ProviderKind::Chat(ChatProvider::NvidiaNim)),
            custom: Provider::new(ProviderKind::Chat(ChatProvider::Custom)),
            dispatches: Mutex::default(),
        }
    }
}

impl ExternalProviders {
    fn all(&self) -> [&Provider; 6] {
        [
            &self.gemini,
            &self.openai,
            &self.anthropic,
            &self.groq,
            &self.nvidia,
            &self.custom,
        ]
    }

    fn deactivate_except(&self, selected: Option<ProviderKind>) -> Result<(), Failure> {
        self.all()
            .into_iter()
            .filter(|provider| Some(provider.kind) != selected)
            .fold(Ok(()), |outcome, provider| {
                outcome.and(provider.deactivate())
            })
    }

    pub(crate) fn suspend(&self) {
        for provider in self.all() {
            provider.suspend();
        }
    }

    pub(crate) fn stop(&self) {
        for provider in self.all() {
            provider.stop();
        }
    }

    pub(crate) fn leave_for_ollama(&self) -> Result<(), Failure> {
        self.deactivate_except(None)
    }

    fn admit_dispatch(&self, provider: ProviderKind) -> Result<(), Failure> {
        let mut dispatches = self.dispatches.lock().unwrap();
        let now = Instant::now();
        dispatches.retain(|sent| now.duration_since(*sent) < Duration::from_secs(60));
        if dispatches.len() >= 10 {
            return Err(provider.code("rate_limited"));
        }
        dispatches.push_back(now);
        Ok(())
    }
}

fn random_id() -> Result<String, Failure> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(|_| "provider_unavailable")?;
    Ok(hex(&bytes))
}

#[derive(Clone)]
pub(super) struct Provider {
    session: Arc<Mutex<Session>>,
    kind: ProviderKind,
}

#[derive(Default)]
struct Session {
    enabled: Option<Activation>,
    endpoint: Option<CustomProviderEndpoint>,
    mode_revision: u64,
    credential_present: bool,
    credential_revision: Option<u64>,
    catalog: Option<Catalog>,
    selected: Option<String>,
    reason: Option<Failure>,
    active: Option<Arc<Operation>>,
    stopping: bool,
}

struct Activation {
    scope: String,
    generation: u64,
    session_id: String,
}

impl Activation {
    fn matches(&self, workspace: &Workspace) -> bool {
        self.scope == workspace.digest && self.generation == workspace.engine.generation()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Action {
    Credential,
    Check,
    Text,
}

struct Operation {
    id: String,
    action: Action,
    cancel: CancellationToken,
    dispatching: std::sync::atomic::AtomicBool,
}

#[derive(Serialize)]
pub(crate) struct ProviderStatus {
    enabled: bool,
    credential_present: bool,
    phase: &'static str,
    models: Vec<ModelStatus>,
    catalog_truncated: bool,
    selected_model: Option<String>,
    request_id: Option<String>,
    reason: Option<Failure>,
    endpoint: Option<String>,
}

#[derive(Serialize)]
pub(crate) struct ProviderGeneration {
    model: String,
    #[serde(flatten)]
    generated: GeneratedText,
}

impl Session {
    fn reset_catalog(&mut self) {
        self.catalog = None;
        self.selected = None;
    }

    fn disable(&mut self) {
        self.mode_revision = self.mode_revision.wrapping_add(1);
        if let Some(active) = &self.active {
            active.cancel.cancel();
        }
        self.enabled = None;
        if self.endpoint.take().is_some() {
            self.credential_present = false;
            self.credential_revision = None;
        }
        self.reset_catalog();
        self.reason = None;
    }

    fn status(&self) -> ProviderStatus {
        let active = self.active.as_ref().filter(|op| !op.cancel.is_cancelled());
        let phase = match (self.enabled.is_some(), active.map(|op| op.action)) {
            (false, _) if self.reason.is_some() => "unavailable",
            (false, _) => "off",
            (_, Some(Action::Check)) => "checking",
            (_, Some(Action::Text))
                if active.is_some_and(|op| {
                    op.dispatching.load(std::sync::atomic::Ordering::Acquire)
                }) =>
            {
                "generating"
            }
            _ if self.catalog.is_some() => "connected",
            _ if self.reason.is_some() => "unavailable",
            _ => "configured",
        };
        ProviderStatus {
            enabled: self.enabled.is_some(),
            credential_present: self.credential_present,
            phase,
            models: self
                .catalog
                .as_ref()
                .map(Catalog::models)
                .unwrap_or_default(),
            catalog_truncated: self.catalog.as_ref().is_some_and(Catalog::truncated),
            selected_model: self.selected.clone(),
            request_id: active
                .filter(|_| phase == "generating")
                .map(|op| op.id.clone()),
            reason: self.reason,
            endpoint: self.endpoint.as_ref().map(CustomProviderEndpoint::base_url),
        }
    }
}

impl Provider {
    fn new(kind: ProviderKind) -> Self {
        Self {
            session: Arc::default(),
            kind,
        }
    }

    async fn context(&self, window: &WebviewWindow) -> Result<Workspace, Failure> {
        let endpoint = self.lock().endpoint.clone();
        workspace(window, self.kind, endpoint).await
    }

    fn lock(&self) -> MutexGuard<'_, Session> {
        self.session.lock().unwrap()
    }

    pub(crate) fn suspend(&self) {
        let mut session = self.lock();
        session.disable();
        session.credential_present = false;
        session.credential_revision = None;
    }

    pub(crate) fn stop(&self) {
        let mut session = self.lock();
        session.stopping = true;
        session.disable();
    }

    fn deactivate(&self) -> Result<(), Failure> {
        let mut session = self.lock();
        session.disable();
        if session.active.is_some() {
            return Err(BUSY);
        }
        Ok(())
    }

    fn begin(&self, workspace: &Workspace, action: Action) -> Result<Work, Failure> {
        let mut state = self.lock();
        if state.stopping || state.active.is_some() {
            return Err(BUSY);
        }
        if (action != Action::Credential || self.kind.is_custom())
            && !state
                .enabled
                .as_ref()
                .is_some_and(|mode| mode.matches(workspace))
        {
            return Err("provider_disabled");
        }
        state.reason = None;
        let operation = Arc::new(Operation {
            id: random_id()?,
            action,
            cancel: CancellationToken::new(),
            dispatching: Default::default(),
        });
        state.active = Some(operation.clone());
        Ok(Work {
            provider: self.clone(),
            operation,
        })
    }
}

struct Work {
    provider: Provider,
    operation: Arc<Operation>,
}

impl Drop for Work {
    fn drop(&mut self) {
        let mut state = self.provider.lock();
        if state
            .active
            .as_ref()
            .is_some_and(|active| Arc::ptr_eq(active, &self.operation))
        {
            state.active = None;
        }
    }
}

impl Work {
    fn live(&self, window: &WebviewWindow, workspace: &Workspace) -> bool {
        !self.operation.cancel.is_cancelled() && workspace.current(window)
    }

    fn binding(
        &self,
        workspace: &Workspace,
        request: &WireRequest<'_>,
        revision: u64,
    ) -> Result<ProviderRequestBinding, Failure> {
        let state = self.provider.lock();
        let mode = state
            .enabled
            .as_ref()
            .filter(|mode| mode.matches(workspace))
            .ok_or(CANCELLED)?;
        let mut digest = Sha256::new();
        digest.update(request.method);
        digest.update([0]);
        if let Some((name, version)) = request.version_header {
            digest.update(name);
            digest.update([0]);
            digest.update(version);
            digest.update([0]);
        }
        digest.update(request.body);
        Ok(ProviderRequestBinding {
            os_user: OsUserId(unsafe { libc::geteuid() }.to_string()),
            workspace_principal: WorkspacePrincipal(workspace.digest.clone()),
            session_id: ProviderSessionId(mode.session_id.clone()),
            engine_generation: EngineGeneration(workspace.engine.generation()),
            connection_id: ProviderConnectionId(request.provider.id().to_owned()),
            connection_revision: ConnectionRevision(1),
            credential_revision: Some(CredentialRevision(revision)),
            destination: ProviderDestination {
                canonical_origin: request.canonical_origin().into_owned(),
                operation_path: request.operation_path().into_owned(),
            },
            operation: if self.operation.action == Action::Check {
                ProviderOperation::CheckConnection
            } else {
                ProviderOperation::RunInference
            },
            operation_id: ProviderOperationId(self.operation.id.clone()),
            exact_model: request.model.map(|id| ExactModelId(id.to_owned())),
            template_version: TemplateVersion(1),
            schema_version: SchemaVersion(1),
            request_digest: digest.finalize().into(),
        })
    }
}

async fn confirm_request(window: &WebviewWindow, request: &WireRequest<'_>) -> Result<(), Failure> {
    let actions = window.state::<NativeFileActions>();
    let _dialog = actions.0.try_lock().map_err(|_| BUSY)?;
    let body = std::str::from_utf8(request.body).map_err(|_| "invalid_context")?;
    let version = request
        .version_header
        .map(|(name, value)| format!("{name}: {value}\n"))
        .unwrap_or_default();
    let text = zeroize::Zeroizing::new(format!(
        "{} {}{}\n{version}{}[hidden]\n\nJSON body ({} bytes):\n{}\n\n{} processes the request under its own retention terms.",
        request.method, request.canonical_origin(), request.operation_path(), request.provider.auth_prefix(),
        body.len(), if body.is_empty() { "No body" } else { body }, request.provider.name(),
    ));
    let action = match request.provider {
        ProviderKind::Gemini => "Send to Gemini",
        ProviderKind::OpenAi => "Send to OpenAI",
        ProviderKind::Anthropic => "Send to Claude",
        ProviderKind::Chat(ChatProvider::Groq) => "Send to Groq",
        ProviderKind::Chat(ChatProvider::NvidiaNim) => "Send to NVIDIA NIM",
        ProviderKind::Chat(ChatProvider::Custom) => "Send to custom provider",
    };
    confirm(window, "Send an external request?", text.as_str(), action).await
}

async fn confirm(
    window: &WebviewWindow,
    title: &str,
    text: &str,
    action: &'static str,
) -> Result<(), Failure> {
    let (send, mut receive) = async_runtime::channel(1);
    crate::native_confirmation::show(window, title, text, action, move |reply| {
        let _ = send.try_send(reply);
    });
    match receive.recv().await {
        Some(MessageDialogResult::Custom(label)) if label == action => Ok(()),
        _ => Err(CANCELLED),
    }
}

async fn dispatch(
    window: &WebviewWindow,
    workspace: &Workspace,
    work: &Work,
    request: &Request,
) -> Result<Response, Failure> {
    let mut wire = request.wire();
    let kind = workspace.provider;
    if let Some(endpoint) = &workspace.endpoint {
        wire = wire.with_custom_endpoint(endpoint);
    }
    if wire.provider != kind {
        return Err("provider_unavailable");
    }
    let before = workspace.read()?;
    let reference = before.active_ref().ok_or(kind.code("credential_missing"))?;
    let binding = work.binding(workspace, &wire, before.revision())?;
    confirm_request(window, &wire).await?;
    let approval = ProviderApproval::grant_after_consent(binding);
    if !work.live(window, workspace) {
        return Err(CANCELLED);
    }
    let after = workspace.read()?;
    if Some(reference) != after.active_ref() {
        return Err(CANCELLED);
    }
    let deadline = approval
        .admit(&work.binding(workspace, &wire, after.revision())?)
        .map_err(|error| error.code())?;
    let scope = workspace.credential(reference)?;
    let secret = async_runtime::spawn_blocking(move || keychain::read(&scope))
        .await
        .map_err(|_| kind.code("profile_unavailable"))?
        .map_err(ProviderKeychainError::code)?;
    if !work.live(window, workspace) {
        return Err(CANCELLED);
    }
    window.state::<ExternalProviders>().admit_dispatch(kind)?;
    work.operation
        .dispatching
        .store(true, std::sync::atomic::Ordering::Release);
    let operation = if work.operation.action == Action::Check {
        gemini_audit::Operation::CheckConnection
    } else {
        gemini_audit::Operation::GenerateText
    };
    gemini_audit::dispatch(&workspace.root, &workspace.digest, kind, operation, async {
        let body = gemini_https::send(
            &wire,
            &secret,
            deadline,
            || work.live(window, workspace),
            &work.operation.cancel,
        )
        .await
        .map_err(|error| gemini_https::failure_code(kind, error))?;
        if !work.live(window, workspace) {
            return Err(CANCELLED);
        }
        request.decode(&body, secret.as_bytes())
    })
    .await
}

pub(super) async fn status(
    window: WebviewWindow,
    provider: &Provider,
) -> Result<ProviderStatus, Failure> {
    {
        let state = provider.lock();
        if state.active.is_some() || (provider.kind.is_custom() && state.endpoint.is_none()) {
            return Ok(state.status());
        }
    }
    let context = provider.context(&window).await?;
    let owner = provider.clone();
    let cleanup = provider.kind.code("keychain_cleanup_pending");
    async_runtime::spawn_blocking(move || {
        let mut state = owner.lock();
        if state.active.is_none() && context.current(&window) && state.endpoint == context.endpoint
        {
            let profile = context.read()?;
            if state.credential_revision != Some(profile.revision()) {
                state.reset_catalog();
            }
            state.credential_revision = Some(profile.revision());
            match context.key_present(&profile) {
                Ok(present) => {
                    state.credential_present = present;
                    if !present {
                        state.reset_catalog();
                    }
                    if state.reason.is_none() || state.reason == Some(cleanup) {
                        state.reason = profile.cleanup_pending().then_some(cleanup);
                    }
                }
                Err(error) => {
                    state.credential_present = false;
                    state.reset_catalog();
                    state.reason = Some(error);
                }
            }
        }
        Ok(state.status())
    })
    .await
    .map_err(|_| provider.kind.code("profile_unavailable"))?
}

pub(super) async fn configure(
    window: WebviewWindow,
    provider: &Provider,
    enabled: bool,
) -> Result<ProviderStatus, Failure> {
    let revision = {
        let mut state = provider.lock();
        if !enabled {
            state.disable();
            return Ok(state.status());
        }
        state.mode_revision = state.mode_revision.wrapping_add(1);
        state.mode_revision
    };
    let endpoint = if provider.kind.is_custom() {
        let actions = window.state::<NativeFileActions>();
        let _dialog = actions.0.try_lock().map_err(|_| BUSY)?;
        Some(
            gemini_input::prompt_endpoint(&window, provider.kind)
                .await?
                .ok_or(CANCELLED)?,
        )
    } else {
        None
    };
    let context = workspace(&window, provider.kind, endpoint).await?;
    let owner = provider.clone();
    async_runtime::spawn_blocking(move || {
        let mode = window.state::<ProviderModeSwitch>();
        let _switch = mode.0.lock().unwrap();
        let mut state = owner.lock();
        if state.stopping || state.mode_revision != revision || !context.current(&window) {
            return Err(CANCELLED);
        }
        if state.active.is_some() {
            return Err(BUSY);
        }
        let profile = context.commit(GeminiProfileChange::Recover)?;
        let presence = context.key_present(&profile);
        window
            .state::<ExternalProviders>()
            .deactivate_except(Some(owner.kind))?;
        window.state::<OllamaProvider>().leave_for_external()?;
        state.enabled = Some(Activation {
            scope: context.digest,
            generation: context.engine.generation(),
            session_id: random_id()?,
        });
        state.endpoint = context.endpoint;
        state.reset_catalog();
        state.credential_revision = Some(profile.revision());
        state.credential_present = presence == Ok(true);
        state.reason = presence.err().or_else(|| {
            profile
                .cleanup_pending()
                .then_some(owner.kind.code("keychain_cleanup_pending"))
        });
        Ok(state.status())
    })
    .await
    .map_err(|_| provider.kind.code("profile_unavailable"))?
}

fn write_credential(
    workspace: &Workspace,
    secret: Option<ProviderSecret>,
) -> Result<(GeminiProfile, bool), Failure> {
    let profile = if let Some(secret) = secret {
        workspace.cleanup()?;
        let reference = random_id()?;
        let scope = workspace.credential(&reference)?;
        workspace.commit(GeminiProfileChange::Stage(&reference))?;
        keychain::insert(&scope, &secret).map_err(ProviderKeychainError::code)?;
        workspace.commit(GeminiProfileChange::Activate(&reference))?
    } else {
        workspace.commit(GeminiProfileChange::Disconnect)?
    };
    Ok((profile, workspace.cleanup().unwrap_or(false)))
}

pub(super) async fn change_credential(
    window: WebviewWindow,
    provider: &Provider,
    replace: bool,
) -> Result<ProviderStatus, Failure> {
    let context = provider.context(&window).await?;
    let work = provider.begin(&context, Action::Credential)?;
    let secret = {
        let actions = window.state::<NativeFileActions>();
        let _dialog = actions.0.try_lock().map_err(|_| BUSY)?;
        if replace {
            Some(
                gemini_input::prompt_key(&window, provider.kind)
                    .await?
                    .ok_or(CANCELLED)?,
            )
        } else {
            let title = format!("Remove {} API key?", provider.kind.name());
            confirm(&window, &title, "DrishtiNet will disconnect this workspace from the stored key and remove it from the local Keychain.", "Remove API Key").await?;
            None
        }
    };
    let owner = provider.clone();
    let result = async_runtime::spawn_blocking(move || {
        if !work.live(&window, &context) {
            return Err(CANCELLED);
        }
        let changed = write_credential(&context, secret);
        let mut state = owner.lock();
        if state.stopping || !context.current(&window) {
            return Err(CANCELLED);
        }
        state.reset_catalog();
        match changed {
            Ok((profile, cleaned)) => {
                state.credential_present = profile.active_ref().is_some();
                state.credential_revision = Some(profile.revision());
                state.reason = (!cleaned).then_some(owner.kind.code("keychain_cleanup_pending"));
                Ok(())
            }
            Err(error) => {
                state.disable();
                state.reason = Some(error);
                Err(error)
            }
        }
    })
    .await
    .map_err(|_| provider.kind.code("profile_unavailable"))?;
    result?;
    Ok(provider.lock().status())
}

pub(super) async fn check(
    window: WebviewWindow,
    provider: &Provider,
) -> Result<ProviderStatus, Failure> {
    let context = provider.context(&window).await?;
    let work = provider.begin(&context, Action::Check)?;
    let result = dispatch(
        &window,
        &context,
        &work,
        &Request::list_models(provider.kind),
    )
    .await;
    let mut state = provider.lock();
    if !work.live(&window, &context) {
        return Err(CANCELLED);
    }
    match result {
        Ok(Response::Catalog(catalog)) => {
            let selected = state.selected.take();
            state.selected = selected.filter(|id| catalog.contains(id));
            state.catalog = Some(catalog);
        }
        Ok(Response::Text(_)) => return Err("provider_invalid_response"),
        Err(CANCELLED) => return Err(CANCELLED),
        Err(error) => {
            state.reset_catalog();
            state.reason = Some(error);
            return Err(error);
        }
    }
    drop(state);
    drop(work);
    Ok(provider.lock().status())
}

pub(super) fn select_model(provider: &Provider, model: String) -> Result<ProviderStatus, Failure> {
    let mut state = provider.lock();
    if state.active.is_some() {
        return Err(BUSY);
    }
    if state.enabled.is_none()
        || !state
            .catalog
            .as_ref()
            .is_some_and(|catalog| catalog.contains(&model))
    {
        return Err(provider.kind.code("model_unavailable"));
    }
    state.selected = Some(model);
    Ok(state.status())
}

pub(super) async fn generate(
    window: WebviewWindow,
    provider: &Provider,
) -> Result<ProviderGeneration, Failure> {
    let context = provider.context(&window).await?;
    let work = provider.begin(&context, Action::Text)?;
    let input = {
        let actions = window.state::<NativeFileActions>();
        let _dialog = actions.0.try_lock().map_err(|_| BUSY)?;
        gemini_input::prompt_context(&window, provider.kind)
            .await?
            .ok_or(CANCELLED)?
    };
    if !work.live(&window, &context) {
        return Err(CANCELLED);
    }
    let request = {
        let state = provider.lock();
        let (Some(catalog), Some(selected)) = (&state.catalog, &state.selected) else {
            return Err(provider.kind.code("model_unavailable"));
        };
        catalog.prepare(selected, &input)?
    };
    drop(input);
    let response = dispatch(&window, &context, &work, &request).await?;
    if !work.live(&window, &context) {
        return Err(CANCELLED);
    }
    let Response::Text(generated) = response else {
        return Err("provider_invalid_response");
    };
    Ok(ProviderGeneration {
        generated,
        model: request
            .wire()
            .model
            .ok_or("provider_invalid_response")?
            .to_owned(),
    })
}

pub(super) fn cancel(provider: &Provider, request_id: String) -> Result<(), Failure> {
    let state = provider.lock();
    let active = state
        .active
        .as_ref()
        .filter(|op| op.id == request_id && op.action == Action::Text)
        .ok_or(CANCELLED)?;
    active.cancel.cancel();
    Ok(())
}
