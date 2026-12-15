//! [INPUT]: Uses the ready engine identity, canonical launch root and provider scope.
//! [OUTPUT]: Provides workspace profiles, credential operations and credential-free local audit scope.
//! [POS]: Resolves the current native workspace before any provider command accesses credentials.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{
    fmt::Write as _,
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
    sync::Arc,
    time::Instant,
};

use sha2::{Digest, Sha256};
use tauri::{async_runtime, Manager, WebviewWindow};

use crate::{
    ai_provider_keychain::{self as keychain, ProviderCredentialScope, ProviderKeychainError},
    byok_provider::ProviderKind,
    custom_provider_endpoint::CustomProviderEndpoint,
    gemini_profile::{
        commit_profile, read_profile, GeminiProfile, GeminiProfileChange, GeminiProfileError,
    },
    paired_capture::Scope,
    recovery_workspace::RecoveryWorkspace,
    rollback_evidence,
    runtime_status::EngineStatus,
    sidecar_supervisor::ReadyEngine,
};

type Failure = &'static str;

pub(super) struct Workspace {
    pub(super) provider: ProviderKind,
    pub(super) root: PathBuf,
    pub(super) digest: String,
    pub(super) endpoint: Option<CustomProviderEndpoint>,
    installation: String,
    pub(super) engine: Arc<ReadyEngine>,
}

impl Workspace {
    pub(super) fn current(&self, window: &WebviewWindow) -> bool {
        window
            .state::<EngineStatus>()
            .connection()
            .is_some_and(|engine| Arc::ptr_eq(&engine, &self.engine))
    }

    pub(super) fn credential(&self, reference: &str) -> Result<ProviderCredentialScope, Failure> {
        ProviderCredentialScope::new(
            &self.installation,
            &self.digest,
            self.provider.id(),
            reference,
        )
        .map_err(ProviderKeychainError::code)
    }

    pub(super) fn read(&self) -> Result<GeminiProfile, Failure> {
        read_profile(&self.root, &self.digest, self.provider.profile_file())
            .map_err(|_| self.provider.code("profile_unavailable"))
    }

    pub(super) fn commit(&self, change: GeminiProfileChange<'_>) -> Result<GeminiProfile, Failure> {
        commit_profile(
            &self.root,
            &self.digest,
            self.provider.profile_file(),
            change,
        )
        .map_err(|error| match error {
            GeminiProfileError::DurabilityUncertain => {
                self.provider.code("profile_durability_uncertain")
            }
            _ => self.provider.code("profile_unavailable"),
        })
    }

    pub(super) fn key_present(&self, profile: &GeminiProfile) -> Result<bool, Failure> {
        let Some(reference) = profile.active_ref() else {
            return Ok(false);
        };
        match keychain::contains(&self.credential(reference)?) {
            Ok(()) => Ok(true),
            Err(ProviderKeychainError::ItemNotFound) => Ok(false),
            Err(error) => Err(error.code()),
        }
    }

    pub(super) fn cleanup(&self) -> Result<bool, Failure> {
        let profile = self.commit(GeminiProfileChange::Recover)?;
        let deleted: Vec<_> = profile
            .retired_refs()
            .iter()
            .filter(|reference| {
                self.credential(reference).is_ok_and(|scope| {
                    matches!(
                        keychain::delete(&scope),
                        Ok(()) | Err(ProviderKeychainError::ItemNotFound)
                    )
                })
            })
            .cloned()
            .collect();
        let complete = deleted.len() == profile.retired_refs().len();
        if !deleted.is_empty() {
            self.commit(GeminiProfileChange::RemoveRetired(&deleted))?;
        }
        Ok(complete)
    }
}

pub(super) async fn workspace(
    window: &WebviewWindow,
    provider: ProviderKind,
    endpoint: Option<CustomProviderEndpoint>,
) -> Result<Workspace, Failure> {
    if provider.is_custom() != endpoint.is_some() {
        return Err("custom_endpoint_required");
    }
    let unavailable = provider.code("workspace_unavailable");
    let engine = window
        .state::<EngineStatus>()
        .connection()
        .ok_or(unavailable)?;
    let recovery = window.state::<RecoveryWorkspace>();
    let app_root = recovery.primary_root();
    let root = app_root.parent().ok_or(unavailable)?.to_path_buf();
    let launch = recovery.root().map_err(|_| unavailable)?;
    let context = async_runtime::spawn_blocking(move || {
        let launch = launch.canonicalize().map_err(|_| unavailable)?;
        let identity = rollback_evidence::replay_scope(&engine).map_err(|_| unavailable)?;
        if !identity.is_valid() {
            return Err(unavailable);
        }
        let digest = scope_digest(&identity, &launch, endpoint.as_ref()).ok_or(unavailable)?;
        Ok(Workspace {
            provider,
            endpoint,
            root,
            digest,
            installation: identity.installation_id,
            engine,
        })
    })
    .await
    .map_err(|_| unavailable)??;
    context
        .current(window)
        .then_some(context)
        .ok_or(unavailable)
}

fn scope_digest(
    identity: &Scope,
    launch: &Path,
    endpoint: Option<&CustomProviderEndpoint>,
) -> Option<String> {
    let principal = serde_json::to_vec(identity).ok()?;
    let mut digest = Sha256::new();
    digest.update(principal);
    digest.update([0]);
    digest.update(launch.as_os_str().as_bytes());
    if let Some(endpoint) = endpoint {
        digest.update(b"\0custom-provider\0");
        digest.update(endpoint.base_url());
    }
    Some(hex(&digest.finalize()))
}

pub(super) async fn ollama_audit_scope(
    window: &WebviewWindow,
    engine: &Arc<ReadyEngine>,
    deadline: Instant,
    cancelled: impl Fn() -> bool + Send + 'static,
) -> Result<(PathBuf, String), Failure> {
    const UNAVAILABLE: Failure = "advisory_workspace_unavailable";
    let recovery = window.state::<RecoveryWorkspace>();
    let app_root = recovery.primary_root();
    let root = app_root.parent().ok_or(UNAVAILABLE)?.to_path_buf();
    let launch = recovery.root().map_err(|_| UNAVAILABLE)?;
    let exact = Arc::clone(engine);
    let scope = async_runtime::spawn_blocking(move || {
        let launch = launch.canonicalize().map_err(|_| UNAVAILABLE)?;
        let identity = rollback_evidence::replay_scope_before(&exact, deadline, &cancelled)
            .map_err(|_| UNAVAILABLE)?;
        if !identity.is_valid() {
            return Err(UNAVAILABLE);
        }
        let digest = scope_digest(&identity, &launch, None).ok_or(UNAVAILABLE)?;
        Ok((root, digest))
    })
    .await
    .map_err(|_| UNAVAILABLE)??;
    crate::desktop_features::ensure_current(&window.state::<EngineStatus>(), engine)
        .map_err(|_| UNAVAILABLE)?;
    Ok(scope)
}

pub(super) fn hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(text, "{byte:02x}");
    }
    text
}
