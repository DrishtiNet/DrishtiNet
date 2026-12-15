//! [INPUT]: Uses a selected owned asset, active primary workspace, and a one-use package range file grant.
//! [OUTPUT]: Returns the exact advisory projection and shares canonical npm selectors with attestation IPC.
//! [POS]: Owns the scoped read-only IPC command. File bytes and broker authority remain native.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tauri::{async_runtime, State, WebviewWindow};

use super::{
    ensure_current, is_lower_hex_id, read_current, EngineStatus, IntelligencePost,
    NativeFileActions,
};
use crate::{endpoint_counter_wire::lowercase_hex, intel_pack_files::pick_package_range_source};

const INVALID_PACKAGE_REQUEST: &str = "invalid_asset_package_review_request";
const INVALID_PACKAGE_REPLY: &str = "invalid_asset_package_review_response";
const PACKAGE_WORKSPACE_UNAVAILABLE: &str = "asset_package_review_workspace_unavailable";
const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;
const MAX_RENDERABLE_TIME_MS: u64 = 8_640_000_000_000_000;
const MAX_ADVISORIES: usize = 200;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AssetPackageRequest {
    generation: u64,
    asset_id: String,
    snapshot_id: String,
    package_name: String,
    #[serde(deserialize_with = "required_version")]
    version: Option<String>,
}

fn required_version<'de, D: serde::Deserializer<'de>>(
    value: D,
) -> Result<Option<String>, D::Error> {
    Option::<String>::deserialize(value)
}

impl AssetPackageRequest {
    fn valid(&self) -> bool {
        (1..=MAX_SAFE_INTEGER).contains(&self.generation)
            && matches!(self.asset_id.chars().count(), 1..=128)
            && !self.asset_id.chars().any(char::is_control)
            && is_lower_hex_id(&self.snapshot_id, 64)
            && canonical_npm_package(&self.package_name)
            && self.version.as_deref().is_none_or(canonical_npm_release)
    }

    fn broker_frame(&self, range_source: &[u8]) -> Result<Vec<u8>, String> {
        serde_json::to_vec(&serde_json::json!({
            "asset_id": self.asset_id,
            "snapshot_id": self.snapshot_id,
            "package_name": self.package_name,
            "version": self.version,
            "range_source_b64": STANDARD.encode(range_source),
        }))
        .map_err(|_| INVALID_PACKAGE_REQUEST.into())
    }
}

fn npm_component(value: &str) -> bool {
    let mut bytes = value.bytes();
    bytes
        .next()
        .is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        && bytes.all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"._-".contains(&byte)
        })
}

pub(super) fn canonical_npm_package(value: &str) -> bool {
    value.len() <= 214
        && match value.strip_prefix('@') {
            Some(scoped) => scoped
                .split_once('/')
                .is_some_and(|(scope, name)| npm_component(scope) && npm_component(name)),
            None => npm_component(value),
        }
}

pub(super) fn canonical_npm_release(value: &str) -> bool {
    let mut parts = value.split('.');
    (0..3).all(|_| {
        parts.next().is_some_and(|part| {
            (1..=9).contains(&part.len())
                && (part.len() == 1 || !part.starts_with('0'))
                && part.bytes().all(|byte| byte.is_ascii_digit())
        })
    }) && parts.next().is_none()
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum PackageReviewStatus {
    Reviewed,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum PackageObservationSource {
    OperatorSupplied,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum PackageEcosystem {
    Npm,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum VerifiedPackFreshness {
    Fresh,
    Stale,
}

#[derive(Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum PackageApplicability {
    RangeMatch,
    VersionUnknown,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PackageObservation {
    source: PackageObservationSource,
    ecosystem: PackageEcosystem,
    package_name: String,
    #[serde(deserialize_with = "required_version")]
    version: Option<String>,
    reviewed_at_ms: u64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PackagePackReceipt {
    pack_id: String,
    revision: String,
    signing_key_id: String,
    payload_sha256: String,
    status: VerifiedPackFreshness,
    range_source_sha256: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PackageAdvisory {
    cve_id: String,
    applicability: PackageApplicability,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AssetPackageReview {
    status: PackageReviewStatus,
    runtime_generation: u64,
    asset_id: String,
    snapshot_id: String,
    observation: PackageObservation,
    pack: PackagePackReceipt,
    advisories: Vec<PackageAdvisory>,
    truncated: bool,
}

fn pack_identifier(value: &str) -> bool {
    let mut bytes = value.bytes();
    value.len() <= 128
        && bytes
            .next()
            .is_some_and(|byte| byte.is_ascii_alphanumeric())
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || b"._+-".contains(&byte))
}

fn canonical_cve_id(value: &str) -> bool {
    value.len() <= 32
        && value
            .strip_prefix("CVE-")
            .and_then(|id| id.split_once('-'))
            .is_some_and(|(year, number)| {
                year.len() == 4
                    && year.bytes().all(|byte| byte.is_ascii_digit())
                    && number.len() >= 4
                    && number.bytes().all(|byte| byte.is_ascii_digit())
            })
}

impl AssetPackageReview {
    fn matches_request(&self, request: &AssetPackageRequest, range_digest: &str) -> bool {
        self.runtime_generation == request.generation
            && self.asset_id == request.asset_id
            && self.snapshot_id == request.snapshot_id
            && self.observation.package_name == request.package_name
            && self.observation.version == request.version
            && (1..=MAX_RENDERABLE_TIME_MS).contains(&self.observation.reviewed_at_ms)
            && self.pack.range_source_sha256 == range_digest
            && is_lower_hex_id(&self.pack.payload_sha256, 64)
            && pack_identifier(&self.pack.pack_id)
            && pack_identifier(&self.pack.signing_key_id)
            && self
                .pack
                .revision
                .parse::<i64>()
                .is_ok_and(|revision| revision > 0 && revision.to_string() == self.pack.revision)
            && self.advisories.len() <= MAX_ADVISORIES
            && (!self.truncated || self.advisories.len() == MAX_ADVISORIES)
            && self.advisories.iter().all(|advisory| {
                canonical_cve_id(&advisory.cve_id)
                    && (request.version.is_some()
                        || advisory.applicability == PackageApplicability::VersionUnknown)
            })
            && self
                .advisories
                .windows(2)
                .all(|pair| pair[0].cve_id < pair[1].cve_id)
    }
}

#[tauri::command]
pub(crate) async fn desktop_review_asset_package(
    window: WebviewWindow,
    state: State<'_, EngineStatus>,
    actions: State<'_, NativeFileActions>,
    request: AssetPackageRequest,
) -> Result<Option<AssetPackageReview>, String> {
    if !request.valid() {
        return Err(INVALID_PACKAGE_REQUEST.into());
    }
    let active = state
        .connection()
        .filter(|engine| {
            window.label() == "main"
                && engine.generation() == request.generation
                && engine.allows_pairing()
        })
        .ok_or(PACKAGE_WORKSPACE_UNAVAILABLE)?;
    let _selection = actions
        .0
        .try_lock()
        .map_err(|_| "asset_package_picker_unavailable")?;
    ensure_current(&state, &active).map_err(|_| PACKAGE_WORKSPACE_UNAVAILABLE)?;
    let selected = pick_package_range_source(&window).await;
    ensure_current(&state, &active).map_err(|_| PACKAGE_WORKSPACE_UNAVAILABLE)?;
    let Some(source) = selected? else {
        return Ok(None);
    };

    let read = async_runtime::spawn_blocking(move || source.read()).await;
    ensure_current(&state, &active).map_err(|_| PACKAGE_WORKSPACE_UNAVAILABLE)?;
    let ranges = read.map_err(|_| "invalid_package_range_file")??;
    let expected_digest = lowercase_hex(&Sha256::digest(&ranges));
    let frame = request.broker_frame(&ranges)?;
    drop(ranges);
    let result: Result<AssetPackageReview, String> = read_current(&state, &active, move |engine| {
        engine.intelligence_post(IntelligencePost::ReviewAssetPackage, &frame)
    })
    .await;
    ensure_current(&state, &active).map_err(|_| PACKAGE_WORKSPACE_UNAVAILABLE)?;
    let review = result?;
    if !review.matches_request(&request, &expected_digest) {
        return Err(INVALID_PACKAGE_REPLY.into());
    }
    Ok(Some(review))
}

#[cfg(test)]
#[path = "desktop_intelligence_package_tests.rs"]
mod asset_package_tests;
