//! [INPUT]: Decoded Ollama inventory bytes and an exact selected model identity for rebinding.
//! [OUTPUT]: Bounded model descriptors, a truncation flag, and fixed catalog errors.
//! [POS]: Projects inventory metadata and verifies selection identity before runtime admission.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::collections::HashSet;

use serde::{Deserialize, Deserializer};

pub(crate) const MAX_CATALOG_BYTES: usize = 128 * 1024;
const MAX_MODELS: usize = 100;
const MAX_MODEL_NAME_BYTES: usize = 256;

#[derive(Debug, Eq, PartialEq)]
pub struct OllamaCatalog {
    pub models: Vec<OllamaModelDescriptor>,
    pub truncated: bool,
}

#[derive(Debug, Eq, PartialEq)]
pub struct OllamaModelDescriptor {
    pub name: String,
    pub digest: String,
    pub declared_size_bytes: u64,
    pub locality: OllamaModelVerification,
    pub fit: OllamaModelVerification,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OllamaModelVerification {
    Unverified,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OllamaCatalogError {
    ResponseTooLarge,
    InvalidCatalog,
    InvalidModelName,
    InvalidDigest,
    ConflictingIdentity,
    AmbiguousModel,
    ModelMissing,
    ModelChanged,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CatalogResponse {
    models: Vec<CatalogEntry>,
}

#[derive(Deserialize)]
struct CatalogEntry {
    #[serde(default, deserialize_with = "present_string")]
    name: Option<String>,
    #[serde(default, deserialize_with = "present_string")]
    model: Option<String>,
    digest: String,
    size: u64,
    #[serde(default)]
    remote_model: String,
    #[serde(default)]
    remote_host: String,
    #[serde(default)]
    remote: bool,
    #[serde(default)]
    cloud: bool,
}

pub fn parse_catalog(bytes: &[u8]) -> Result<OllamaCatalog, OllamaCatalogError> {
    let mut models = eligible_models(bytes)?;
    let truncated = models.len() > MAX_MODELS;
    models.truncate(MAX_MODELS);
    Ok(OllamaCatalog { models, truncated })
}

pub fn verify_selected_model(
    fresh_bytes: &[u8],
    selected_name: &str,
    selected_digest: &str,
) -> Result<OllamaModelDescriptor, OllamaCatalogError> {
    let models = eligible_models(fresh_bytes)?;
    let model = models
        .into_iter()
        .find(|model| model.name == selected_name)
        .ok_or(OllamaCatalogError::ModelMissing)?;
    if model.digest != selected_digest {
        return Err(OllamaCatalogError::ModelChanged);
    }
    Ok(model)
}

fn eligible_models(bytes: &[u8]) -> Result<Vec<OllamaModelDescriptor>, OllamaCatalogError> {
    if bytes.len() > MAX_CATALOG_BYTES {
        return Err(OllamaCatalogError::ResponseTooLarge);
    }
    let CatalogResponse { models } =
        serde_json::from_slice(bytes).map_err(|_| OllamaCatalogError::InvalidCatalog)?;

    let mut identities = HashSet::new();
    let mut eligible = Vec::new();
    for CatalogEntry {
        name,
        model,
        digest,
        size,
        remote_model,
        remote_host,
        remote,
        cloud,
    } in models
    {
        let name = match (name, model) {
            (Some(name), Some(model)) if name != model => {
                return Err(OllamaCatalogError::ConflictingIdentity);
            }
            (Some(name), _) | (None, Some(name)) => name,
            (None, None) => return Err(OllamaCatalogError::InvalidModelName),
        };
        let identity = model_identity(&name).ok_or(OllamaCatalogError::InvalidModelName)?;
        let cloud_tag = identity[3] == "cloud" || identity[3].ends_with("-cloud");
        if !identities.insert(identity) {
            return Err(OllamaCatalogError::AmbiguousModel);
        }
        if remote || cloud || cloud_tag || !remote_model.is_empty() || !remote_host.is_empty() {
            continue;
        }
        if digest.len() != 64
            || !digest
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(OllamaCatalogError::InvalidDigest);
        }
        eligible.push(OllamaModelDescriptor {
            name,
            digest,
            declared_size_bytes: size,
            locality: OllamaModelVerification::Unverified,
            fit: OllamaModelVerification::Unverified,
        });
    }
    Ok(eligible)
}

fn model_identity(reference: &str) -> Option<[String; 4]> {
    if reference.len() > MAX_MODEL_NAME_BYTES {
        return None;
    }
    let mut parts = reference.rsplit('/');
    let model_and_tag = parts.next()?;
    let (model, tag) = model_and_tag
        .split_once(':')
        .unwrap_or((model_and_tag, "latest"));
    let namespace = parts.next().unwrap_or("library");
    let registry = parts.next().unwrap_or("registry.ollama.ai");
    let identity = [registry, namespace, model, tag];
    if parts.next().is_some() || !identity.iter().all(|part| valid_name_part(part)) {
        return None;
    }
    Some(identity.map(str::to_ascii_lowercase))
}

fn valid_name_part(part: &str) -> bool {
    let mut bytes = part.bytes();
    bytes
        .next()
        .is_some_and(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
}

fn present_string<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    String::deserialize(deserializer).map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn model(name: &str) -> Value {
        json!({"name": name, "digest": "a".repeat(64), "size": 7})
    }

    #[test]
    fn filters_remote_entries_but_keeps_locality_unverified() {
        let mut remote = model("fixture:remote");
        remote["remote_host"] = json!("fixture.invalid");
        let bytes =
            json!({"models": [model("fixture:local"), model("fixture:cloud"), remote]}).to_string();
        let catalog = parse_catalog(bytes.as_bytes()).unwrap();
        assert_eq!(catalog.models.len(), 1);
        assert_eq!(catalog.models[0].name, "fixture:local");
        assert_eq!(
            catalog.models[0].locality,
            OllamaModelVerification::Unverified
        );
    }

    #[test]
    fn rejects_conflicting_frames_and_ambiguous_identities() {
        assert_eq!(
            parse_catalog(br#"{"models":[],"error":"conflict"}"#),
            Err(OllamaCatalogError::InvalidCatalog)
        );
        assert_eq!(
            parse_catalog(br#"{"models":[],"models":[]}"#),
            Err(OllamaCatalogError::InvalidCatalog)
        );
        let bytes =
            json!({"models":[model("fixture"), model("library/fixture:latest")]}).to_string();
        assert_eq!(
            parse_catalog(bytes.as_bytes()),
            Err(OllamaCatalogError::AmbiguousModel)
        );
    }

    #[test]
    fn rechecks_selected_digest_even_beyond_the_display_cap() {
        let models: Vec<Value> = (0..101).map(|i| model(&format!("fixture:{i}"))).collect();
        let raw = json!({"models": models}).to_string();
        let catalog = parse_catalog(raw.as_bytes()).unwrap();
        assert_eq!(catalog.models.len(), 100);
        assert!(catalog.truncated);
        assert_eq!(
            verify_selected_model(raw.as_bytes(), "fixture:100", &"a".repeat(64))
                .unwrap()
                .declared_size_bytes,
            7
        );
        assert_eq!(
            verify_selected_model(raw.as_bytes(), "fixture:100", &"b".repeat(64)),
            Err(OllamaCatalogError::ModelChanged)
        );
    }
}
