//! [INPUT]: Uses native defensive task selections, account-visible Claude model IDs, and bounded Anthropic REST response bytes.
//! [OUTPUT]: Provides frozen requests, model compatibility, completed text, optional token usage, and fixed outcome codes.
//! [POS]: Defines the Anthropic REST contract for native approval and transport.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{borrow::Cow, collections::HashSet, fmt, marker::PhantomData};

use serde::{
    de::{value::MapAccessDeserializer, IgnoredAny, MapAccess, Visitor},
    Deserialize, Deserializer, Serialize,
};
use zeroize::Zeroizing;

pub(crate) const HOST: &str = "api.anthropic.com";
pub(crate) const ORIGIN: &str = "https://api.anthropic.com";
pub(crate) const AUTH_PREFIX: &str = "x-api-key: ";
pub(crate) const VERSION_HEADER: &str = "anthropic-version";
pub(crate) const API_VERSION: &str = "2026-10-21";
const MODELS_PATH: &str = "/v1/models?limit=32";
const MESSAGES_PATH: &str = "/v1/messages";
const MAX_MODELS: usize = 32;
const MAX_MODEL_ID_BYTES: usize = 128;
const MAX_CVE_ID_BYTES: usize = 32;
const MAX_REQUEST_BYTES: usize = 2 * 1024;
const MAX_RESPONSE_BYTES: usize = 128 * 1024;
pub(crate) const MAX_OUTPUT_TOKENS: u32 = 1024;
const MAX_TEXT_BYTES: usize = 16 * 1024;
const MAX_TEXT_PARTS: usize = 32;
const HAIKU_55: &str = "claude-haiku-5-5";
const HAIKU_45_ALIAS: &str = "claude-haiku-4-5";
const HAIKU_45_SNAPSHOT: &str = "claude-haiku-4-5-20251001";
const SYSTEM: &str = "Give concise, generic cybersecurity guidance for manual defensive review. Focus on prevention, detection, and remediation. Omit exploit steps, payloads, target details, commands, and credential requests. State important limitations.";

pub(crate) enum DefensiveTask<'a> {
    Hardening,
    Monitoring,
    IncidentResponse,
    ExplainCve(&'a str),
}

impl DefensiveTask<'_> {
    fn input(self) -> Result<Cow<'static, str>, AnthropicError> {
        Ok(match self {
            Self::Hardening => "Outline general security hardening priorities.".into(),
            Self::Monitoring => "Outline general security monitoring priorities.".into(),
            Self::IncidentResponse => "Outline general incident response priorities.".into(),
            Self::ExplainCve(id) => {
                let Some((year, number)) =
                    id.strip_prefix("CVE-").and_then(|id| id.split_once('-'))
                else {
                    return Err(AnthropicError::InvalidInput);
                };
                if id.len() > MAX_CVE_ID_BYTES
                    || year.len() != 4
                    || number.len() < 4
                    || !year
                        .bytes()
                        .chain(number.bytes())
                        .all(|byte| byte.is_ascii_digit())
                {
                    return Err(AnthropicError::InvalidInput);
                }
                format!("Explain the defensive implications of {id}.").into()
            }
        })
    }
}

enum Operation {
    ListModels,
    GenerateText { model: String },
}

pub(crate) struct PreparedRequest {
    operation: Operation,
    body: Zeroizing<Vec<u8>>,
}

#[derive(Serialize)]
struct GeneratePayload<'a> {
    model: &'a str,
    max_tokens: u32,
    system: &'static str,
    messages: [UserMessage<'a>; 1],
    stream: bool,
    thinking: Mode,
    tools: [(); 0],
    tool_choice: Mode,
}

#[derive(Serialize)]
struct UserMessage<'a> {
    role: &'static str,
    content: &'a str,
}

#[derive(Serialize)]
struct Mode {
    #[serde(rename = "type")]
    kind: &'static str,
}

impl PreparedRequest {
    pub(crate) fn list_models() -> Self {
        Self {
            operation: Operation::ListModels,
            body: Zeroizing::new(Vec::new()),
        }
    }

    pub(crate) fn generate_text(
        model: &AnthropicModel,
        task: DefensiveTask<'_>,
    ) -> Result<Self, AnthropicError> {
        if !model.text_compatible() {
            return Err(AnthropicError::UnsupportedCapability);
        }
        let input = task.input()?;
        let payload = GeneratePayload {
            model: model.id(),
            max_tokens: MAX_OUTPUT_TOKENS,
            system: SYSTEM,
            messages: [UserMessage {
                role: "user",
                content: &input,
            }],
            stream: false,
            thinking: Mode { kind: "disabled" },
            tools: [],
            tool_choice: Mode { kind: "none" },
        };
        let body =
            Zeroizing::new(serde_json::to_vec(&payload).map_err(|_| AnthropicError::InvalidInput)?);
        // One token per serialized byte plus framing and output fits the smallest 200k context window.
        if body.len() > MAX_REQUEST_BYTES {
            return Err(AnthropicError::TooLarge);
        }
        Ok(Self {
            operation: Operation::GenerateText {
                model: model.id.clone(),
            },
            body,
        })
    }

    pub(crate) fn method(&self) -> &'static str {
        match self.operation {
            Operation::ListModels => "GET",
            Operation::GenerateText { .. } => "POST",
        }
    }

    pub(crate) fn origin(&self) -> &'static str {
        ORIGIN
    }

    pub(crate) fn path(&self) -> &'static str {
        match self.operation {
            Operation::ListModels => MODELS_PATH,
            Operation::GenerateText { .. } => MESSAGES_PATH,
        }
    }

    pub(crate) fn body(&self) -> &[u8] {
        &self.body
    }

    pub(crate) fn exact_model(&self) -> Option<&str> {
        match &self.operation {
            Operation::ListModels => None,
            Operation::GenerateText { model } => Some(model),
        }
    }

    pub(crate) fn version_header(&self) -> (&'static str, &'static str) {
        (VERSION_HEADER, API_VERSION)
    }

    pub(crate) fn response_limit(&self) -> usize {
        MAX_RESPONSE_BYTES
    }

    pub(crate) fn decode(
        &self,
        body: &[u8],
        secret: &[u8],
    ) -> Result<AnthropicResponse, AnthropicError> {
        if body.len() > self.response_limit() {
            return Err(AnthropicError::TooLarge);
        }
        if contains_secret(body, secret) {
            return Err(AnthropicError::SecretReflected);
        }
        match &self.operation {
            Operation::ListModels => parse_catalog(body, secret).map(AnthropicResponse::Catalog),
            Operation::GenerateText { model } => {
                parse_text(body, model, secret).map(AnthropicResponse::Text)
            }
        }
    }
}

pub(crate) enum AnthropicResponse {
    Catalog(ModelCatalog),
    Text(GeneratedText),
}

pub(crate) struct ModelCatalog {
    models: Vec<AnthropicModel>,
    truncated: bool,
}

impl ModelCatalog {
    pub(crate) fn models(&self) -> &[AnthropicModel] {
        &self.models
    }

    pub(crate) fn truncated(&self) -> bool {
        self.truncated
    }
}

#[derive(Clone)]
pub(crate) struct AnthropicModel {
    id: String,
    lifecycle: ModelLifecycle,
}

impl AnthropicModel {
    pub(crate) fn id(&self) -> &str {
        &self.id
    }

    pub(crate) fn input_token_limit(&self) -> u32 {
        match self.id() {
            HAIKU_55 => 1_000_000,
            _ => 200_000,
        }
    }

    pub(crate) fn text_compatible(&self) -> bool {
        // These exact IDs support Messages with thinking disabled at their default effort.
        self.lifecycle == ModelLifecycle::Active
            && matches!(self.id(), HAIKU_55 | HAIKU_45_ALIAS | HAIKU_45_SNAPSHOT)
    }
}

#[derive(Serialize)]
pub(crate) struct GeneratedText {
    pub(crate) text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) usage: Option<TokenUsage>,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub(crate) struct TokenUsage {
    #[serde(skip_serializing_if = "Option::is_none", rename = "prompt_token_count")]
    pub(crate) input_tokens: Option<u32>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        rename = "candidates_token_count"
    )]
    pub(crate) output_tokens: Option<u32>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        rename = "thoughts_token_count"
    )]
    pub(crate) reasoning_tokens: Option<u32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AnthropicError {
    InvalidInput,
    UnsupportedCapability,
    InvalidResponse,
    SecretReflected,
    Incomplete,
    Refused,
    TooLarge,
}

impl AnthropicError {
    pub(crate) const fn code(self) -> &'static str {
        match self {
            Self::InvalidInput => "anthropic_invalid_input",
            Self::UnsupportedCapability => "anthropic_unsupported_capability",
            Self::InvalidResponse => "anthropic_invalid_response",
            Self::SecretReflected => "anthropic_secret_reflected",
            Self::Incomplete => "anthropic_incomplete",
            Self::Refused => "anthropic_refused",
            Self::TooLarge => "anthropic_too_large",
        }
    }
}

#[derive(Deserialize)]
struct CatalogEnvelope {
    data: Vec<JsonObject<CatalogEntry>>,
    has_more: bool,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    first_id: Option<String>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    last_id: Option<String>,
}

#[derive(Deserialize)]
struct CatalogEntry {
    id: String,
    #[serde(rename = "type")]
    kind: String,
    lifecycle: ModelLifecycle,
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ModelLifecycle {
    Active,
    Deprecated,
    Retired,
}

fn parse_catalog(body: &[u8], secret: &[u8]) -> Result<ModelCatalog, AnthropicError> {
    let JsonObject(catalog): JsonObject<CatalogEnvelope> =
        serde_json::from_slice(body).map_err(|_| AnthropicError::InvalidResponse)?;
    if catalog.data.len() > MAX_MODELS {
        return Err(AnthropicError::TooLarge);
    }
    let mut seen = HashSet::new();
    for JsonObject(model) in &catalog.data {
        if contains_secret(model.id.as_bytes(), secret) {
            return Err(AnthropicError::SecretReflected);
        }
        if model.kind != "model" || !valid_model_id(&model.id) || !seen.insert(model.id.as_str()) {
            return Err(AnthropicError::InvalidResponse);
        }
    }
    if (catalog.has_more && catalog.data.is_empty())
        || catalog.first_id.as_deref()
            != catalog
                .data
                .first()
                .map(|JsonObject(model)| model.id.as_str())
        || catalog.last_id.as_deref()
            != catalog
                .data
                .last()
                .map(|JsonObject(model)| model.id.as_str())
    {
        return Err(AnthropicError::InvalidResponse);
    }
    Ok(ModelCatalog {
        models: catalog
            .data
            .into_iter()
            .map(|JsonObject(model)| AnthropicModel {
                id: model.id,
                lifecycle: model.lifecycle,
            })
            .collect(),
        truncated: catalog.has_more,
    })
}

fn valid_model_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    (1..=MAX_MODEL_ID_BYTES).contains(&bytes.len())
        && bytes[0].is_ascii_alphanumeric()
        && bytes[bytes.len() - 1].is_ascii_alphanumeric()
        && !id.contains("..")
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(*byte, b'-' | b'_' | b'.'))
}

#[derive(Deserialize)]
struct MessageEnvelope {
    #[serde(rename = "type")]
    kind: String,
    id: String,
    model: String,
    role: String,
    stop_reason: Option<String>,
    stop_sequence: Option<String>,
    stop_details: Option<IgnoredAny>,
    container: Option<IgnoredAny>,
    content: Vec<JsonObject<OutputBlock>>,
    usage: Option<JsonObject<ReportedUsage>>,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum OutputBlock {
    Text {
        text: String,
        citations: Option<Vec<IgnoredAny>>,
    },
}

#[derive(Deserialize)]
struct ReportedUsage {
    input_tokens: Option<u32>,
    output_tokens: Option<u32>,
    output_tokens_details: Option<JsonObject<OutputTokenDetails>>,
}

#[derive(Deserialize)]
struct OutputTokenDetails {
    thinking_tokens: Option<u32>,
}

fn parse_text(body: &[u8], model: &str, secret: &[u8]) -> Result<GeneratedText, AnthropicError> {
    let JsonObject(result): JsonObject<MessageEnvelope> =
        serde_json::from_slice(body).map_err(|_| AnthropicError::InvalidResponse)?;
    if [&result.id, &result.model]
        .iter()
        .any(|field| contains_secret(field.as_bytes(), secret))
    {
        return Err(AnthropicError::SecretReflected);
    }
    let exact_model =
        result.model == model || (model == HAIKU_45_ALIAS && result.model == HAIKU_45_SNAPSHOT);
    if result.kind != "message"
        || result.role != "assistant"
        || result.id.is_empty()
        || !exact_model
    {
        return Err(AnthropicError::InvalidResponse);
    }
    match result.stop_reason.as_deref() {
        Some("end_turn")
            if result.stop_sequence.is_none()
                && result.stop_details.is_none()
                && result.container.is_none() =>
        {
            ()
        }
        Some("refusal") => return Err(AnthropicError::Refused),
        None
        | Some("max_tokens" | "stop_sequence" | "pause_turn" | "model_context_window_exceeded") => {
            return Err(AnthropicError::Incomplete);
        }
        _ => return Err(AnthropicError::InvalidResponse),
    }
    if result.content.len() > MAX_TEXT_PARTS {
        return Err(AnthropicError::TooLarge);
    }

    let mut text = Zeroizing::new(String::new());
    for JsonObject(OutputBlock::Text {
        text: part,
        citations,
    }) in result.content
    {
        if contains_secret(part.as_bytes(), secret) {
            return Err(AnthropicError::SecretReflected);
        }
        if citations.is_some_and(|entries| !entries.is_empty()) || !plain_text(&part) {
            return Err(AnthropicError::InvalidResponse);
        }
        if text.len() + part.len() > MAX_TEXT_BYTES {
            return Err(AnthropicError::TooLarge);
        }
        text.push_str(&part);
    }
    if text.trim().is_empty() {
        return Err(AnthropicError::Incomplete);
    }
    if contains_secret(text.as_bytes(), secret) {
        return Err(AnthropicError::SecretReflected);
    }

    let usage = result.usage.map(|JsonObject(usage)| TokenUsage {
        // Anthropic reports uncached input separately from cache read and cache creation counts.
        input_tokens: usage.input_tokens,
        output_tokens: usage.output_tokens,
        reasoning_tokens: usage
            .output_tokens_details
            .and_then(|JsonObject(details)| details.thinking_tokens),
    });
    if usage.as_ref().is_some_and(|counts| {
        counts
            .output_tokens
            .is_some_and(|count| count > MAX_OUTPUT_TOKENS)
            || counts
                .reasoning_tokens
                .is_some_and(|count| count > counts.output_tokens.unwrap_or(MAX_OUTPUT_TOKENS))
    }) {
        return Err(AnthropicError::InvalidResponse);
    }
    let usage = usage.filter(|counts| {
        counts.input_tokens.is_some()
            || counts.output_tokens.is_some()
            || counts.reasoning_tokens.is_some()
    });
    Ok(GeneratedText {
        text: std::mem::take(&mut *text),
        usage,
    })
}

fn plain_text(text: &str) -> bool {
    text.chars().all(|ch| {
        matches!(ch, '\n' | '\t')
            || !(ch.is_control()
                || matches!(ch, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
    })
}

fn contains_secret(bytes: &[u8], secret: &[u8]) -> bool {
    !secret.is_empty() && bytes.windows(secret.len()).any(|window| window == secret)
}

// Serde's derived struct visitors also accept positional arrays.
struct JsonObject<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for JsonObject<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ObjectVisitor<T>(PhantomData<T>);

        impl<'de, T: Deserialize<'de>> Visitor<'de> for ObjectVisitor<T> {
            type Value = JsonObject<T>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a JSON object")
            }

            fn visit_map<M: MapAccess<'de>>(self, map: M) -> Result<Self::Value, M::Error> {
                T::deserialize(MapAccessDeserializer::new(map)).map(JsonObject)
            }
        }

        deserializer.deserialize_map(ObjectVisitor(PhantomData))
    }
}

#[cfg(test)]
#[path = "anthropic_api_tests.rs"]
mod tests;
