//! [INPUT]: Uses native defensive task selections and bounded Groq and NVIDIA NIM REST response bytes.
//! [OUTPUT]: Provides provider metadata, frozen requests, admitted models, completed text, and validated usage.
//! [POS]: Defines the hosted Chat Completions contract for native approval and transport.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{borrow::Cow, collections::HashSet, fmt, marker::PhantomData};

use serde::{
    de::{value::MapAccessDeserializer, IgnoredAny, MapAccess, Visitor},
    Deserialize, Deserializer, Serialize,
};
use zeroize::Zeroizing;

use crate::gemini_api::contains_secret;

const MAX_MODELS: usize = 512;
const MAX_MODEL_ID_BYTES: usize = 256;
const MAX_CVE_ID_BYTES: usize = 32;
const MAX_REQUEST_BYTES: usize = 2 * 1024;
const MAX_RESPONSE_BYTES: usize = 128 * 1024;
const MAX_TEXT_BYTES: usize = 16 * 1024;
pub(crate) const MAX_OUTPUT_TOKENS: u32 = 1024;
const SYSTEM: &str = "Give concise, generic cybersecurity guidance for manual defensive review. Focus on prevention, detection, and remediation. Omit exploit steps, payloads, target details, commands, and credential requests. State important limitations.";

// Groq production text models and NVIDIA Build hosted text models with a direct-answer mode.
const GROQ_MODELS: &[&str] = &["openai/gpt-oss-20b", "openai/gpt-oss-120b"];
const NVIDIA_MODELS: &[&str] = &[
    "nvidia/nemotron-3.5-lightning-30b-a3b",
    "nvidia/nemotron-3-ultra-550b-a55b",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Provider {
    Groq,
    NvidiaNim,
    Custom,
}

impl Provider {
    pub(crate) const fn id(self) -> &'static str {
        match self {
            Self::Groq => "groq",
            Self::NvidiaNim => "nvidia",
            Self::Custom => "custom",
        }
    }

    pub(crate) const fn host(self) -> &'static str {
        match self {
            Self::Groq => "api.groq.com",
            Self::NvidiaNim => "integrate.api.nvidia.com",
            Self::Custom => "",
        }
    }

    pub(crate) const fn origin(self) -> &'static str {
        match self {
            Self::Groq => "https://api.groq.com",
            Self::NvidiaNim => "https://integrate.api.nvidia.com",
            Self::Custom => "",
        }
    }

    pub(crate) const fn auth_prefix(self) -> &'static str {
        "Authorization: Bearer "
    }

    fn allowed_models(self) -> &'static [&'static str] {
        match self {
            Self::Groq => GROQ_MODELS,
            Self::NvidiaNim => NVIDIA_MODELS,
            Self::Custom => &[],
        }
    }

    fn context_limit(self) -> u32 {
        match self {
            Self::Groq => 131_072,
            Self::NvidiaNim => 1_000_000,
            Self::Custom => 0,
        }
    }
}

pub(crate) enum DefensiveTask<'a> {
    Hardening,
    Monitoring,
    IncidentResponse,
    ExplainCve(&'a str),
}

impl DefensiveTask<'_> {
    fn input(self) -> Result<Cow<'static, str>, ChatCompletionsError> {
        Ok(match self {
            Self::Hardening => "Outline general security hardening priorities.".into(),
            Self::Monitoring => "Outline general security monitoring priorities.".into(),
            Self::IncidentResponse => "Outline general incident response priorities.".into(),
            Self::ExplainCve(id) => {
                let Some((year, number)) =
                    id.strip_prefix("CVE-").and_then(|id| id.split_once('-'))
                else {
                    return Err(ChatCompletionsError::InvalidInput);
                };
                if id.len() > MAX_CVE_ID_BYTES
                    || year.len() != 4
                    || number.len() < 4
                    || !year
                        .bytes()
                        .chain(number.bytes())
                        .all(|byte| byte.is_ascii_digit())
                {
                    return Err(ChatCompletionsError::InvalidInput);
                }
                format!("Explain the defensive implications of {id}.").into()
            }
        })
    }
}

enum Operation {
    ListModels,
    GenerateText(ChatModel),
}

pub(crate) struct PreparedRequest {
    provider: Provider,
    operation: Operation,
    body: Zeroizing<Vec<u8>>,
}

#[derive(Serialize)]
struct Message<'a> {
    role: &'static str,
    content: &'a str,
}

#[derive(Serialize)]
struct GeneratePayload<'a> {
    model: &'a str,
    messages: [Message<'a>; 2],
    stream: bool,
    #[serde(flatten)]
    options: GenerateOptions,
}

#[derive(Serialize)]
#[serde(untagged)]
enum GenerateOptions {
    Groq {
        max_completion_tokens: u32,
        tool_choice: &'static str,
        reasoning_effort: &'static str,
        include_reasoning: bool,
    },
    Custom {
        max_tokens: u32,
    },
    NvidiaNim {
        max_tokens: u32,
        chat_template_kwargs: ChatTemplate,
    },
}

#[derive(Serialize)]
struct ChatTemplate {
    enable_thinking: bool,
}

impl PreparedRequest {
    pub(crate) fn list_models(provider: Provider) -> Self {
        Self {
            provider,
            operation: Operation::ListModels,
            body: Zeroizing::new(Vec::new()),
        }
    }

    pub(crate) fn generate_text(
        model: &ChatModel,
        task: DefensiveTask<'_>,
    ) -> Result<Self, ChatCompletionsError> {
        let input = task.input()?;
        let options = match model.provider {
            Provider::Groq => GenerateOptions::Groq {
                max_completion_tokens: MAX_OUTPUT_TOKENS,
                tool_choice: "none",
                reasoning_effort: "low",
                include_reasoning: false,
            },
            // With no tools supplied, the OpenAI-compatible default is no tool calls.
            Provider::Custom => GenerateOptions::Custom {
                max_tokens: MAX_OUTPUT_TOKENS,
            },
            Provider::NvidiaNim => GenerateOptions::NvidiaNim {
                max_tokens: MAX_OUTPUT_TOKENS,
                chat_template_kwargs: ChatTemplate {
                    enable_thinking: false,
                },
            },
        };
        let payload = GeneratePayload {
            model: model.id(),
            messages: [
                Message {
                    role: "system",
                    content: SYSTEM,
                },
                Message {
                    role: "user",
                    content: &input,
                },
            ],
            stream: false,
            options,
        };
        let body = Zeroizing::new(
            serde_json::to_vec(&payload).map_err(|_| ChatCompletionsError::InvalidInput)?,
        );
        if body.len() > MAX_REQUEST_BYTES {
            return Err(ChatCompletionsError::TooLarge);
        }
        Ok(Self {
            provider: model.provider,
            operation: Operation::GenerateText(model.clone()),
            body,
        })
    }

    pub(crate) fn provider(&self) -> Provider {
        self.provider
    }

    pub(crate) fn method(&self) -> &'static str {
        match self.operation {
            Operation::ListModels => "GET",
            Operation::GenerateText(_) => "POST",
        }
    }

    pub(crate) fn origin(&self) -> &'static str {
        self.provider.origin()
    }

    pub(crate) fn path(&self) -> &'static str {
        match (self.provider, &self.operation) {
            (Provider::Groq, Operation::ListModels) => "/openai/v1/models",
            (Provider::Groq, Operation::GenerateText(_)) => "/openai/v1/chat/completions",
            (Provider::NvidiaNim, Operation::ListModels) => "/v1/models",
            (Provider::NvidiaNim, Operation::GenerateText(_)) => "/v1/chat/completions",
            (Provider::Custom, _) => "",
        }
    }

    pub(crate) fn body(&self) -> &[u8] {
        &self.body
    }

    pub(crate) fn exact_model(&self) -> Option<&str> {
        match &self.operation {
            Operation::ListModels => None,
            Operation::GenerateText(model) => Some(model.id()),
        }
    }

    pub(crate) fn response_limit(&self) -> usize {
        MAX_RESPONSE_BYTES
    }

    pub(crate) fn decode(
        &self,
        body: &[u8],
        secret: &[u8],
    ) -> Result<ChatCompletionsResponse, ChatCompletionsError> {
        if body.len() > self.response_limit() {
            return Err(ChatCompletionsError::TooLarge);
        }
        if contains_secret(body, secret) || contains_escaped_secret(body, secret)? {
            return Err(ChatCompletionsError::SecretReflected);
        }
        match &self.operation {
            Operation::ListModels => {
                parse_catalog(self.provider, body).map(ChatCompletionsResponse::Catalog)
            }
            Operation::GenerateText(model) => {
                parse_text(model, body).map(ChatCompletionsResponse::Text)
            }
        }
    }
}

pub(crate) enum ChatCompletionsResponse {
    Catalog(ModelCatalog),
    Text(GeneratedText),
}

pub(crate) struct ModelCatalog {
    models: Vec<ChatModel>,
}

impl ModelCatalog {
    pub(crate) fn models(&self) -> &[ChatModel] {
        &self.models
    }

    pub(crate) fn truncated(&self) -> bool {
        // The fixed routes return one catalog and oversized responses fail admission.
        false
    }
}

#[derive(Clone)]
pub(crate) struct ChatModel {
    provider: Provider,
    id: String,
}

impl ChatModel {
    pub(crate) fn provider(&self) -> Provider {
        self.provider
    }

    pub(crate) fn id(&self) -> &str {
        &self.id
    }

    pub(crate) fn input_token_limit(&self) -> u32 {
        self.provider
            .context_limit()
            .saturating_sub(MAX_OUTPUT_TOKENS)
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
    #[serde(rename = "prompt_token_count")]
    pub(crate) input_tokens: u32,
    #[serde(rename = "candidates_token_count")]
    pub(crate) output_tokens: u32,
    #[serde(
        skip_serializing_if = "Option::is_none",
        rename = "thoughts_token_count"
    )]
    pub(crate) reasoning_tokens: Option<u32>,
    #[serde(rename = "total_token_count")]
    pub(crate) total_tokens: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ChatCompletionsError {
    InvalidInput,
    InvalidResponse,
    SecretReflected,
    Incomplete,
    Refused,
    TooLarge,
}

impl ChatCompletionsError {
    pub(crate) const fn code(self, provider: Provider) -> &'static str {
        macro_rules! outcome {
            ($suffix:literal) => {
                match provider {
                    Provider::Groq => concat!("groq_", $suffix),
                    Provider::NvidiaNim => concat!("nvidia_", $suffix),
                    Provider::Custom => concat!("custom_", $suffix),
                }
            };
        }
        match self {
            Self::InvalidInput => outcome!("invalid_input"),
            Self::InvalidResponse => outcome!("invalid_response"),
            Self::SecretReflected => outcome!("secret_reflected"),
            Self::Incomplete => outcome!("incomplete"),
            Self::Refused => outcome!("refused"),
            Self::TooLarge => outcome!("too_large"),
        }
    }
}

#[derive(Deserialize)]
struct CatalogEnvelope {
    object: String,
    data: Vec<JsonObject<CatalogEntry>>,
    has_more: Option<bool>,
    error: Option<IgnoredAny>,
}

#[derive(Deserialize)]
struct CatalogEntry {
    object: String,
    id: String,
    active: Option<bool>,
}

fn parse_catalog(provider: Provider, body: &[u8]) -> Result<ModelCatalog, ChatCompletionsError> {
    let JsonObject(catalog): JsonObject<CatalogEnvelope> = decode_json(body)?;
    if catalog.object != "list" || catalog.error.is_some() || catalog.has_more == Some(true) {
        return Err(ChatCompletionsError::InvalidResponse);
    }
    if catalog.data.len() > MAX_MODELS {
        return Err(ChatCompletionsError::TooLarge);
    }

    let mut seen = HashSet::new();
    let mut models = Vec::new();
    for JsonObject(entry) in &catalog.data {
        if entry.object != "model" || !valid_model_id(&entry.id) || !seen.insert(entry.id.as_str())
        {
            return Err(ChatCompletionsError::InvalidResponse);
        }
        if entry.active == Some(false) {
            continue;
        }
        if provider == Provider::Custom || provider.allowed_models().contains(&entry.id.as_str()) {
            models.push(ChatModel {
                provider,
                id: entry.id.clone(),
            });
        }
    }
    Ok(ModelCatalog { models })
}

fn valid_model_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_MODEL_ID_BYTES
        && !id.contains("..")
        && id.split('/').all(|part| {
            part.as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
                && part.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':' | b'+')
                })
        })
}

#[derive(Deserialize)]
struct Completion {
    object: String,
    id: String,
    model: String,
    choices: [JsonObject<Choice>; 1],
    usage: Option<JsonObject<ReportedUsage>>,
    error: Option<IgnoredAny>,
    mcp_list_tools: Option<Vec<IgnoredAny>>,
    usage_breakdown: Option<IgnoredAny>,
}

#[derive(Deserialize)]
struct Choice {
    index: u32,
    finish_reason: Option<String>,
    message: JsonObject<AssistantMessage>,
    delta: Option<IgnoredAny>,
    logprobs: Option<IgnoredAny>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AssistantMessage {
    role: String,
    content: Option<String>,
    refusal: Option<String>,
    tool_calls: Option<Vec<IgnoredAny>>,
    executed_tools: Option<Vec<IgnoredAny>>,
    function_call: Option<IgnoredAny>,
    audio: Option<IgnoredAny>,
    annotations: Option<Vec<IgnoredAny>>,
    reasoning: Option<String>,
    reasoning_content: Option<String>,
}

fn parse_text(model: &ChatModel, body: &[u8]) -> Result<GeneratedText, ChatCompletionsError> {
    let JsonObject(result): JsonObject<Completion> = decode_json(body)?;
    let [JsonObject(choice)] = result.choices;
    let JsonObject(message) = choice.message;
    // The hosted APIs document these exact IDs without a response alias for this subset.
    if result.object != "chat.completion"
        || result.id.trim().is_empty()
        || result.model != model.id()
        || result.error.is_some()
        || result.mcp_list_tools.is_some_and(|tools| !tools.is_empty())
        || result.usage_breakdown.is_some()
        || choice.index != 0
        || choice.delta.is_some()
        || choice.logprobs.is_some()
        || message.role != "assistant"
    {
        return Err(ChatCompletionsError::InvalidResponse);
    }
    if message.refusal.is_some() || choice.finish_reason.as_deref() == Some("content_filter") {
        return Err(ChatCompletionsError::Refused);
    }
    match choice.finish_reason.as_deref() {
        Some("stop") => (),
        None | Some("length") => return Err(ChatCompletionsError::Incomplete),
        _ => return Err(ChatCompletionsError::InvalidResponse),
    }
    if message.tool_calls.is_some_and(|tools| !tools.is_empty())
        || message
            .executed_tools
            .is_some_and(|tools| !tools.is_empty())
        || message.function_call.is_some()
        || message.audio.is_some()
        || message.annotations.is_some_and(|items| !items.is_empty())
        || message.reasoning.is_some_and(|text| !text.is_empty())
        || message
            .reasoning_content
            .is_some_and(|text| !text.is_empty())
    {
        return Err(ChatCompletionsError::InvalidResponse);
    }

    let mut text = Zeroizing::new(message.content.ok_or(ChatCompletionsError::Incomplete)?);
    if text.len() > MAX_TEXT_BYTES {
        return Err(ChatCompletionsError::TooLarge);
    }
    if text.trim().is_empty() {
        return Err(ChatCompletionsError::Incomplete);
    }
    if text.contains("<think>") || text.contains("</think>") || !plain_text(&text) {
        return Err(ChatCompletionsError::InvalidResponse);
    }
    let usage = result
        .usage
        .map(|JsonObject(usage)| usage.validate(model))
        .transpose()?;
    Ok(GeneratedText {
        text: std::mem::take(&mut *text),
        usage,
    })
}

#[derive(Deserialize)]
struct ReportedUsage {
    prompt_tokens: u32,
    completion_tokens: u32,
    total_tokens: u32,
    prompt_tokens_details: Option<JsonObject<PromptDetails>>,
    completion_tokens_details: Option<JsonObject<CompletionDetails>>,
    queue_time: Option<f64>,
    prompt_time: Option<f64>,
    completion_time: Option<f64>,
    total_time: Option<f64>,
}

#[derive(Deserialize)]
struct PromptDetails {
    cached_tokens: Option<u32>,
    audio_tokens: Option<u32>,
}

#[derive(Deserialize)]
struct CompletionDetails {
    reasoning_tokens: Option<u32>,
    audio_tokens: Option<u32>,
    accepted_prediction_tokens: Option<u32>,
    rejected_prediction_tokens: Option<u32>,
}

impl ReportedUsage {
    fn validate(self, model: &ChatModel) -> Result<TokenUsage, ChatCompletionsError> {
        let reasoning_tokens = self
            .completion_tokens_details
            .as_ref()
            .and_then(|JsonObject(details)| details.reasoning_tokens);
        let times = [
            self.queue_time,
            self.prompt_time,
            self.completion_time,
            self.total_time,
        ];
        if self.prompt_tokens == 0
            || self.completion_tokens == 0
            || self.completion_tokens > MAX_OUTPUT_TOKENS
            || (model.provider != Provider::Custom
                && self.total_tokens > model.provider.context_limit())
            || self.prompt_tokens.checked_add(self.completion_tokens) != Some(self.total_tokens)
            || reasoning_tokens.is_some_and(|count| count > self.completion_tokens)
            || self
                .prompt_tokens_details
                .is_some_and(|JsonObject(details)| {
                    details
                        .cached_tokens
                        .is_some_and(|count| count > self.prompt_tokens)
                        || details.audio_tokens.unwrap_or(0) > 0
                })
            || self
                .completion_tokens_details
                .is_some_and(|JsonObject(details)| {
                    details.audio_tokens.unwrap_or(0) > 0
                        || details.accepted_prediction_tokens.unwrap_or(0) > 0
                        || details.rejected_prediction_tokens.unwrap_or(0) > 0
                })
            || times
                .into_iter()
                .flatten()
                .any(|seconds| !seconds.is_finite() || seconds < 0.0)
        {
            return Err(ChatCompletionsError::InvalidResponse);
        }
        Ok(TokenUsage {
            input_tokens: self.prompt_tokens,
            output_tokens: self.completion_tokens,
            reasoning_tokens,
            total_tokens: self.total_tokens,
        })
    }
}

fn plain_text(text: &str) -> bool {
    text.chars().all(|ch| {
        matches!(ch, '\n' | '\t')
            || !(ch.is_control()
                || matches!(ch, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
    })
}

fn contains_escaped_secret(body: &[u8], secret: &[u8]) -> Result<bool, ChatCompletionsError> {
    if secret.is_empty() || !body.contains(&b'\\') {
        return Ok(false);
    }
    // Scan each string token, including ignored metadata and duplicate object keys.
    let mut bytes = body.iter().copied().enumerate();
    while let Some((start, b'"')) = bytes.find(|&(_, byte)| byte == b'"') {
        let mut escaped = false;
        let mut needs_decode = false;
        for (end, byte) in bytes.by_ref() {
            match (escaped, byte) {
                (true, _) => escaped = false,
                (false, b'\\') => {
                    escaped = true;
                    needs_decode = true;
                }
                (false, b'"') => {
                    if needs_decode {
                        let value = Zeroizing::new(decode_json::<String>(&body[start..=end])?);
                        if contains_secret(value.as_bytes(), secret) {
                            return Ok(true);
                        }
                    }
                    break;
                }
                _ => (),
            }
        }
    }
    Ok(false)
}

fn decode_json<'de, T: Deserialize<'de>>(body: &'de [u8]) -> Result<T, ChatCompletionsError> {
    serde_json::from_slice(body).map_err(|_| ChatCompletionsError::InvalidResponse)
}

// Derived struct visitors also accept positional arrays.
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
#[path = "chat_completions_api_tests.rs"]
mod tests;
