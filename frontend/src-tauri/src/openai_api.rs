//! [INPUT]: Uses native defensive task selections, account-visible model IDs, and bounded OpenAI REST response bytes.
//! [OUTPUT]: Provides frozen request fields, model compatibility, completed text, optional usage, and fixed outcome codes.
//! [POS]: Defines the OpenAI REST contract for native approval and transport.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{borrow::Cow, collections::HashSet};

use serde::{de::IgnoredAny, Deserialize, Serialize};
use zeroize::Zeroizing;

pub(crate) const HOST: &str = "api.openai.com";
pub(crate) const ORIGIN: &str = "https://api.openai.com";
const MODELS_PATH: &str = "/v1/models";
const RESPONSES_PATH: &str = "/v1/responses";
const MAX_MODELS: usize = 100;
const MAX_MODEL_ID_BYTES: usize = 256;
const MAX_CVE_ID_BYTES: usize = 32;
const MAX_REQUEST_BYTES: usize = 2 * 1024;
const MAX_RESPONSE_BYTES: usize = 128 * 1024;
const MAX_OUTPUT_TOKENS: u32 = 1024;
const MAX_TEXT_BYTES: usize = 16 * 1024;
const MAX_TEXT_PARTS: usize = 32;
const MINI_ALIAS: &str = "gpt-5.4-mini";
const MINI_SNAPSHOT: &str = "gpt-5.4-mini-2026-03-17";
const INSTRUCTIONS: &str = "Give concise, generic cybersecurity guidance for manual defensive review. Focus on prevention, detection, and remediation. Omit exploit steps, payloads, target details, commands, and credential requests. State important limitations.";

pub(crate) enum DefensiveTask<'a> {
    Hardening,
    Monitoring,
    IncidentResponse,
    ExplainCve(&'a str),
}

impl DefensiveTask<'_> {
    fn input(self) -> Result<Cow<'static, str>, OpenAiError> {
        Ok(match self {
            Self::Hardening => "Outline general security hardening priorities.".into(),
            Self::Monitoring => "Outline general security monitoring priorities.".into(),
            Self::IncidentResponse => "Outline general incident response priorities.".into(),
            Self::ExplainCve(id) => {
                let Some((year, number)) =
                    id.strip_prefix("CVE-").and_then(|id| id.split_once('-'))
                else {
                    return Err(OpenAiError::InvalidInput);
                };
                if id.len() > MAX_CVE_ID_BYTES
                    || year.len() != 4
                    || number.len() < 4
                    || !year
                        .bytes()
                        .chain(number.bytes())
                        .all(|byte| byte.is_ascii_digit())
                {
                    return Err(OpenAiError::InvalidInput);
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
    instructions: &'static str,
    input: &'a str,
    store: bool,
    stream: bool,
    background: bool,
    truncation: &'static str,
    max_output_tokens: u32,
    reasoning: Reasoning,
    text: TextConfig,
    tools: [(); 0],
    tool_choice: &'static str,
}

#[derive(Serialize)]
struct Reasoning {
    effort: &'static str,
}

#[derive(Serialize)]
struct TextConfig {
    format: TextFormat,
}

#[derive(Serialize)]
struct TextFormat {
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
        model: &OpenAiModel,
        task: DefensiveTask<'_>,
    ) -> Result<Self, OpenAiError> {
        if !model.text_compatible() {
            return Err(OpenAiError::UnsupportedCapability);
        }
        let input = task.input()?;
        let payload = GeneratePayload {
            model: model.id(),
            instructions: INSTRUCTIONS,
            input: &input,
            store: false,
            stream: false,
            background: false,
            truncation: "disabled",
            max_output_tokens: MAX_OUTPUT_TOKENS,
            reasoning: Reasoning { effort: "none" },
            text: TextConfig {
                format: TextFormat { kind: "text" },
            },
            tools: [],
            tool_choice: "none",
        };
        let body =
            Zeroizing::new(serde_json::to_vec(&payload).map_err(|_| OpenAiError::InvalidInput)?);
        // One token per serialized byte plus framing and output fits the 400k context window.
        if body.len() > MAX_REQUEST_BYTES {
            return Err(OpenAiError::TooLarge);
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
            Operation::GenerateText { .. } => RESPONSES_PATH,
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

    pub(crate) fn response_limit(&self) -> usize {
        MAX_RESPONSE_BYTES
    }

    pub(crate) fn decode(&self, body: &[u8], secret: &[u8]) -> Result<OpenAiResponse, OpenAiError> {
        if body.len() > self.response_limit() {
            return Err(OpenAiError::TooLarge);
        }
        if contains_secret(body, secret) {
            return Err(OpenAiError::SecretReflected);
        }
        match &self.operation {
            Operation::ListModels => parse_catalog(body, secret).map(OpenAiResponse::Catalog),
            Operation::GenerateText { model } => {
                parse_text(body, model, secret).map(OpenAiResponse::Text)
            }
        }
    }
}

pub(crate) enum OpenAiResponse {
    Catalog(ModelCatalog),
    Text(GeneratedText),
}

pub(crate) struct ModelCatalog {
    models: Vec<OpenAiModel>,
    truncated: bool,
}

impl ModelCatalog {
    pub(crate) fn models(&self) -> &[OpenAiModel] {
        &self.models
    }

    pub(crate) fn truncated(&self) -> bool {
        self.truncated
    }
}

#[derive(Clone)]
pub(crate) struct OpenAiModel {
    id: String,
}

impl OpenAiModel {
    pub(crate) fn id(&self) -> &str {
        &self.id
    }

    pub(crate) fn text_compatible(&self) -> bool {
        // OpenAI documents Responses text and reasoning effort "none" for these exact IDs.
        matches!(self.id(), MINI_ALIAS | MINI_SNAPSHOT)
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
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(rename = "prompt_token_count")]
    pub(crate) input_tokens: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(rename = "candidates_token_count")]
    pub(crate) output_tokens: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(rename = "thoughts_token_count")]
    pub(crate) reasoning_tokens: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(rename = "total_token_count")]
    pub(crate) total_tokens: Option<u32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OpenAiError {
    InvalidInput,
    UnsupportedCapability,
    InvalidResponse,
    SecretReflected,
    Incomplete,
    Refused,
    TooLarge,
    Upstream,
}

impl OpenAiError {
    pub(crate) const fn code(self) -> &'static str {
        match self {
            Self::InvalidInput => "openai_invalid_input",
            Self::UnsupportedCapability => "openai_unsupported_capability",
            Self::InvalidResponse => "openai_invalid_response",
            Self::SecretReflected => "openai_secret_reflected",
            Self::Incomplete => "openai_incomplete",
            Self::Refused => "openai_refused",
            Self::TooLarge => "openai_too_large",
            Self::Upstream => "openai_upstream_failed",
        }
    }
}

#[derive(Deserialize)]
struct CatalogEnvelope {
    object: String,
    data: Vec<CatalogModel>,
}

#[derive(Deserialize)]
struct CatalogModel {
    id: String,
    object: String,
    #[serde(rename = "created")]
    _created: u64,
    #[serde(rename = "owned_by")]
    _owned_by: String,
}

fn parse_catalog(body: &[u8], secret: &[u8]) -> Result<ModelCatalog, OpenAiError> {
    let catalog: CatalogEnvelope =
        serde_json::from_slice(body).map_err(|_| OpenAiError::InvalidResponse)?;
    if catalog.object != "list" {
        return Err(OpenAiError::InvalidResponse);
    }
    let mut seen = HashSet::new();
    for model in &catalog.data {
        if contains_secret(model.id.as_bytes(), secret) {
            return Err(OpenAiError::SecretReflected);
        }
        if model.object != "model" || !valid_model_id(&model.id) || !seen.insert(model.id.as_str())
        {
            return Err(OpenAiError::InvalidResponse);
        }
    }
    let truncated = catalog.data.len() > MAX_MODELS;
    let mut data = catalog.data;
    data.sort_by_key(|model| !matches!(model.id.as_str(), MINI_ALIAS | MINI_SNAPSHOT));
    Ok(ModelCatalog {
        models: data
            .into_iter()
            .take(MAX_MODELS)
            .map(|model| OpenAiModel { id: model.id })
            .collect(),
        truncated,
    })
}

fn valid_model_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    let fine_tuned = id.starts_with("ft:");
    (1..=MAX_MODEL_ID_BYTES).contains(&bytes.len())
        && bytes[0].is_ascii_alphanumeric()
        && bytes[bytes.len() - 1].is_ascii_alphanumeric()
        && !id.contains("..")
        && bytes.iter().copied().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(byte, b'-' | b'_' | b'.')
                || (fine_tuned && byte == b':')
        })
}

#[derive(Deserialize)]
struct ResponseEnvelope {
    object: String,
    #[serde(rename = "id")]
    _id: String,
    model: String,
    status: String,
    error: Option<IgnoredAny>,
    incomplete_details: Option<IgnoredAny>,
    output: Vec<OutputItem>,
    usage: Option<ReportedUsage>,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum OutputItem {
    Message {
        #[serde(rename = "id")]
        _id: String,
        role: String,
        status: String,
        phase: Option<String>,
        content: Vec<OutputPart>,
    },
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum OutputPart {
    OutputText {
        text: String,
        annotations: Vec<IgnoredAny>,
        logprobs: Option<Vec<IgnoredAny>>,
    },
    Refusal {
        #[serde(rename = "refusal")]
        _refusal: String,
    },
}

#[derive(Deserialize)]
struct ReportedUsage {
    input_tokens: Option<u32>,
    output_tokens: Option<u32>,
    output_tokens_details: Option<OutputTokenDetails>,
    total_tokens: Option<u32>,
}

#[derive(Deserialize)]
struct OutputTokenDetails {
    reasoning_tokens: Option<u32>,
}

fn parse_text(body: &[u8], model: &str, secret: &[u8]) -> Result<GeneratedText, OpenAiError> {
    let result: ResponseEnvelope =
        serde_json::from_slice(body).map_err(|_| OpenAiError::InvalidResponse)?;
    if contains_secret(result.model.as_bytes(), secret) {
        return Err(OpenAiError::SecretReflected);
    }
    if result.object != "response"
        || !(result.model == model || (model == MINI_ALIAS && result.model == MINI_SNAPSHOT))
    {
        return Err(OpenAiError::InvalidResponse);
    }
    match result.status.as_str() {
        "completed" if result.error.is_none() && result.incomplete_details.is_none() => (),
        "incomplete" | "queued" | "in_progress" | "cancelled" => {
            return Err(OpenAiError::Incomplete)
        }
        "failed" => return Err(OpenAiError::Upstream),
        _ => return Err(OpenAiError::InvalidResponse),
    }
    let [OutputItem::Message {
        role,
        status,
        phase,
        content,
        ..
    }] = result.output.as_slice()
    else {
        return Err(OpenAiError::InvalidResponse);
    };
    if role != "assistant" || !matches!(phase.as_deref(), None | Some("final_answer")) {
        return Err(OpenAiError::InvalidResponse);
    }
    if status != "completed" || content.is_empty() {
        return Err(OpenAiError::Incomplete);
    }
    if content.len() > MAX_TEXT_PARTS {
        return Err(OpenAiError::TooLarge);
    }

    let mut text = Zeroizing::new(String::new());
    for part in content {
        let OutputPart::OutputText {
            text: part,
            annotations,
            logprobs,
        } = part
        else {
            return Err(OpenAiError::Refused);
        };
        if contains_secret(part.as_bytes(), secret) {
            return Err(OpenAiError::SecretReflected);
        }
        if !annotations.is_empty()
            || logprobs.as_ref().is_some_and(|entries| !entries.is_empty())
            || !plain_text(part)
        {
            return Err(OpenAiError::InvalidResponse);
        }
        if text.len() + part.len() > MAX_TEXT_BYTES {
            return Err(OpenAiError::TooLarge);
        }
        text.push_str(part);
    }
    if text.trim().is_empty() {
        return Err(OpenAiError::Incomplete);
    }
    if contains_secret(text.as_bytes(), secret) {
        return Err(OpenAiError::SecretReflected);
    }
    let usage = result.usage.map(|usage| TokenUsage {
        input_tokens: usage.input_tokens,
        output_tokens: usage.output_tokens,
        reasoning_tokens: usage
            .output_tokens_details
            .and_then(|detail| detail.reasoning_tokens),
        total_tokens: usage.total_tokens,
    });
    if usage.as_ref().is_some_and(|counts| {
        counts
            .output_tokens
            .is_some_and(|count| count > MAX_OUTPUT_TOKENS)
            || counts
                .reasoning_tokens
                .is_some_and(|count| count > counts.output_tokens.unwrap_or(MAX_OUTPUT_TOKENS))
    }) {
        return Err(OpenAiError::InvalidResponse);
    }
    let usage = usage.filter(|counts| {
        [
            counts.input_tokens,
            counts.output_tokens,
            counts.reasoning_tokens,
            counts.total_tokens,
        ]
        .iter()
        .any(Option::is_some)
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

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &[u8] = b"synthetic-key";
    const CATALOG: &[u8] = br#"{
        "object":"list","data":[
            {"object":"model","id":"text-embedding-3-small","created":0,"owned_by":"fixture"},
            {"object":"model","id":"gpt-5.4-mini","created":0,"owned_by":"fixture"},
            {"object":"model","id":"gpt-5.4-mini-2026-03-17","created":0,"owned_by":"fixture"},
            {"object":"model","id":"ft:gpt-5.4-mini:fixture::Ab12","created":0,"owned_by":"fixture"}
        ]
    }"#;
    const RESPONSE: &str = r#"{
        "object":"response","id":"resp_fixture","model":"gpt-5.4-mini-2026-03-17",
        "status":"completed","error":null,"incomplete_details":null,
        "output":[{"type":"message","id":"msg_fixture","role":"assistant","status":"completed",
            "content":[{"type":"output_text","annotations":[],"text":"Review patch guidance."}]}]
    }"#;

    fn catalog() -> ModelCatalog {
        let OpenAiResponse::Catalog(catalog) = PreparedRequest::list_models()
            .decode(CATALOG, SECRET)
            .unwrap()
        else {
            panic!("expected catalog");
        };
        catalog
    }

    fn generation() -> PreparedRequest {
        let catalog = catalog();
        let model = catalog
            .models()
            .iter()
            .find(|model| model.id() == MINI_ALIAS)
            .unwrap();
        PreparedRequest::generate_text(model, DefensiveTask::Hardening).unwrap()
    }

    #[test]
    fn freezes_exact_broker_preview() {
        let request = PreparedRequest::list_models();
        assert_eq!(request.method(), "GET");
        assert_eq!(request.origin(), "https://api.openai.com");
        assert_eq!(request.path(), "/v1/models");
        assert_eq!(request.exact_model(), None);
        assert!(request.body().is_empty());
        assert_eq!(request.response_limit(), 128 * 1024);

        let catalog = catalog();
        let model = catalog
            .models()
            .iter()
            .find(|model| model.id() == MINI_SNAPSHOT)
            .unwrap();
        let request =
            PreparedRequest::generate_text(model, DefensiveTask::ExplainCve("CVE-2024-12345"))
                .unwrap();
        assert_eq!(request.method(), "POST");
        assert_eq!(request.origin(), "https://api.openai.com");
        assert_eq!(request.path(), "/v1/responses");
        assert_eq!(request.exact_model(), Some("gpt-5.4-mini-2026-03-17"));
        assert_eq!(request.response_limit(), 128 * 1024);
        assert_eq!(request.body(), concat!(
            r#"{"model":"gpt-5.4-mini-2026-03-17","instructions":"Give concise, generic cybersecurity guidance for manual defensive review. Focus on prevention, detection, and remediation. Omit exploit steps, payloads, target details, commands, and credential requests. State important limitations.","#,
            r#""input":"Explain the defensive implications of CVE-2024-12345.","store":false,"stream":false,"background":false,"truncation":"disabled","max_output_tokens":1024,"#,
            r#""reasoning":{"effort":"none"},"text":{"format":{"type":"text"}},"tools":[],"tool_choice":"none"}"#,
        ).as_bytes());
        assert!(matches!(
            PreparedRequest::generate_text(model, DefensiveTask::ExplainCve("CVE-2024-1234 extra")),
            Err(OpenAiError::InvalidInput)
        ));
    }

    #[test]
    fn distinguishes_account_visibility_from_model_capability() {
        let catalog = catalog();
        assert!(!catalog.truncated());
        let compatible: Vec<_> = catalog
            .models()
            .iter()
            .filter_map(|model| model.text_compatible().then_some(model.id()))
            .collect();
        assert_eq!(compatible, [MINI_ALIAS, MINI_SNAPSHOT]);
        assert_eq!(catalog.models().len(), 4);
        for model in catalog
            .models()
            .iter()
            .filter(|model| !model.text_compatible())
        {
            assert!(matches!(
                PreparedRequest::generate_text(model, DefensiveTask::Monitoring),
                Err(OpenAiError::UnsupportedCapability)
            ));
        }
    }

    #[test]
    fn display_cap_keeps_compatible_models_from_the_end_of_the_account_catalog() {
        let mut catalog: serde_json::Value = serde_json::from_slice(CATALOG).unwrap();
        let models = catalog["data"].as_array_mut().unwrap();
        for index in 0..MAX_MODELS {
            models.insert(0, serde_json::json!({"object":"model","id": format!("other-{index}"), "created":0, "owned_by":"fixture"}));
        }
        let catalog = parse_catalog(&serde_json::to_vec(&catalog).unwrap(), SECRET).unwrap();
        assert!(catalog.truncated());
        assert_eq!(catalog.models().len(), MAX_MODELS);
        assert_eq!(
            catalog
                .models()
                .iter()
                .filter(|model| model.text_compatible())
                .count(),
            2
        );
    }

    #[test]
    fn rejects_duplicate_unsafe_and_reflected_catalog_ids() {
        let request = PreparedRequest::list_models();
        let catalog = std::str::from_utf8(CATALOG).unwrap();
        for (id, expected) in [
            ("gpt-5.4-mini", OpenAiError::InvalidResponse),
            ("models%2fother", OpenAiError::InvalidResponse),
            ("gpt/other", OpenAiError::InvalidResponse),
            (r"\u0073ynthetic-key", OpenAiError::SecretReflected),
        ] {
            let body = catalog.replace("text-embedding-3-small", id);
            assert!(
                matches!(request.decode(body.as_bytes(), SECRET), Err(error) if error == expected)
            );
        }
    }

    #[test]
    fn rejects_nonfinal_nontext_and_reflected_output() {
        let request = generation();
        for (old, new, expected) in [
            (
                r#""status":"completed""#,
                r#""status":"incomplete""#,
                OpenAiError::Incomplete,
            ),
            (
                r#""type":"message""#,
                r#""type":"function_call""#,
                OpenAiError::InvalidResponse,
            ),
            (
                r#""type":"output_text","annotations":[],"text":"Review patch guidance.""#,
                r#""type":"refusal","refusal":"Declined""#,
                OpenAiError::Refused,
            ),
            (
                "gpt-5.4-mini-2026-03-17",
                "gpt-5.4-mini-2026-12-31",
                OpenAiError::InvalidResponse,
            ),
            (
                r#""annotations":[]"#,
                r#""annotations":[{}]"#,
                OpenAiError::InvalidResponse,
            ),
            (
                "Review patch guidance.",
                r"\u0000",
                OpenAiError::InvalidResponse,
            ),
            (
                "Review patch guidance.",
                "synthetic-key",
                OpenAiError::SecretReflected,
            ),
            (
                "Review patch guidance.",
                r#"\u0073ynthetic-"},{"type":"output_text","annotations":[],"text":"key"#,
                OpenAiError::SecretReflected,
            ),
        ] {
            let body = RESPONSE.replacen(old, new, 1);
            assert!(
                matches!(request.decode(body.as_bytes(), SECRET), Err(error) if error == expected)
            );
        }
    }

    #[test]
    fn projects_only_reported_usage() {
        let request = generation();
        let response = RESPONSE.trim_end().strip_suffix('}').unwrap();
        for (suffix, expected) in [
            ("}", None),
            (r#", "usage": null}"#, None),
            (r#", "usage": {}}"#, None),
            (
                r#", "usage":{"input_tokens":9,"output_tokens_details":{"reasoning_tokens":0},"total_tokens":14}}"#,
                Some(TokenUsage {
                    input_tokens: Some(9),
                    output_tokens: None,
                    reasoning_tokens: Some(0),
                    total_tokens: Some(14),
                }),
            ),
        ] {
            let body = format!("{response}{suffix}");
            let OpenAiResponse::Text(output) = request.decode(body.as_bytes(), SECRET).unwrap()
            else {
                panic!("expected completed text");
            };
            assert_eq!(output.text, "Review patch guidance.");
            assert_eq!(output.usage, expected);
        }
    }
}
