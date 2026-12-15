//! [INPUT]: Uses request and result types from the fixed external provider adapters.
//! [OUTPUT]: Maps fixed provider identities, requests, catalogs and results to the native broker and HTTPS transport.
//! [POS]: Keeps destination and credential routing independent of renderer input.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use crate::custom_provider_endpoint::CustomProviderEndpoint;
use std::{borrow::Cow, ffi::CStr};

use serde::Serialize;

use crate::{
    anthropic_api as anthropic, chat_completions_api as chat, gemini_api as gemini,
    openai_api as openai,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProviderKind {
    Gemini,
    OpenAi,
    Anthropic,
    Chat(chat::Provider),
}

impl ProviderKind {
    pub(crate) const fn is_custom(self) -> bool {
        matches!(self, Self::Chat(chat::Provider::Custom))
    }

    pub(crate) fn id(self) -> &'static str {
        match self {
            Self::Gemini => "gemini",
            Self::OpenAi => "openai",
            Self::Anthropic => "anthropic",
            Self::Chat(provider) => provider.id(),
        }
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Gemini => "Gemini",
            Self::OpenAi => "OpenAI",
            Self::Anthropic => "Claude",
            Self::Chat(chat::Provider::Groq) => "Groq",
            Self::Chat(chat::Provider::NvidiaNim) => "NVIDIA NIM",
            Self::Chat(chat::Provider::Custom) => "Custom compatible",
        }
    }

    pub(crate) fn host(self) -> &'static str {
        match self {
            Self::Gemini => gemini::HOST,
            Self::OpenAi => openai::HOST,
            Self::Anthropic => anthropic::HOST,
            Self::Chat(provider) => provider.host(),
        }
    }

    pub(crate) fn origin(self) -> &'static str {
        match self {
            Self::Gemini => gemini::ORIGIN,
            Self::OpenAi => openai::ORIGIN,
            Self::Anthropic => anthropic::ORIGIN,
            Self::Chat(provider) => provider.origin(),
        }
    }

    pub(crate) fn auth_prefix(self) -> &'static str {
        match self {
            Self::Gemini => "x-goog-api-key: ",
            Self::OpenAi => "Authorization: Bearer ",
            Self::Anthropic => anthropic::AUTH_PREFIX,
            Self::Chat(provider) => provider.auth_prefix(),
        }
    }

    pub(crate) fn profile_file(self) -> &'static CStr {
        match self {
            Self::Gemini => c"gemini.json",
            Self::OpenAi => c"openai.json",
            Self::Anthropic => c"anthropic.json",
            Self::Chat(chat::Provider::Groq) => c"groq.json",
            Self::Chat(chat::Provider::NvidiaNim) => c"nvidia.json",
            Self::Chat(chat::Provider::Custom) => c"custom.json",
        }
    }

    pub(crate) fn audit_file(self) -> &'static CStr {
        match self {
            Self::Gemini => c"gemini-audit.json",
            Self::OpenAi => c"openai-audit.json",
            Self::Anthropic => c"anthropic-audit.json",
            Self::Chat(chat::Provider::Groq) => c"groq-audit.json",
            Self::Chat(chat::Provider::NvidiaNim) => c"nvidia-audit.json",
            Self::Chat(chat::Provider::Custom) => c"custom-audit.json",
        }
    }

    pub(crate) fn code(self, suffix: &'static str) -> &'static str {
        macro_rules! provider_codes {
            ($provider:literal, $($code:literal),+ $(,)?) => {
                match suffix {
                    $($code => concat!($provider, "_", $code),)+
                    _ => "provider_unavailable",
                }
            };
        }
        macro_rules! codes {
            ($provider:literal) => {
                provider_codes!(
                    $provider,
                    "workspace_unavailable",
                    "profile_unavailable",
                    "profile_durability_uncertain",
                    "credential_missing",
                    "keychain_cleanup_pending",
                    "audit_unavailable",
                    "audit_outcome_unavailable",
                    "rate_limited",
                    "model_unavailable",
                    "authentication_failed",
                    "cancelled",
                    "denied",
                    "timeout",
                    "redirect_rejected",
                    "address_rejected",
                    "secret_reflected",
                    "too_large",
                    "upstream_failed",
                    "invalid_response",
                    "transport_unavailable",
                )
            };
        }
        match self {
            Self::Gemini => codes!("gemini"),
            Self::OpenAi => codes!("openai"),
            Self::Anthropic => codes!("anthropic"),
            Self::Chat(chat::Provider::Groq) => codes!("groq"),
            Self::Chat(chat::Provider::NvidiaNim) => codes!("nvidia"),
            Self::Chat(chat::Provider::Custom) => codes!("custom"),
        }
    }
}

pub(crate) type NativeInput = zeroize::Zeroizing<String>;

pub(crate) enum Request {
    Gemini(gemini::PreparedRequest),
    OpenAi(openai::PreparedRequest),
    Anthropic(anthropic::PreparedRequest),
    Chat(chat::PreparedRequest),
}

pub(crate) struct WireRequest<'a> {
    pub(crate) provider: ProviderKind,
    pub(crate) method: &'static str,
    pub(crate) origin: &'static str,
    pub(crate) path: &'a str,
    pub(crate) body: &'a [u8],
    pub(crate) model: Option<&'a str>,
    pub(crate) response_limit: usize,
    pub(crate) version_header: Option<(&'static str, &'static str)>,
    endpoint: Option<&'a CustomProviderEndpoint>,
}

impl<'a> WireRequest<'a> {
    pub(crate) fn with_custom_endpoint(mut self, endpoint: &'a CustomProviderEndpoint) -> Self {
        self.endpoint = Some(endpoint);
        self
    }

    pub(crate) fn canonical_origin(&self) -> Cow<'_, str> {
        self.endpoint
            .map_or(Cow::Borrowed(self.origin), |endpoint| {
                Cow::Owned(endpoint.origin())
            })
    }

    pub(crate) fn operation_path(&self) -> Cow<'_, str> {
        self.endpoint.map_or(Cow::Borrowed(self.path), |endpoint| {
            Cow::Owned(if self.method == "GET" {
                endpoint.models_path()
            } else {
                endpoint.chat_completions_path()
            })
        })
    }

    pub(crate) fn host(&self) -> &str {
        self.endpoint
            .map_or_else(|| self.provider.host(), CustomProviderEndpoint::host)
    }

    pub(crate) fn authority(&self) -> Cow<'_, str> {
        self.endpoint.map_or_else(
            || Cow::Borrowed(self.provider.host()),
            |endpoint| Cow::Owned(endpoint.authority()),
        )
    }

    pub(crate) fn port(&self) -> u16 {
        self.endpoint.map_or(443, CustomProviderEndpoint::port)
    }
}

impl Request {
    pub(crate) fn list_models(provider: ProviderKind) -> Self {
        match provider {
            ProviderKind::Gemini => Self::Gemini(gemini::PreparedRequest::list_models()),
            ProviderKind::OpenAi => Self::OpenAi(openai::PreparedRequest::list_models()),
            ProviderKind::Anthropic => Self::Anthropic(anthropic::PreparedRequest::list_models()),
            ProviderKind::Chat(provider) => {
                Self::Chat(chat::PreparedRequest::list_models(provider))
            }
        }
    }

    pub(crate) fn wire(&self) -> WireRequest<'_> {
        match self {
            Self::Gemini(r) => WireRequest {
                provider: ProviderKind::Gemini,
                method: r.method(),
                origin: r.origin(),
                path: r.path(),
                body: r.body(),
                model: r.exact_model(),
                response_limit: r.response_limit(),
                version_header: None,
                endpoint: None,
            },
            Self::OpenAi(r) => WireRequest {
                provider: ProviderKind::OpenAi,
                method: r.method(),
                origin: r.origin(),
                path: r.path(),
                body: r.body(),
                model: r.exact_model(),
                response_limit: r.response_limit(),
                version_header: None,
                endpoint: None,
            },
            Self::Chat(r) => WireRequest {
                provider: ProviderKind::Chat(r.provider()),
                method: r.method(),
                origin: r.origin(),
                path: r.path(),
                body: r.body(),
                model: r.exact_model(),
                response_limit: r.response_limit(),
                version_header: None,
                endpoint: None,
            },
            Self::Anthropic(r) => WireRequest {
                provider: ProviderKind::Anthropic,
                method: r.method(),
                origin: r.origin(),
                path: r.path(),
                body: r.body(),
                model: r.exact_model(),
                response_limit: r.response_limit(),
                version_header: Some(r.version_header()),
                endpoint: None,
            },
        }
    }

    pub(crate) fn decode(&self, body: &[u8], secret: &[u8]) -> Result<Response, &'static str> {
        match self {
            Self::Gemini(request) => match request
                .decode(body, secret)
                .map_err(gemini::GeminiError::code)?
            {
                gemini::GeminiResponse::Catalog(catalog) => {
                    Ok(Response::Catalog(Catalog::Gemini(catalog)))
                }
                gemini::GeminiResponse::Text(text) => {
                    Ok(Response::Text(GeneratedText::Gemini(text)))
                }
            },
            Self::Anthropic(request) => match request
                .decode(body, secret)
                .map_err(anthropic::AnthropicError::code)?
            {
                anthropic::AnthropicResponse::Catalog(catalog) => {
                    Ok(Response::Catalog(Catalog::Anthropic(catalog)))
                }
                anthropic::AnthropicResponse::Text(text) => {
                    Ok(Response::Text(GeneratedText::Anthropic(text)))
                }
            },
            Self::Chat(request) => match request
                .decode(body, secret)
                .map_err(|error| error.code(request.provider()))?
            {
                chat::ChatCompletionsResponse::Catalog(catalog) => Ok(Response::Catalog(
                    Catalog::Chat(request.provider(), catalog),
                )),
                chat::ChatCompletionsResponse::Text(text) => {
                    Ok(Response::Text(GeneratedText::Chat(text)))
                }
            },
            Self::OpenAi(request) => match request
                .decode(body, secret)
                .map_err(openai::OpenAiError::code)?
            {
                openai::OpenAiResponse::Catalog(catalog) => {
                    Ok(Response::Catalog(Catalog::OpenAi(catalog)))
                }
                openai::OpenAiResponse::Text(text) => {
                    Ok(Response::Text(GeneratedText::OpenAi(text)))
                }
            },
        }
    }
}

pub(crate) enum Response {
    Catalog(Catalog),
    Text(GeneratedText),
}

pub(crate) enum Catalog {
    Gemini(gemini::ModelCatalog),
    OpenAi(openai::ModelCatalog),
    Anthropic(anthropic::ModelCatalog),
    Chat(chat::Provider, chat::ModelCatalog),
}

#[derive(Serialize)]
pub(crate) struct ModelStatus {
    name: String,
    input_token_limit: u32,
    output_token_limit: u32,
}

impl Catalog {
    pub(crate) fn models(&self) -> Vec<ModelStatus> {
        match self {
            Self::Gemini(catalog) => catalog
                .models()
                .iter()
                .map(|model| ModelStatus {
                    name: model.name().to_owned(),
                    input_token_limit: model.input_token_limit(),
                    output_token_limit: model.output_token_limit(),
                })
                .collect(),
            Self::Chat(_, catalog) => catalog
                .models()
                .iter()
                .map(|model| ModelStatus {
                    name: model.id().to_owned(),
                    input_token_limit: model.input_token_limit(),
                    output_token_limit: chat::MAX_OUTPUT_TOKENS,
                })
                .collect(),
            Self::Anthropic(catalog) => catalog
                .models()
                .iter()
                .filter(|model| model.text_compatible())
                .map(|model| ModelStatus {
                    name: model.id().to_owned(),
                    input_token_limit: model.input_token_limit(),
                    output_token_limit: anthropic::MAX_OUTPUT_TOKENS,
                })
                .collect(),
            Self::OpenAi(catalog) => catalog
                .models()
                .iter()
                .filter(|model| model.text_compatible())
                .map(|model| ModelStatus {
                    name: model.id().to_owned(),
                    input_token_limit: 400_000,
                    output_token_limit: 1_024,
                })
                .collect(),
        }
    }

    pub(crate) fn contains(&self, id: &str) -> bool {
        match self {
            Self::Gemini(catalog) => catalog.models().iter().any(|model| model.name() == id),
            Self::Chat(_, catalog) => catalog.models().iter().any(|model| model.id() == id),
            Self::Anthropic(catalog) => catalog
                .models()
                .iter()
                .any(|model| model.text_compatible() && model.id() == id),
            Self::OpenAi(catalog) => catalog
                .models()
                .iter()
                .any(|model| model.text_compatible() && model.id() == id),
        }
    }

    pub(crate) fn truncated(&self) -> bool {
        match self {
            Self::Gemini(catalog) => catalog.truncated(),
            Self::OpenAi(catalog) => catalog.truncated(),
            Self::Anthropic(catalog) => catalog.truncated(),
            Self::Chat(_, catalog) => catalog.truncated(),
        }
    }

    pub(crate) fn prepare(
        &self,
        selected: &str,
        text: &NativeInput,
    ) -> Result<Request, &'static str> {
        match self {
            Self::Gemini(catalog) => {
                let model = catalog
                    .models()
                    .iter()
                    .find(|model| model.name() == selected)
                    .ok_or("gemini_model_unavailable")?;
                gemini::PreparedRequest::generate_text(model, text)
                    .map(Request::Gemini)
                    .map_err(gemini::GeminiError::code)
            }
            Self::OpenAi(catalog) => {
                let model = catalog
                    .models()
                    .iter()
                    .find(|model| model.id() == selected && model.text_compatible())
                    .ok_or("openai_model_unavailable")?;
                let task = match text.trim() {
                    "hardening" => openai::DefensiveTask::Hardening,
                    "monitoring" => openai::DefensiveTask::Monitoring,
                    "incident response" => openai::DefensiveTask::IncidentResponse,
                    cve if cve.starts_with("CVE-") => openai::DefensiveTask::ExplainCve(cve),
                    _ => return Err("openai_invalid_input"),
                };
                openai::PreparedRequest::generate_text(model, task)
                    .map(Request::OpenAi)
                    .map_err(openai::OpenAiError::code)
            }
            Self::Anthropic(catalog) => {
                let model = catalog
                    .models()
                    .iter()
                    .find(|model| model.id() == selected && model.text_compatible())
                    .ok_or("anthropic_model_unavailable")?;
                let task = match text.trim() {
                    "hardening" => anthropic::DefensiveTask::Hardening,
                    "monitoring" => anthropic::DefensiveTask::Monitoring,
                    "incident response" => anthropic::DefensiveTask::IncidentResponse,
                    cve if cve.starts_with("CVE-") => anthropic::DefensiveTask::ExplainCve(cve),
                    _ => return Err("anthropic_invalid_input"),
                };
                anthropic::PreparedRequest::generate_text(model, task)
                    .map(Request::Anthropic)
                    .map_err(anthropic::AnthropicError::code)
            }
            Self::Chat(provider, catalog) => {
                let model = catalog
                    .models()
                    .iter()
                    .find(|model| model.id() == selected && model.provider() == *provider)
                    .ok_or(ProviderKind::Chat(*provider).code("model_unavailable"))?;
                let task = match text.trim() {
                    "hardening" => chat::DefensiveTask::Hardening,
                    "monitoring" => chat::DefensiveTask::Monitoring,
                    "incident response" => chat::DefensiveTask::IncidentResponse,
                    cve if cve.starts_with("CVE-") => chat::DefensiveTask::ExplainCve(cve),
                    _ => return Err(chat::ChatCompletionsError::InvalidInput.code(*provider)),
                };
                chat::PreparedRequest::generate_text(model, task)
                    .map(Request::Chat)
                    .map_err(|error| error.code(*provider))
            }
        }
    }
}

#[derive(Serialize)]
#[serde(untagged)]
pub(crate) enum GeneratedText {
    Gemini(gemini::GeneratedText),
    OpenAi(openai::GeneratedText),
    Anthropic(anthropic::GeneratedText),
    Chat(chat::GeneratedText),
}
