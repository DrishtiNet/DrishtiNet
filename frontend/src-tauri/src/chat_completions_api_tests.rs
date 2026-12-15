//! [INPUT]: Uses the hosted Chat Completions adapter and synthetic Groq and NVIDIA NIM JSON.
//! [OUTPUT]: Covers immutable requests, model admission, completion, usage, limits, and credential echo rejection.
//! [POS]: Exercises the provider contracts without network or Keychain access.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use serde_json::{json, Value};

use super::*;

const SECRET: &[u8] = b"synthetic-key";
const GROQ_CATALOG: &[u8] = br#"{
    "object":"list", "data":[
        {"object":"model","id":"openai/gpt-oss-20b","active":true,"created":0,"owned_by":"OpenAI"},
        {"object":"model","id":"openai/gpt-oss-120b","active":false},
        {"object":"model","id":"openai/gpt-oss-safeguard-20b","active":true},
        {"object":"model","id":"whisper-large-v3-turbo","active":true},
        {"object":"model","id":"nvidia/nemotron-3.5-lightning-30b-a3b","active":true}
    ]
}"#;
const NVIDIA_CATALOG: &[u8] = br#"{
    "object":"list", "data":[
        {"object":"model","id":"nvidia/nemotron-3.5-lightning-30b-a3b","created":0,"owned_by":"nvidia"},
        {"object":"model","id":"nvidia/nv-embedqa-e5-v5","created":0,"owned_by":"nvidia"},
        {"object":"model","id":"nvidia/nemotron-3.5-super-vl-120b-a12b"},
        {"object":"model","id":"meta/llama-3.1-8b-instruct"},
        {"object":"model","id":"openai/gpt-oss-20b"}
    ]
}"#;
const GROQ_COMPLETION: &str = r#"{
    "object":"chat.completion", "id":"chatcmpl-groq-fixture", "created":0,
    "model":"openai/gpt-oss-20b",
    "choices":[{"index":0,"finish_reason":"stop","logprobs":null,
        "message":{"role":"assistant","content":"Review patch guidance.","tool_calls":null}}],
    "usage":{"prompt_tokens":19,"completion_tokens":12,"total_tokens":31,"queue_time":0.01,
        "completion_tokens_details":{"reasoning_tokens":4},"prompt_tokens_details":{"cached_tokens":0}},
    "x_groq":{"id":"fixture"}
}"#;
const NVIDIA_COMPLETION: &str = r#"{
    "object":"chat.completion", "id":"id-nvidia-fixture", "created":0,
    "model":"nvidia/nemotron-3.5-lightning-30b-a3b",
    "choices":[{"index":0,"finish_reason":"stop",
        "message":{"role":"assistant","content":"Review patch guidance.","tool_calls":[],"reasoning_content":null}}],
    "usage":{"prompt_tokens":19,"completion_tokens":12,"total_tokens":31}
}"#;

fn list(provider: Provider, body: &[u8]) -> ModelCatalog {
    let ChatCompletionsResponse::Catalog(catalog) = PreparedRequest::list_models(provider)
        .decode(body, SECRET)
        .unwrap()
    else {
        panic!("expected catalog");
    };
    catalog
}

fn fixtures(provider: Provider) -> (&'static [u8], &'static str) {
    match provider {
        Provider::Groq => (GROQ_CATALOG, GROQ_COMPLETION),
        Provider::NvidiaNim => (NVIDIA_CATALOG, NVIDIA_COMPLETION),
        Provider::Custom => (GROQ_CATALOG, GROQ_COMPLETION),
    }
}

fn generation(provider: Provider, task: DefensiveTask<'_>) -> PreparedRequest {
    let (catalog, _) = fixtures(provider);
    PreparedRequest::generate_text(&list(provider, catalog).models()[0], task).unwrap()
}

#[test]
fn freezes_provider_routes_authentication_and_text_requests() {
    use Provider::{Groq, NvidiaNim};

    for (provider, id, host, origin, prefix) in [
        (
            Groq,
            "groq",
            "api.groq.com",
            "https://api.groq.com",
            "/openai/v1",
        ),
        (
            NvidiaNim,
            "nvidia",
            "integrate.api.nvidia.com",
            "https://integrate.api.nvidia.com",
            "/v1",
        ),
    ] {
        assert_eq!(provider.id(), id);
        assert_eq!(provider.host(), host);
        assert_eq!(provider.auth_prefix(), "Authorization: Bearer ");

        let catalog = PreparedRequest::list_models(provider);
        assert_eq!(catalog.provider(), provider);
        assert_eq!(catalog.method(), "GET");
        assert_eq!(catalog.origin(), origin);
        assert_eq!(catalog.path(), format!("{prefix}/models"));
        assert_eq!(catalog.exact_model(), None);
        assert!(catalog.body().is_empty());
        assert_eq!(catalog.response_limit(), 128 * 1024);

        let request = generation(provider, DefensiveTask::ExplainCve("CVE-2024-12345"));
        assert_eq!(request.provider(), provider);
        assert_eq!(request.method(), "POST");
        assert_eq!(request.origin(), origin);
        assert_eq!(request.path(), format!("{prefix}/chat/completions"));
        let payload: Value = serde_json::from_slice(request.body()).unwrap();
        let mut expected = json!({
            "model": request.exact_model().unwrap(),
            "messages": [
                {"role":"system","content":SYSTEM},
                {"role":"user","content":"Explain the defensive implications of CVE-2024-12345."}
            ],
            "stream": false
        });
        match provider {
            Groq => {
                expected["max_completion_tokens"] = json!(1024);
                expected["tool_choice"] = json!("none");
                expected["include_reasoning"] = json!(false);
                expected["reasoning_effort"] = json!("low");
            }
            Provider::Custom => unreachable!(),
            NvidiaNim => {
                expected["max_tokens"] = json!(1024);
                expected["chat_template_kwargs"] = json!({"enable_thinking":false});
            }
        }
        assert_eq!(payload, expected);
    }
}

#[test]
fn intersects_each_allowlist_with_the_account_catalog() {
    use Provider::{Groq, NvidiaNim};

    for (provider, body, visible, second) in [
        (
            Groq,
            GROQ_CATALOG,
            "openai/gpt-oss-20b",
            "openai/gpt-oss-120b",
        ),
        (
            NvidiaNim,
            NVIDIA_CATALOG,
            "nvidia/nemotron-3.5-lightning-30b-a3b",
            "nvidia/nemotron-3-ultra-550b-a55b",
        ),
    ] {
        let catalog = list(provider, body);
        assert!(!catalog.truncated());
        let [model] = catalog.models() else {
            panic!("expected one admitted model");
        };
        assert_eq!(model.id(), visible);
        assert_eq!(model.provider(), provider);
        assert!(model.input_token_limit() > MAX_OUTPUT_TOKENS);

        let body = json!({"object":"list","data":[{"object":"model","id":second,"active":true}]});
        assert_eq!(
            list(provider, body.to_string().as_bytes()).models()[0].id(),
            second
        );
    }
}

#[test]
fn rejects_malformed_duplicate_and_oversized_catalogs() {
    use ChatCompletionsError::{InvalidResponse, TooLarge};

    let request = PreparedRequest::list_models(Provider::NvidiaNim);
    for body in [
        r#"["list", []]"#,
        r#"{"object":"list","data":[["model","nvidia/test"]]}"#,
        r#"{"object":"list","data":[{"object":"model","id":"a/../b"}]}"#,
        r#"{"object":"list","data":[{"object":"model","id":"a","active":"yes"}]}"#,
        r#"{"object":"list","has_more":true,"data":[]}"#,
        r#"{"object":"list","data":[{"object":"model","id":"a"},{"object":"model","id":"a"}]}"#,
    ] {
        assert_eq!(
            request.decode(body.as_bytes(), SECRET).err(),
            Some(InvalidResponse)
        );
    }
    let data: Vec<_> = (0..=MAX_MODELS)
        .map(|index| json!({"object":"model","id":format!("fixture/model-{index}")}))
        .collect();
    let body = json!({"object":"list","data":data}).to_string();
    assert_eq!(
        request.decode(body.as_bytes(), SECRET).err(),
        Some(TooLarge)
    );
    assert_eq!(
        request
            .decode(&vec![b' '; MAX_RESPONSE_BYTES + 1], SECRET)
            .err(),
        Some(TooLarge)
    );
}

#[test]
fn renders_defined_topics_and_rejects_invalid_cve_input() {
    use ChatCompletionsError::InvalidInput;

    let catalog = list(Provider::Groq, GROQ_CATALOG);
    let model = &catalog.models()[0];
    for (task, expected) in [
        (
            DefensiveTask::Hardening,
            "Outline general security hardening priorities.",
        ),
        (
            DefensiveTask::Monitoring,
            "Outline general security monitoring priorities.",
        ),
        (
            DefensiveTask::IncidentResponse,
            "Outline general incident response priorities.",
        ),
    ] {
        let request = PreparedRequest::generate_text(model, task).unwrap();
        let payload: Value = serde_json::from_slice(request.body()).unwrap();
        assert_eq!(payload["messages"][1]["content"], expected);
    }
    for id in [
        "cve-2024-1234",
        "CVE-24-1234",
        "CVE-2024-123",
        "CVE-2024-1234\nextra",
        "CVE-2024-123456789012345678901234567890",
        "CVE-２０２４-1234",
    ] {
        assert_eq!(
            PreparedRequest::generate_text(model, DefensiveTask::ExplainCve(id)).err(),
            Some(InvalidInput),
        );
    }
}

#[test]
fn projects_final_text_and_optional_provider_token_counts() {
    for (provider, reasoning_tokens) in [(Provider::Groq, Some(4)), (Provider::NvidiaNim, None)] {
        let request = generation(provider, DefensiveTask::Hardening);
        let (_, fixture) = fixtures(provider);
        let ChatCompletionsResponse::Text(result) =
            request.decode(fixture.as_bytes(), SECRET).unwrap()
        else {
            panic!("expected text");
        };
        assert_eq!(result.text, "Review patch guidance.");
        assert_eq!(
            result.usage,
            Some(TokenUsage {
                input_tokens: 19,
                output_tokens: 12,
                reasoning_tokens,
                total_tokens: 31,
            })
        );

        let mut result: Value = serde_json::from_str(fixture).unwrap();
        result.as_object_mut().unwrap().remove("usage");
        let ChatCompletionsResponse::Text(result) = request
            .decode(result.to_string().as_bytes(), SECRET)
            .unwrap()
        else {
            panic!("expected text");
        };
        assert!(result.usage.is_none());
    }
}

#[test]
fn rejects_incomplete_or_unsupported_completions() {
    use ChatCompletionsError::{Incomplete, InvalidResponse, Refused, TooLarge};

    for provider in [Provider::Groq, Provider::NvidiaNim] {
        let request = generation(provider, DefensiveTask::Monitoring);
        let (_, fixture) = fixtures(provider);
        let fixture: Value = serde_json::from_str(fixture).unwrap();
        for (reason, expected) in [
            (json!("length"), Incomplete),
            (Value::Null, Incomplete),
            (json!("content_filter"), Refused),
            (json!("tool_calls"), InvalidResponse),
            (json!("unknown"), InvalidResponse),
        ] {
            let mut body = fixture.clone();
            body["choices"][0]["finish_reason"] = reason;
            assert_eq!(
                request.decode(body.to_string().as_bytes(), SECRET).err(),
                Some(expected)
            );
        }
        for (field, value, expected) in [
            ("role", json!("user"), InvalidResponse),
            ("tool_calls", json!([{"type":"function"}]), InvalidResponse),
            ("executed_tools", json!([{}]), InvalidResponse),
            ("function_call", json!({}), InvalidResponse),
            ("audio", json!({}), InvalidResponse),
            ("refusal", json!("Declined."), Refused),
            ("reasoning", json!("internal reasoning"), InvalidResponse),
            (
                "reasoning_content",
                json!("internal reasoning"),
                InvalidResponse,
            ),
            (
                "content",
                json!([{ "type":"text", "text":"Review patch guidance." }]),
                InvalidResponse,
            ),
            ("content", json!("<think>private</think>"), InvalidResponse),
            (
                "content",
                json!("Review\u{202e} priority."),
                InvalidResponse,
            ),
            ("content", json!(" \t\n"), Incomplete),
            ("content", json!("x".repeat(MAX_TEXT_BYTES + 1)), TooLarge),
        ] {
            let mut body = fixture.clone();
            body["choices"][0]["message"][field] = value;
            assert_eq!(
                request.decode(body.to_string().as_bytes(), SECRET).err(),
                Some(expected)
            );
        }
        let mut body = fixture.clone();
        body["model"] = json!(provider.allowed_models()[1]);
        assert_eq!(
            request.decode(body.to_string().as_bytes(), SECRET).err(),
            Some(InvalidResponse)
        );
        let mut body = fixture;
        body["choices"] = json!([body["choices"][0].clone(), body["choices"][0].clone()]);
        assert_eq!(
            request.decode(body.to_string().as_bytes(), SECRET).err(),
            Some(InvalidResponse)
        );
    }
}

#[test]
fn rejects_malformed_or_inconsistent_usage() {
    let request = generation(Provider::Groq, DefensiveTask::Monitoring);
    let fixture: Value = serde_json::from_str(GROQ_COMPLETION).unwrap();
    for usage in [
        json!({}),
        json!([]),
        json!("unknown"),
        json!({"prompt_tokens":19,"completion_tokens":12}),
        json!({"prompt_tokens":19,"completion_tokens":12,"total_tokens":30}),
        json!({"prompt_tokens":19,"completion_tokens":1025,"total_tokens":1044}),
        json!({"prompt_tokens":-1,"completion_tokens":12,"total_tokens":11}),
        json!({"prompt_tokens":19,"completion_tokens":1.5,"total_tokens":20}),
        json!({"prompt_tokens":u32::MAX,"completion_tokens":12,"total_tokens":11}),
        json!({"prompt_tokens":19,"completion_tokens":12,"total_tokens":31,
            "completion_tokens_details":{"reasoning_tokens":13}}),
        json!({"prompt_tokens":19,"completion_tokens":12,"total_tokens":31,
            "prompt_tokens_details":{"cached_tokens":20}}),
        json!({"prompt_tokens":19,"completion_tokens":12,"total_tokens":31,"queue_time":-1}),
    ] {
        let mut body = fixture.clone();
        body["usage"] = usage;
        assert_eq!(
            request.decode(body.to_string().as_bytes(), SECRET).err(),
            Some(ChatCompletionsError::InvalidResponse),
        );
    }
}

#[test]
fn rejects_raw_and_escaped_credentials_before_projecting_results() {
    use ChatCompletionsError::SecretReflected;

    for provider in [Provider::Groq, Provider::NvidiaNim] {
        let request = generation(provider, DefensiveTask::Hardening);
        let (_, fixture) = fixtures(provider);
        for replacement in ["synthetic-key", r#"\u0073ynthetic-key"#] {
            let body = fixture.replace("Review patch guidance.", replacement);
            assert_eq!(
                request.decode(body.as_bytes(), SECRET).err(),
                Some(SecretReflected)
            );
        }
        let catalog = PreparedRequest::list_models(provider);
        let body =
            br#"{"object":"list","data":[],"metadata":"synth\u0065tic-key","metadata":"fixture"}"#;
        assert_eq!(catalog.decode(body, SECRET).err(), Some(SecretReflected));
    }
    assert_eq!(
        SecretReflected.code(Provider::Groq),
        "groq_secret_reflected"
    );
    assert_eq!(
        SecretReflected.code(Provider::NvidiaNim),
        "nvidia_secret_reflected"
    );
}

#[test]
fn custom_uses_the_selected_account_model_and_bounded_standard_payload() {
    let model_id = "fixture/custom-text";
    let body = json!({"object":"list","data":[{"object":"model","id":model_id}]});
    let catalog = list(Provider::Custom, body.to_string().as_bytes());
    let request =
        PreparedRequest::generate_text(&catalog.models()[0], DefensiveTask::Monitoring).unwrap();
    assert_eq!(request.exact_model(), Some(model_id));
    let payload: Value = serde_json::from_slice(request.body()).unwrap();
    assert_eq!(payload["max_tokens"], MAX_OUTPUT_TOKENS);
    assert_eq!(payload["stream"], false);
    assert!(payload.get("tools").is_none());
    let mut fixture: Value = serde_json::from_str(NVIDIA_COMPLETION).unwrap();
    fixture["model"] = json!(model_id);
    assert!(matches!(
        request.decode(fixture.to_string().as_bytes(), SECRET),
        Ok(ChatCompletionsResponse::Text(_))
    ));
}
