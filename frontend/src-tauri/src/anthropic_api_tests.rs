//! [INPUT]: Uses the fixed Anthropic adapter and synthetic Models and Messages responses.
//! [OUTPUT]: Covers request shape, catalog admission, response bounds and credential exposure rejection.
//! [POS]: Verifies the Claude protocol contract without network or Keychain access.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use serde_json::{json, Value};

use super::*;

const SECRET: &[u8] = b"synthetic-key";
const CATALOG: &[u8] = br#"{
    "data":[
        {"type":"model","id":"claude-opus-5-5","lifecycle":"active"},
        {"type":"model","id":"claude-haiku-5-5","lifecycle":"active"},
        {"type":"model","id":"claude-haiku-4-5","lifecycle":"active"},
        {"type":"model","id":"claude-haiku-4-5-20251001","lifecycle":"active"}
    ],
    "first_id":"claude-opus-5-5","last_id":"claude-haiku-4-5-20251001","has_more":true
}"#;
const MESSAGE: &[u8] = br#"{
    "type":"message","id":"msg_fixture","role":"assistant","model":"claude-haiku-5-5",
    "stop_reason":"end_turn","stop_sequence":null,"stop_details":null,"container":null,
    "content":[{"type":"text","text":"Review patch guidance.","citations":null}]
}"#;

fn catalog() -> ModelCatalog {
    let AnthropicResponse::Catalog(catalog) = PreparedRequest::list_models()
        .decode(CATALOG, SECRET)
        .unwrap()
    else {
        panic!("expected catalog");
    };
    catalog
}

fn model(id: &str) -> AnthropicModel {
    catalog()
        .models()
        .iter()
        .find(|model| model.id() == id)
        .unwrap()
        .clone()
}

fn generation() -> PreparedRequest {
    PreparedRequest::generate_text(&model(HAIKU_55), DefensiveTask::Hardening).unwrap()
}

fn page(ids: &[String], has_more: bool) -> Vec<u8> {
    let data: Vec<_> = ids
        .iter()
        .map(|id| json!({"type": "model", "id": id, "lifecycle": "active"}))
        .collect();
    serde_json::to_vec(&json!({
        "data": data,
        "first_id": ids.first(),
        "last_id": ids.last(),
        "has_more": has_more,
    }))
    .unwrap()
}

fn decode_json(
    request: &PreparedRequest,
    value: &Value,
) -> Result<AnthropicResponse, AnthropicError> {
    request.decode(&serde_json::to_vec(value).unwrap(), SECRET)
}

#[test]
fn freezes_exact_broker_requests() {
    let request = PreparedRequest::list_models();
    assert_eq!(request.method(), "GET");
    assert_eq!(request.origin(), "https://api.anthropic.com");
    assert_eq!(request.path(), "/v1/models?limit=32");
    assert_eq!(request.exact_model(), None);
    assert_eq!(
        request.version_header(),
        ("anthropic-version", "2026-10-21")
    );
    assert_eq!(AUTH_PREFIX, "x-api-key: ");
    assert_eq!(HOST, "api.anthropic.com");
    assert_eq!(request.response_limit(), 128 * 1024);
    assert!(request.body().is_empty());

    let request = PreparedRequest::generate_text(
        &model(HAIKU_55),
        DefensiveTask::ExplainCve("CVE-2024-12345"),
    )
    .unwrap();
    assert_eq!(request.method(), "POST");
    assert_eq!(request.origin(), "https://api.anthropic.com");
    assert_eq!(request.path(), "/v1/messages");
    assert_eq!(request.exact_model(), Some("claude-haiku-5-5"));
    assert_eq!(
        request.version_header(),
        ("anthropic-version", "2026-10-21")
    );
    assert_eq!(request.response_limit(), 128 * 1024);
    assert_eq!(request.body(), concat!(
        r#"{"model":"claude-haiku-5-5","max_tokens":1024,"system":"Give concise, generic cybersecurity guidance for manual defensive review. Focus on prevention, detection, and remediation. Omit exploit steps, payloads, target details, commands, and credential requests. State important limitations.","#,
        r#""messages":[{"role":"user","content":"Explain the defensive implications of CVE-2024-12345."}],"stream":false,"thinking":{"type":"disabled"},"tools":[],"tool_choice":{"type":"none"}}"#,
    ).as_bytes());
}

#[test]
fn admits_only_supported_models_and_defensive_task_shapes() {
    let catalog = catalog();
    assert!(catalog.truncated());
    assert_eq!(
        catalog
            .models()
            .iter()
            .filter(|model| model.text_compatible())
            .map(AnthropicModel::id)
            .collect::<Vec<_>>(),
        [HAIKU_55, HAIKU_45_ALIAS, HAIKU_45_SNAPSHOT],
    );
    let request = PreparedRequest::list_models();
    let deprecated = String::from_utf8(CATALOG.to_vec()).unwrap().replace(
        r#""id":"claude-haiku-5-5","lifecycle":"active""#,
        r#""id":"claude-haiku-5-5","lifecycle":"deprecated""#,
    );
    let AnthropicResponse::Catalog(deprecated) =
        request.decode(deprecated.as_bytes(), SECRET).unwrap()
    else {
        panic!("expected catalog");
    };
    assert!(!deprecated.models()[1].text_compatible());
    assert!(matches!(
        PreparedRequest::generate_text(&model("claude-opus-5-5"), DefensiveTask::Monitoring),
        Err(AnthropicError::UnsupportedCapability)
    ));
    let model = model(HAIKU_55);
    for task in [
        DefensiveTask::Hardening,
        DefensiveTask::Monitoring,
        DefensiveTask::IncidentResponse,
        DefensiveTask::ExplainCve("CVE-2024-12345678901234567890123"),
    ] {
        assert!(
            PreparedRequest::generate_text(&model, task)
                .unwrap()
                .body()
                .len()
                <= MAX_REQUEST_BYTES
        );
    }
    for id in [
        "CVE-2024-123",
        "CVE-24-12345",
        "cve-2024-1234",
        "CVE-2024-1234\nextra",
        "CVE-2024-１２３４",
        "CVE-2024-123456789012345678901234",
    ] {
        assert!(matches!(
            PreparedRequest::generate_text(&model, DefensiveTask::ExplainCve(id)),
            Err(AnthropicError::InvalidInput)
        ));
    }
}

#[test]
fn bounds_discovery_and_rejects_invalid_entries_and_cursors() {
    let request = PreparedRequest::list_models();
    let mut ids: Vec<_> = (0..MAX_MODELS)
        .map(|index| format!("claude-fixture-{index}"))
        .collect();
    let AnthropicResponse::Catalog(catalog) = request.decode(&page(&ids, false), SECRET).unwrap()
    else {
        panic!("expected catalog");
    };
    assert_eq!(catalog.models().len(), MAX_MODELS);
    assert!(!catalog.truncated());
    ids.push("claude-fixture-extra".to_owned());
    assert!(matches!(
        request.decode(&page(&ids, false), SECRET),
        Err(AnthropicError::TooLarge)
    ));
    let AnthropicResponse::Catalog(empty) = request.decode(&page(&[], false), SECRET).unwrap()
    else {
        panic!("expected empty catalog");
    };
    assert!(empty.models().is_empty());
    assert!(!empty.truncated());
    assert!(matches!(
        request.decode(&page(&[], true), SECRET),
        Err(AnthropicError::InvalidResponse)
    ));
    for id in [
        "",
        "../claude",
        "claude%2Fother",
        "claude/\u{202e}bad",
        "bad..id",
        "claude?limit=9",
    ] {
        assert!(matches!(
            request.decode(&page(&[id.to_owned()], false), SECRET),
            Err(AnthropicError::InvalidResponse)
        ));
    }
    assert!(matches!(
        request.decode(
            &page(&[HAIKU_55.to_owned(), HAIKU_55.to_owned()], false),
            SECRET
        ),
        Err(AnthropicError::InvalidResponse)
    ));
    let mut catalog: Value = serde_json::from_slice(CATALOG).unwrap();
    catalog["last_id"] = json!("unmatched-cursor");
    assert!(matches!(
        decode_json(&request, &catalog),
        Err(AnthropicError::InvalidResponse)
    ));
    assert!(matches!(
        request.decode(br#"{"data":[],"has_more":false,"first_id":null}"#, SECRET),
        Err(AnthropicError::InvalidResponse)
    ));
    assert!(matches!(
        request.decode(br#"[[],false,null,null]"#, SECRET),
        Err(AnthropicError::InvalidResponse)
    ));
}

#[test]
fn projects_completed_text_exact_model_and_reported_usage() {
    let request = generation();
    let AnthropicResponse::Text(text) = request.decode(MESSAGE, SECRET).unwrap() else {
        panic!("expected text");
    };
    assert_eq!(text.text, "Review patch guidance.");
    assert_eq!(text.usage, None);

    let mut message: Value = serde_json::from_slice(MESSAGE).unwrap();
    message["model"] = json!(HAIKU_45_SNAPSHOT);
    message["content"] = json!([
        {"type": "text", "text": "Review "},
        {"type": "text", "text": "patch guidance.", "citations": []}
    ]);
    message["usage"] = json!({
        "input_tokens": 24, "output_tokens": 8, "output_tokens_details": {"thinking_tokens": 0}
    });
    assert!(matches!(
        decode_json(&request, &message),
        Err(AnthropicError::InvalidResponse)
    ));
    let alias =
        PreparedRequest::generate_text(&model(HAIKU_45_ALIAS), DefensiveTask::Hardening).unwrap();
    let AnthropicResponse::Text(text) = decode_json(&alias, &message).unwrap() else {
        panic!("expected text");
    };
    assert_eq!(text.text, "Review patch guidance.");
    assert_eq!(
        text.usage,
        Some(TokenUsage {
            input_tokens: Some(24),
            output_tokens: Some(8),
            reasoning_tokens: Some(0),
        })
    );
    message["usage"] = json!({"output_tokens": 8});
    let AnthropicResponse::Text(text) = decode_json(&alias, &message).unwrap() else {
        panic!("expected text");
    };
    assert_eq!(
        text.usage,
        Some(TokenUsage {
            input_tokens: None,
            output_tokens: Some(8),
            reasoning_tokens: None,
        })
    );
}

#[test]
fn rejects_incomplete_non_text_and_malformed_messages() {
    let request = generation();
    let mut message: Value = serde_json::from_slice(MESSAGE).unwrap();
    for reason in [
        "max_tokens",
        "stop_sequence",
        "pause_turn",
        "model_context_window_exceeded",
    ] {
        message["stop_reason"] = json!(reason);
        assert!(matches!(
            decode_json(&request, &message),
            Err(AnthropicError::Incomplete)
        ));
    }
    message["stop_reason"] = json!("refusal");
    assert!(matches!(
        decode_json(&request, &message),
        Err(AnthropicError::Refused)
    ));
    message["stop_reason"] = json!("tool_use");
    assert!(matches!(
        decode_json(&request, &message),
        Err(AnthropicError::InvalidResponse)
    ));
    message["stop_reason"] = json!("end_turn");
    for content in [
        json!([{"type": "thinking", "thinking": "hidden"}]),
        json!([{"type": "tool_use", "id": "tool_fixture", "name": "fixture", "input": {}}]),
        json!([{"type": "text", "text": "patch", "citations": [{"type": "page_location"}]}]),
        json!([{"type": "text", "text": "patch\u{202e}"}]),
        json!([{"type": "text", "text": "patch\u{0000}"}]),
    ] {
        message["content"] = content;
        assert!(matches!(
            decode_json(&request, &message),
            Err(AnthropicError::InvalidResponse)
        ));
    }
    message["content"] = json!([{"type": "text", "text": " \t\n"}]);
    assert!(matches!(
        decode_json(&request, &message),
        Err(AnthropicError::Incomplete)
    ));
    assert!(matches!(
        request.decode(b"{", SECRET),
        Err(AnthropicError::InvalidResponse)
    ));
}

#[test]
fn enforces_body_text_part_and_usage_budgets() {
    let request = generation();
    let mut body = MESSAGE.to_vec();
    body.resize(request.response_limit(), b' ');
    assert!(matches!(
        request.decode(&body, SECRET),
        Ok(AnthropicResponse::Text(_))
    ));
    body.push(b' ');
    assert!(matches!(
        request.decode(&body, SECRET),
        Err(AnthropicError::TooLarge)
    ));

    let mut message: Value = serde_json::from_slice(MESSAGE).unwrap();
    message["content"] = json!(vec![
        json!({"type": "text", "text": "x"});
        MAX_TEXT_PARTS + 1
    ]);
    assert!(matches!(
        decode_json(&request, &message),
        Err(AnthropicError::TooLarge)
    ));
    message["content"] = json!([{"type": "text", "text": "é".repeat(MAX_TEXT_BYTES / 2)}]);
    assert!(matches!(
        decode_json(&request, &message),
        Ok(AnthropicResponse::Text(_))
    ));
    message["content"] = json!([{"type": "text", "text": "é".repeat(MAX_TEXT_BYTES / 2 + 1)}]);
    assert!(matches!(
        decode_json(&request, &message),
        Err(AnthropicError::TooLarge)
    ));

    let mut message: Value = serde_json::from_slice(MESSAGE).unwrap();
    for usage in [
        json!({"input_tokens": -1}),
        json!({"input_tokens": 1.5}),
        json!([1, 2, null]),
        json!({"output_tokens": MAX_OUTPUT_TOKENS + 1}),
        json!({"output_tokens": 1, "output_tokens_details": {"thinking_tokens": 2}}),
    ] {
        message["usage"] = usage;
        assert!(matches!(
            decode_json(&request, &message),
            Err(AnthropicError::InvalidResponse)
        ));
    }
}

#[test]
fn rejects_raw_escaped_and_split_credential_echoes() {
    let request = generation();
    let message = std::str::from_utf8(MESSAGE).unwrap();
    for echo in ["synthetic-key", r"synthetic\u002dkey"] {
        assert!(matches!(
            request.decode(
                message.replace("Review patch guidance.", echo).as_bytes(),
                SECRET
            ),
            Err(AnthropicError::SecretReflected)
        ));
    }
    assert!(matches!(
        request.decode(
            message
                .replace(
                    r#"{"type":"text","text":"Review patch guidance.","citations":null}"#,
                    r#"{"type":"text","text":"synthetic-"},{"type":"text","text":"key"}"#,
                )
                .as_bytes(),
            SECRET
        ),
        Err(AnthropicError::SecretReflected)
    ));
    let catalog = std::str::from_utf8(CATALOG)
        .unwrap()
        .replace("claude-opus-5-5", r"synthetic\u002dkey");
    assert!(matches!(
        PreparedRequest::list_models().decode(catalog.as_bytes(), SECRET),
        Err(AnthropicError::SecretReflected)
    ));
}
