//! [INPUT]: Uses the Ollama provider slot, cancellation handles, and synthetic model replies.
//! [OUTPUT]: Verifies default-off settings, cancellation, rate limits, and exact output validation.
//! [POS]: Exercises provider policy without connecting to a daemon.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use super::{generation::decode_reply, *};

#[test]
fn settings_are_off_until_explicit_configuration() {
    let provider = OllamaProvider::default();
    assert_eq!(provider.snapshot().phase, "off");
    assert_eq!(
        provider.begin(Action::Check, None).err(),
        Some("provider_disabled")
    );
    assert!(provider.0.session.lock().unwrap().is_none());
    let target = OllamaEndpoint::new("::1", 11435).unwrap();
    let configured = provider.configure(true, target).unwrap();
    assert_eq!(
        (configured.phase, configured.host.as_str(), configured.port),
        ("configured", "::1", 11435)
    );
    assert!(provider.0.session.lock().unwrap().is_none());
}

#[test]
fn old_cancellation_cannot_stop_current_generation() {
    let provider = OllamaProvider::default();
    let endpoint = OllamaEndpoint::new("127.0.0.1", 11434).unwrap();
    provider.configure(true, endpoint).unwrap();
    {
        let mut settings = provider.0.settings.lock().unwrap();
        settings.connected = true;
        settings.selected = Some(Model {
            name: "fixture:latest".into(),
            digest: "a".repeat(64),
            size_bytes: 64,
        });
    }
    let work = provider.begin(Action::Generate, None).unwrap();
    assert_eq!(
        provider.begin(Action::Check, None).err(),
        Some("provider_busy")
    );
    provider.cancel("9999");
    assert_eq!(work.checkpoint(), Ok(()));
    provider.cancel(provider.snapshot().request_id.as_deref().unwrap());
    assert_eq!(work.finish(Ok("late result")), Err(CANCELLED));
    assert_eq!(provider.snapshot().phase, "connected");
    let next = provider.begin(Action::Generate, None).unwrap();
    provider.configure(false, endpoint).unwrap();
    assert_eq!(next.finish(Ok("stale result")), Err(CANCELLED));
    assert_eq!(provider.snapshot().phase, "off");
}

#[test]
fn advisory_nonce_cancels_only_its_own_provider_operation() {
    let provider = OllamaProvider::default();
    let endpoint = OllamaEndpoint::new("127.0.0.1", 11434).unwrap();
    provider.configure(true, endpoint).unwrap();
    {
        let mut settings = provider.0.settings.lock().unwrap();
        settings.connected = true;
        settings.selected = Some(Model {
            name: "fixture:latest".into(),
            digest: "a".repeat(64),
            size_bytes: 64,
        });
    }
    let generic = provider.begin(Action::Generate, None).unwrap();
    let old_numeric_id = provider.snapshot().request_id.unwrap();
    let nonce = "c".repeat(32);
    provider.cancel(&nonce);
    assert_eq!(generic.finish(Ok(())), Ok(()));
    let proposal = provider
        .begin_work(Action::Propose, None, Some(nonce.clone()))
        .unwrap();
    assert!(provider.snapshot().request_id.is_none());
    assert_eq!(
        provider.begin(Action::Generate, None).err(),
        Some("provider_busy")
    );
    provider.cancel(&old_numeric_id);
    assert_eq!(proposal.checkpoint(), Ok(()));
    provider.cancel(&nonce);
    assert_eq!(proposal.finish(Ok(())), Err(CANCELLED));
    let next = provider
        .begin_work(Action::Propose, None, Some("d".repeat(32)))
        .unwrap();
    provider.cancel(&nonce);
    assert_eq!(next.checkpoint(), Ok(()));
    provider.configure(false, endpoint).unwrap();
    assert_eq!(next.finish(Ok(())), Err(CANCELLED));
}

#[test]
fn rate_limit_survives_reconfiguration() {
    let provider = OllamaProvider::default();
    let endpoint = OllamaEndpoint::new("127.0.0.1", 11434).unwrap();
    provider.configure(true, endpoint).unwrap();
    for _ in 0..MAX_DISPATCHES {
        let work = provider.begin(Action::Check, None).unwrap();
        assert_eq!(work.admit_dispatch(), Ok(()));
        assert_eq!(work.finish(Ok(())), Ok(()));
    }
    provider
        .configure(true, OllamaEndpoint::new("::1", 11435).unwrap())
        .unwrap();
    let work = provider.begin(Action::Check, None).unwrap();
    assert_eq!(work.admit_dispatch(), Err("rate_limited"));
    assert_eq!(work.finish(Ok(())), Ok(()));
}

#[test]
fn requires_text_completion_and_validates_exact_output_shape() {
    let mut model = json!({
        "capabilities": ["completion"],
        "details": {"format":"gguf"},
        "model_info":{"general.architecture":"llama","llama.context_length":2048}
    });
    let inspect = |model: &Value| check_model_details(model.to_string().as_bytes());
    assert_eq!(inspect(&model), Ok(()));
    model["remote_host"] = json!("https://example.invalid");
    assert_eq!(inspect(&model), Err("incompatible_model"));
    assert_eq!(
        decode_reply(r#"{"text":"Local answer"}"#),
        Ok("Local answer".into())
    );
    assert_eq!(
        decode_reply(r#"{"text":"Local answer","command":"unsupported"}"#),
        Err("invalid_output")
    );
    assert_eq!(decode_reply(r#"{"text":""}"#), Err("invalid_output"));
}
