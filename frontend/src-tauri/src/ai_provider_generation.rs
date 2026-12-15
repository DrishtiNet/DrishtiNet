//! [INPUT]: Uses the exact admitted model, owned daemon and a native-defined Chat schema.
//! [OUTPUT]: Runs guarded local inference with model checks before and after the response.
//! [POS]: Shares bounded Ollama transport between generic text and advisory operations.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use super::*;
use crate::ollama_http::{stream_chat_guarded, OllamaChatPayload};

impl Work {
    pub(super) fn generate(&self, prompt: &str) -> Result<OllamaGeneration, Failure> {
        self.chat(
            Instant::now() + GENERATION_TIMEOUT,
            |name| {
                OllamaChatPayload::new(
                name,
                "Answer the user's question in plain text. Return only the requested JSON object.",
                prompt,
                &json!({
                    "type":"object", "properties":{"text":{"type":"string"}},
                    "required":["text"], "additionalProperties":false
                }),
            )
            },
            || Ok(()),
        )
        .and_then(|mut reply| {
            reply.text = decode_reply(&reply.text)?;
            Ok(reply)
        })
    }

    pub(super) fn advisory_chat(
        &self,
        prompt: &str,
        system: &str,
        schema: &Value,
        deadline: Instant,
        current: impl Fn() -> Result<(), Failure>,
    ) -> Result<OllamaGeneration, Failure> {
        self.chat(
            deadline,
            |name| OllamaChatPayload::advisory(name, system, prompt, schema),
            current,
        )
    }

    fn chat(
        &self,
        deadline: Instant,
        payload: impl FnOnce(&str) -> Result<OllamaChatPayload, OllamaProbeError>,
        current: impl Fn() -> Result<(), Failure>,
    ) -> Result<OllamaGeneration, Failure> {
        let model = self.model.as_ref().ok_or(MODEL_MISSING)?;
        current()?;
        self.checkpoint()?;
        let used = self.verify_model(model, deadline)?;
        let chat_budget = MAX_CATALOG_BYTES
            .checked_sub(used + METADATA_RESERVE)
            .ok_or("response_too_large")?;
        let payload = payload(&model.name).map_err(probe_failure)?;
        current()?;
        let output = stream_chat_guarded(
            self.endpoint,
            &payload,
            deadline,
            chat_budget,
            self.cancelled(),
            |stream| current().is_ok() && self.authorize(stream, deadline),
            |bytes| self.active.bytes.store(bytes, Ordering::Release),
        )
        .map_err(probe_failure)?;
        current()?;
        let received = self.active.bytes.load(Ordering::Acquire);
        let tags = self.fetch_tags(deadline, MAX_CATALOG_BYTES - used - received)?;
        let fresh =
            verify_selected_model(&tags, &model.name, &model.digest).map_err(catalog_failure)?;
        if model.size_bytes != fresh.declared_size_bytes {
            return Err(MODEL_CHANGED);
        }
        current()?;
        self.checkpoint()?;
        Ok(OllamaGeneration {
            text: output,
            model: model.name.clone(),
            digest: model.digest.clone(),
        })
    }
}

pub(super) fn decode_reply(reply: &str) -> Result<String, Failure> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Reply {
        text: String,
    }
    let parsed: Reply = serde_json::from_str(reply).map_err(|_| "invalid_output")?;
    if parsed.text.len() > MAX_TEXT_BYTES || parsed.text.trim().is_empty() {
        return Err("invalid_output");
    }
    Ok(parsed.text)
}
