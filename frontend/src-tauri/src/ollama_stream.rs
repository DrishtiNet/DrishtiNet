//! [INPUT]: The selected model identifier, decoded NDJSON response bytes, and Serde's JSON decoder.
//! [OUTPUT]: Exposes the decoded byte cap and yields bounded assistant text or a fixed OllamaStreamError.
//! [POS]: Validates transport-decoded chat frames before the adapter checks the digest and advisory schema.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use serde::Deserialize;

pub(crate) const MAX_RESPONSE_BYTES: usize = 128 * 1024;
const MAX_LINE_BYTES: usize = 64 * 1024;
pub(super) const MAX_CONTENT_BYTES: usize = 16 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OllamaStreamError {
    ResponseTooLarge,
    LineTooLong,
    ContentTooLarge,
    ModelMismatch,
    InvalidFrame,
    InvalidTermination,
    FrameAfterDone,
    Incomplete,
}

pub struct OllamaStream {
    expected_model: String,
    response_bytes: usize,
    line: Vec<u8>,
    content: String,
    content_limit: usize,
    done: bool,
    failure: Option<OllamaStreamError>,
}

#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum ChatFrame {
    Chat {
        done: bool,
        #[serde(default)]
        done_reason: String,
        #[serde(default)]
        message: ChatMessage,
        model: String,
        #[serde(default, rename = "created_at")]
        _created_at: String,
        #[serde(default, rename = "total_duration")]
        _total_duration: u64,
        #[serde(default, rename = "load_duration")]
        _load_duration: u64,
        #[serde(default, rename = "prompt_eval_count")]
        _prompt_eval_count: u64,
        #[serde(default, rename = "prompt_eval_cached_count")]
        _prompt_eval_cached_count: u64,
        #[serde(default, rename = "prompt_eval_duration")]
        _prompt_eval_duration: u64,
        #[serde(default, rename = "eval_count")]
        _eval_count: u64,
        #[serde(default, rename = "eval_duration")]
        _eval_duration: u64,
    },
}

#[derive(Default, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum ChatMessage {
    #[default]
    #[serde(skip_deserializing)]
    Absent,
    Text {
        role: AssistantRole,
        content: String,
    },
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum AssistantRole {
    Assistant,
}

impl OllamaStream {
    #[cfg(test)]
    pub fn new(expected_model: &str) -> Self {
        Self::with_content_limit(expected_model, MAX_CONTENT_BYTES)
    }

    pub(super) fn with_content_limit(expected_model: &str, limit: usize) -> Self {
        Self {
            expected_model: expected_model.to_owned(),
            response_bytes: 0,
            line: Vec::new(),
            content: String::new(),
            content_limit: limit.min(MAX_CONTENT_BYTES),
            done: false,
            failure: None,
        }
    }

    pub fn push(&mut self, bytes: &[u8]) -> Result<(), OllamaStreamError> {
        if let Some(error) = self.failure {
            return Err(error);
        }

        if let Err(error) = self.push_bytes(bytes) {
            self.line.clear();
            self.content.clear();
            self.failure = Some(error);
            return Err(error);
        }
        Ok(())
    }

    pub fn finish(mut self) -> Result<String, OllamaStreamError> {
        if let Some(error) = self.failure {
            return Err(error);
        }
        if !self.line.is_empty() {
            self.done = parse_line(
                &self.line,
                &self.expected_model,
                &mut self.content,
                self.content_limit,
            )?;
        }
        if !self.done {
            return Err(OllamaStreamError::Incomplete);
        }
        Ok(self.content)
    }

    fn push_bytes(&mut self, bytes: &[u8]) -> Result<(), OllamaStreamError> {
        if bytes.len() > MAX_RESPONSE_BYTES - self.response_bytes {
            return Err(OllamaStreamError::ResponseTooLarge);
        }
        self.response_bytes += bytes.len();

        for fragment in bytes.split_inclusive(|byte| *byte == b'\n') {
            if self.done {
                return Err(OllamaStreamError::FrameAfterDone);
            }
            let complete_line = fragment.strip_suffix(b"\n");
            let line_bytes = complete_line.unwrap_or(fragment);
            if line_bytes.len() > MAX_LINE_BYTES - self.line.len() {
                return Err(OllamaStreamError::LineTooLong);
            }
            self.line.extend_from_slice(line_bytes);
            if complete_line.is_some() {
                self.done = parse_line(
                    &self.line,
                    &self.expected_model,
                    &mut self.content,
                    self.content_limit,
                )?;
                self.line.clear();
            }
        }
        Ok(())
    }
}

fn parse_line(
    line: &[u8],
    expected_model: &str,
    content: &mut String,
    content_limit: usize,
) -> Result<bool, OllamaStreamError> {
    let line = std::str::from_utf8(line).map_err(|_| OllamaStreamError::InvalidFrame)?;
    let ChatFrame::Chat {
        done,
        done_reason,
        message,
        model,
        ..
    } = serde_json::from_str(line).map_err(|_| OllamaStreamError::InvalidFrame)?;

    if model != expected_model {
        return Err(OllamaStreamError::ModelMismatch);
    }

    match (done, done_reason.as_str()) {
        (false, "") | (true, "stop") => {}
        (true, "length") => return Err(OllamaStreamError::Incomplete),
        _ => return Err(OllamaStreamError::InvalidTermination),
    }

    match message {
        ChatMessage::Text {
            role: AssistantRole::Assistant,
            content: delta,
        } => {
            if delta.len() > content_limit - content.len() {
                return Err(OllamaStreamError::ContentTooLarge);
            }
            content.push_str(&delta);
        }
        ChatMessage::Absent if !done => return Err(OllamaStreamError::InvalidFrame),
        ChatMessage::Absent => {}
    }
    Ok(done)
}

#[cfg(test)]
mod tests {
    use super::*;

    const STOP: &[u8] = br#"{"model":"fixture:local","done":true,"done_reason":"stop"}"#;

    #[test]
    fn advisory_checks_accumulated_utf8_content_before_the_terminal_frame() {
        let cap = crate::ollama_http::MAX_ADVISORY_CONTENT_BYTES;
        let frame = |content: String| {
            format!(
                "{}\n",
                serde_json::json!({
                    "model": "fixture:local", "done": false,
                    "message": {"role": "assistant", "content": content}
                })
            )
        };
        let first = frame("é".repeat(cap / 2));
        let extra = frame("x".into());
        let mut exact = OllamaStream::with_content_limit("fixture:local", cap);
        exact.push(first.as_bytes()).unwrap();
        exact.push(STOP).unwrap();
        assert_eq!(exact.finish().unwrap().len(), cap);
        let mut advisory = OllamaStream::with_content_limit("fixture:local", cap);
        advisory.push(first.as_bytes()).unwrap();
        assert_eq!(
            advisory.push(extra.as_bytes()),
            Err(OllamaStreamError::ContentTooLarge)
        );
        let mut generic = OllamaStream::new("fixture:local");
        generic.push(first.as_bytes()).unwrap();
        generic.push(extra.as_bytes()).unwrap();
        generic.push(STOP).unwrap();
        assert_eq!(generic.finish().unwrap().len(), cap + 1);
    }

    #[test]
    fn joins_fragmented_utf8_and_accepts_terminal_frame_at_eof() {
        let mut parser = OllamaStream::new("fixture:local");
        let frame = "{\"model\":\"fixture:local\",\"message\":{\"role\":\"assistant\",\"content\":\"café\"},\"done\":false}\n";
        for chunk in frame.as_bytes().chunks(1) {
            parser.push(chunk).unwrap();
        }
        parser.push(STOP).unwrap();
        assert_eq!(parser.finish(), Ok("café".into()));
    }

    #[test]
    fn rejects_wrong_model_without_releasing_partial_text() {
        let mut parser = OllamaStream::new("fixture:local");
        let frame = br#"{"model":"different:local","message":{"role":"assistant","content":"partial"},"done":false}"#;
        parser.push(frame).unwrap();
        assert_eq!(parser.push(b"\n"), Err(OllamaStreamError::ModelMismatch));
        assert_eq!(parser.push(STOP), Err(OllamaStreamError::ModelMismatch));
        assert_eq!(parser.finish(), Err(OllamaStreamError::ModelMismatch));
    }

    #[test]
    fn rejects_partial_and_unsupported_frames() {
        for frame in [
            br#"{"model":"fixture:local","done":true,"done_reason":"length"}"#.as_slice(),
            br#"{"model":"fixture:local","done":true,"done_reason":"stop","remote_host":"fixture.invalid"}"#,
            br#"{"model":"fixture:local","done":true,"done_reason":"stop","message":{"role":"assistant","content":"","tool_calls":[]}}"#,
            br#"{"model":"fixture:local","done":false,"message":{"role":"assistant","content":"partial"}}"#,
        ] {
            let mut parser = OllamaStream::new("fixture:local");
            parser.push(frame).unwrap();
            assert!(parser.finish().is_err());
        }
    }

    #[test]
    fn enforces_limits_and_rejects_trailing_frames() {
        let mut parser = OllamaStream::new("fixture:local");
        assert_eq!(
            parser.push(&vec![b'a'; MAX_LINE_BYTES + 1]),
            Err(OllamaStreamError::LineTooLong)
        );
        let mut parser = OllamaStream::new("fixture:local");
        assert_eq!(
            parser.push(&vec![b'a'; MAX_RESPONSE_BYTES + 1]),
            Err(OllamaStreamError::ResponseTooLarge)
        );
        let mut parser = OllamaStream::new("fixture:local");
        let frame = serde_json::json!({
            "model": "fixture:local", "done": false,
            "message": {"role": "assistant", "content": "a".repeat(MAX_CONTENT_BYTES + 1)}
        });
        parser.push(frame.to_string().as_bytes()).unwrap();
        assert_eq!(parser.finish(), Err(OllamaStreamError::ContentTooLarge));
        let mut parser = OllamaStream::new("fixture:local");
        parser.push(STOP).unwrap();
        parser.push(b"\n").unwrap();
        assert_eq!(parser.push(STOP), Err(OllamaStreamError::FrameAfterDone));
    }
}
