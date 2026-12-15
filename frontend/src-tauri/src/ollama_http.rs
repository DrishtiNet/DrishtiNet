//! [INPUT]: Numeric loopback endpoints, native socket authorization, deadlines, and decoded byte budgets.
//! [OUTPUT]: Supplies guarded Ollama metadata reads and bounded text chat.
//! [POS]: Owns fixed HTTP requests and framing before catalog inspection or final advisory validation.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{
    io::{ErrorKind, Read, Write},
    net::TcpStream,
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

use serde::Serialize;
use serde_json::Value;

use crate::{
    ollama_catalog::MAX_CATALOG_BYTES,
    ollama_endpoint::{OllamaEndpoint, OllamaOperation},
    ollama_probe::{checkpoint, OllamaProbeError as Error},
    ollama_stream::{OllamaStream, OllamaStreamError, MAX_CONTENT_BYTES, MAX_RESPONSE_BYTES},
};

const HEADER_BYTES: usize = 8192;
const CONNECT: Duration = Duration::from_secs(2);
const IO_POLL: Duration = Duration::from_millis(100);
const FRAME_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_REQUEST_BYTES: usize = 16 * 1024;
const MAX_ADVISORY_REQUEST_BYTES: usize = 8 * 1024;
pub(crate) const MAX_ADVISORY_CONTENT_BYTES: usize = 2048;
const MAX_CHUNKS: usize = 8192;
const PROGRESS_STEP_BYTES: usize = 4096;
const JSON: &str = "application/json";
const NDJSON: &str = "application/x-ndjson";

pub(crate) struct OllamaChatPayload {
    model: String,
    body: Vec<u8>,
    content_limit: usize,
}

impl OllamaChatPayload {
    /// Use an exact installed name and application-owned messages and response schema.
    pub(crate) fn new(
        model: &str,
        system: &str,
        user: &str,
        schema: &Value,
    ) -> Result<Self, Error> {
        Self::bounded(model, system, user, schema, MAX_REQUEST_BYTES, MAX_CONTENT_BYTES)
    }

    pub(crate) fn advisory(
        model: &str, system: &str, user: &str, schema: &Value,
    ) -> Result<Self, Error> {
        Self::bounded(model, system, user, schema, MAX_ADVISORY_REQUEST_BYTES, MAX_ADVISORY_CONTENT_BYTES)
    }

    fn bounded(
        model: &str, system: &str, user: &str, schema: &Value, request_limit: usize, content_limit: usize,
    ) -> Result<Self, Error> {
        check_model_name(model)?;
        if !schema.is_object() {
            return Err(Error::InvalidResponse);
        }

        #[derive(Serialize)]
        struct Message<'a> {
            role: &'static str,
            content: &'a str,
        }

        #[derive(Serialize)]
        struct Options {
            num_ctx: u16,
            num_predict: u16,
        }

        #[derive(Serialize)]
        struct Request<'a> {
            model: &'a str,
            messages: [Message<'a>; 2],
            format: &'a Value,
            options: Options,
            stream: bool,
            think: bool,
            keep_alive: &'static str,
        }

        let request = Request {
            model,
            messages: [
                Message {
                    role: "system",
                    content: system,
                },
                Message {
                    role: "user",
                    content: user,
                },
            ],
            format: schema,
            options: Options {
                num_ctx: 2048,
                num_predict: 512,
            },
            stream: true,
            think: false,
            keep_alive: "30s",
        };
        let mut body = vec![0; request_limit];
        let mut remaining = body.as_mut_slice();
        serde_json::to_writer(&mut remaining, &request).map_err(|_| Error::ResponseTooLarge)?;
        let used = request_limit - remaining.len();
        body.truncate(used);
        Ok(Self {
            model: model.to_owned(),
            body,
            content_limit,
        })
    }
}

#[cfg(test)]
#[test]
fn advisory_chat_caps_the_complete_serialized_body_and_does_not_change_generic_budget() {
    let schema = serde_json::json!({"type": "object"});
    let model = "fixture:local";
    let body = OllamaChatPayload::advisory(model, "Fixed instruction", "f1", &schema).unwrap().body;
    let exactly = "a".repeat(MAX_ADVISORY_REQUEST_BYTES - body.len() + "f1".len());
    let boundary = OllamaChatPayload::advisory(model, "Fixed instruction", &exactly, &schema).unwrap();
    assert_eq!(boundary.body.len(), MAX_ADVISORY_REQUEST_BYTES);
    assert_eq!(boundary.content_limit, MAX_ADVISORY_CONTENT_BYTES);
    let larger = exactly + "x";
    assert!(matches!(
        OllamaChatPayload::advisory(model, "Fixed instruction", &larger, &schema),
        Err(Error::ResponseTooLarge)
    ));
    let generic = OllamaChatPayload::new(model, "Fixed instruction", &larger, &schema).unwrap();
    assert_eq!(generic.content_limit, MAX_CONTENT_BYTES);
}

fn check_model_name(model: &str) -> Result<(), Error> {
    if model.is_empty() || model.len() > 256 || model.chars().any(char::is_control) {
        return Err(Error::InvalidResponse);
    }
    Ok(())
}

fn timeout(cancelled: &AtomicBool, deadline: Instant, cap: Duration) -> Result<Duration, Error> {
    checkpoint(cancelled, deadline)?;
    deadline
        .checked_duration_since(Instant::now())
        .filter(|time| !time.is_zero())
        .map(|time| cap.min(time))
        .ok_or(Error::DeadlineExceeded)
}

fn retryable(kind: ErrorKind) -> bool {
    matches!(
        kind,
        ErrorKind::Interrupted | ErrorKind::WouldBlock | ErrorKind::TimedOut
    )
}

#[cfg(test)]
pub(crate) fn fetch_metadata(
    endpoint: OllamaEndpoint,
    operation: OllamaOperation,
    deadline: Instant,
    max_body: usize,
    cancelled: &AtomicBool,
) -> Result<Vec<u8>, Error> {
    fetch_metadata_guarded(endpoint, operation, deadline, max_body, cancelled, |_| true)
}

pub(crate) fn fetch_metadata_guarded(
    endpoint: OllamaEndpoint,
    operation: OllamaOperation,
    deadline: Instant,
    max_body: usize,
    cancelled: &AtomicBool,
    authorize: impl FnOnce(&TcpStream) -> bool,
) -> Result<Vec<u8>, Error> {
    if !matches!(operation, OllamaOperation::Version | OllamaOperation::Tags) {
        return Err(Error::TransportUnavailable);
    }
    check_budget(max_body, MAX_CATALOG_BYTES)?;
    let mut exchange = Exchange::connect(endpoint, deadline, cancelled, authorize)?;
    exchange.request(endpoint, operation, deadline, JSON, None)?;
    exchange.metadata(max_body, deadline, true)
}

/// Inspect the exact name supplied by the fresh installed-model inventory.
pub(crate) fn fetch_show_guarded(
    endpoint: OllamaEndpoint,
    model: &str,
    deadline: Instant,
    max_body: usize,
    cancelled: &AtomicBool,
    authorize: impl FnOnce(&TcpStream) -> bool,
) -> Result<Vec<u8>, Error> {
    check_budget(max_body, MAX_CATALOG_BYTES)?;
    check_model_name(model)?;
    let body = serde_json::json!({ "model": model, "verbose": false }).to_string();
    let mut exchange = Exchange::connect(endpoint, deadline, cancelled, authorize)?;
    exchange.request(
        endpoint,
        OllamaOperation::Show,
        deadline,
        JSON,
        Some(body.as_bytes()),
    )?;
    exchange.metadata(max_body, deadline, true)
}

/// Progress reports cumulative decoded byte counts. The caller verifies the final digest and schema.
pub(crate) fn stream_chat_guarded(
    endpoint: OllamaEndpoint,
    payload: &OllamaChatPayload,
    deadline: Instant,
    max_body: usize,
    cancelled: &AtomicBool,
    authorize: impl FnOnce(&TcpStream) -> bool,
    mut progress: impl FnMut(usize),
) -> Result<String, Error> {
    check_budget(max_body, MAX_RESPONSE_BYTES)?;
    let mut exchange = Exchange::connect(endpoint, deadline, cancelled, authorize)?;
    exchange.request(
        endpoint,
        OllamaOperation::Chat,
        deadline,
        NDJSON,
        Some(&payload.body),
    )?;

    let frame_deadline = || deadline.min(Instant::now() + FRAME_TIMEOUT);
    let first_frame_deadline = frame_deadline();
    let framing = exchange.headers(NDJSON, true, first_frame_deadline)?;
    if matches!(framing, Framing::CloseDelimited) {
        return Err(Error::InvalidResponse);
    }
    let mut parser = OllamaStream::with_content_limit(&payload.model, payload.content_limit);
    let mut received = 0;
    let mut reported = 0;
    let last_deadline = exchange.body(framing, max_body, first_frame_deadline, |bytes, frame| {
        parser.push(bytes).map_err(stream_error)?;
        checkpoint(cancelled, *frame)?;
        if bytes.contains(&b'\n') {
            *frame = frame_deadline();
        }
        received += bytes.len();
        if received - reported >= PROGRESS_STEP_BYTES {
            progress(received);
            reported = received;
        }
        Ok(())
    })?;
    let text = parser.finish().map_err(stream_error)?;
    checkpoint(cancelled, last_deadline)?;
    if received != reported {
        progress(received);
        checkpoint(cancelled, last_deadline)?;
    }
    Ok(text)
}

fn stream_error(error: OllamaStreamError) -> Error {
    match error {
        OllamaStreamError::ResponseTooLarge
        | OllamaStreamError::LineTooLong
        | OllamaStreamError::ContentTooLarge => Error::ResponseTooLarge,
        _ => Error::InvalidResponse,
    }
}

fn check_budget(size: usize, limit: usize) -> Result<(), Error> {
    if size == 0 || size > limit {
        return Err(Error::ResponseTooLarge);
    }
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
enum Framing {
    ContentLength(usize),
    Chunked,
    CloseDelimited,
}

struct Exchange<'a> {
    socket: TcpStream,
    cancelled: &'a AtomicBool,
    buffer: [u8; 2048],
    start: usize,
    end: usize,
}

impl<'a> Exchange<'a> {
    fn connect(
        endpoint: OllamaEndpoint,
        deadline: Instant,
        cancelled: &'a AtomicBool,
        authorize: impl FnOnce(&TcpStream) -> bool,
    ) -> Result<Self, Error> {
        let address = endpoint.socket_addr();
        let socket = TcpStream::connect_timeout(&address, timeout(cancelled, deadline, CONNECT)?);
        checkpoint(cancelled, deadline)?;
        let socket = socket.map_err(|_| Error::TransportUnavailable)?;
        if socket.peer_addr().ok() != Some(address) {
            return Err(Error::TransportUnavailable);
        }
        let authorized = authorize(&socket);
        checkpoint(cancelled, deadline)?;
        if !authorized {
            return Err(Error::ContainmentUnavailable);
        }
        Ok(Self {
            socket,
            cancelled,
            buffer: [0; 2048],
            start: 0,
            end: 0,
        })
    }

    fn request(
        &mut self,
        endpoint: OllamaEndpoint,
        operation: OllamaOperation,
        deadline: Instant,
        accept: &str,
        body: Option<&[u8]>,
    ) -> Result<(), Error> {
        let version = if body.is_some() { "HTTP/1.1" } else { "HTTP/1.0" };
        let mut headers = format!(
            "{} {} {version}\r\nHost: {}\r\nAccept: {accept}\r\nConnection: close\r\n",
            operation.method(),
            operation.path(),
            endpoint.authority(),
        );
        if let Some(body) = body {
            headers.push_str(&format!(
                "Accept-Encoding: identity\r\nContent-Type: {JSON}\r\nContent-Length: {}\r\n",
                body.len()
            ));
        }
        headers.push_str("\r\n");
        for mut bytes in [headers.as_bytes(), body.unwrap_or_default()] {
            while !bytes.is_empty() {
                self.socket
                    .set_write_timeout(Some(timeout(self.cancelled, deadline, IO_POLL)?))
                    .map_err(|_| Error::TransportUnavailable)?;
                match self.socket.write(bytes) {
                    Ok(0) => return Err(Error::TransportUnavailable),
                    Ok(count) => bytes = &bytes[count..],
                    Err(error) if retryable(error.kind()) => continue,
                    Err(_) => return Err(Error::TransportUnavailable),
                }
            }
        }
        checkpoint(self.cancelled, deadline)
    }

    fn fill(&mut self, deadline: Instant) -> Result<(), Error> {
        checkpoint(self.cancelled, deadline)?;
        if self.start == self.end {
            self.start = 0;
            loop {
                self.socket
                    .set_read_timeout(Some(timeout(self.cancelled, deadline, IO_POLL)?))
                    .map_err(|_| Error::TransportUnavailable)?;
                let result = self.socket.read(&mut self.buffer);
                checkpoint(self.cancelled, deadline)?;
                match result {
                    Ok(count) => {
                        self.end = count;
                        break;
                    }
                    Err(error) if retryable(error.kind()) => continue,
                    Err(_) => return Err(Error::TransportUnavailable),
                }
            }
        }
        Ok(())
    }

    fn append_line(
        &mut self,
        bytes: &mut Vec<u8>,
        limit: usize,
        deadline: Instant,
    ) -> Result<(), Error> {
        loop {
            self.fill(deadline)?;
            let available = &self.buffer[self.start..self.end];
            let newline = available.iter().position(|&byte| byte == b'\n');
            let count = newline.map_or(available.len(), |offset| offset + 1);
            if count == 0 || count > limit - bytes.len() {
                return Err(Error::InvalidResponse);
            }
            bytes.extend_from_slice(&available[..count]);
            self.start += count;
            if newline.is_some() {
                return Ok(());
            }
        }
    }

    fn headers(
        &mut self,
        media: &str,
        allow_chunked: bool,
        deadline: Instant,
    ) -> Result<Framing, Error> {
        let mut headers = Vec::new();
        loop {
            self.append_line(&mut headers, HEADER_BYTES, deadline)?;
            if let Some(fields) = headers.strip_suffix(b"\r\n\r\n") {
                return response_framing(fields, media, allow_chunked);
            }
        }
    }

    fn metadata(
        &mut self,
        max_body: usize,
        deadline: Instant,
        allow_chunked: bool,
    ) -> Result<Vec<u8>, Error> {
        let framing = self.headers(JSON, allow_chunked, deadline)?;
        let mut data = Vec::new();
        self.body(framing, max_body, deadline, |bytes, _| {
            data.extend_from_slice(bytes);
            Ok(())
        })?;
        Ok(data)
    }

    fn body(
        &mut self,
        framing: Framing,
        budget: usize,
        mut deadline: Instant,
        mut consume: impl FnMut(&[u8], &mut Instant) -> Result<(), Error>,
    ) -> Result<Instant, Error> {
        match framing {
            Framing::ContentLength(size) => {
                self.body_data(Some(size), budget, &mut deadline, &mut consume)?;
            }
            Framing::CloseDelimited => {
                self.body_data(None, budget, &mut deadline, &mut consume)?;
            }
            Framing::Chunked => {
                self.chunked_body(budget, &mut deadline, &mut consume)?;
            }
        }
        checkpoint(self.cancelled, deadline)?;
        if self.start != self.end {
            return Err(Error::InvalidResponse);
        }
        Ok(deadline)
    }

    fn chunked_body(
        &mut self,
        mut budget: usize,
        deadline: &mut Instant,
        consume: &mut impl FnMut(&[u8], &mut Instant) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let mut line = Vec::new();
        for index in 0..=MAX_CHUNKS {
            line.clear();
            self.append_line(&mut line, 18, *deadline)?;
            let digits = line.strip_suffix(b"\r\n").ok_or(Error::InvalidResponse)?;
            if digits.is_empty() || !digits.iter().all(u8::is_ascii_hexdigit) {
                return Err(Error::InvalidResponse);
            }
            let digits = std::str::from_utf8(digits).map_err(|_| Error::InvalidResponse)?;
            let size = usize::from_str_radix(digits, 16).map_err(|_| Error::InvalidResponse)?;
            if size != 0 {
                if index == MAX_CHUNKS {
                    return Err(Error::InvalidResponse);
                }
                self.body_data(Some(size), budget, deadline, consume)?;
                budget -= size;
            }
            line.clear();
            self.append_line(&mut line, 2, *deadline)?;
            if line.as_slice() != b"\r\n" {
                return Err(Error::InvalidResponse);
            }
            if size == 0 {
                return Ok(());
            }
        }
        Err(Error::InvalidResponse)
    }

    fn body_data(
        &mut self,
        length: Option<usize>,
        budget: usize,
        deadline: &mut Instant,
        consume: &mut impl FnMut(&[u8], &mut Instant) -> Result<(), Error>,
    ) -> Result<(), Error> {
        if length.is_some_and(|size| size > budget) {
            return Err(Error::ResponseTooLarge);
        }
        let mut received = 0;
        while length != Some(received) {
            self.fill(*deadline)?;
            let available = self.end - self.start;
            if available == 0 {
                return if length.is_none() {
                    Ok(())
                } else {
                    Err(Error::InvalidResponse)
                };
            }
            let count = available.min(length.map_or(available, |size| size - received));
            if count > budget - received {
                return Err(Error::ResponseTooLarge);
            }
            consume(&self.buffer[self.start..self.start + count], deadline)?;
            self.start += count;
            received += count;
        }
        Ok(())
    }
}

fn response_framing(headers: &[u8], media: &str, allow_chunked: bool) -> Result<Framing, Error> {
    let headers = std::str::from_utf8(headers).map_err(|_| Error::InvalidResponse)?;
    let mut lines = headers.split("\r\n");
    let status = lines.next().ok_or(Error::InvalidResponse)?;
    if !status.bytes().all(|b| b == b' ' || b.is_ascii_graphic()) {
        return Err(Error::InvalidResponse);
    }
    let mut status = status.splitn(3, ' ');
    let version = status.next().unwrap_or_default();
    if !matches!(version, "HTTP/1.0" | "HTTP/1.1") || status.next() != Some("200") {
        return Err(Error::InvalidResponse);
    }
    let mut length = None;
    let mut chunked = false;
    let mut media_present = false;
    for line in lines {
        let (name, value) = line.split_once(':').ok_or(Error::InvalidResponse)?;
        if name.is_empty()
            || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || !value.bytes().all(|b| matches!(b, b'\t' | b' ') || b.is_ascii_graphic())
        {
            return Err(Error::InvalidResponse);
        }
        let value = value.trim_matches([' ', '\t']);
        match name.to_ascii_lowercase().as_str() {
            "content-encoding" | "trailer" => return Err(Error::InvalidResponse),
            "transfer-encoding" => {
                if !allow_chunked
                    || version != "HTTP/1.1"
                    || chunked
                    || !value.eq_ignore_ascii_case("chunked")
                {
                    return Err(Error::InvalidResponse);
                }
                chunked = true;
            }
            "content-type" => {
                let valid = match value.split_once(';') {
                    Some((kind, parameter)) => {
                        kind.trim_end().eq_ignore_ascii_case(media)
                            && parameter.trim().eq_ignore_ascii_case("charset=utf-8")
                    }
                    None => value.eq_ignore_ascii_case(media),
                };
                if media_present || !valid {
                    return Err(Error::InvalidResponse);
                }
                media_present = true;
            }
            "content-length" => {
                if length.is_some()
                    || value.is_empty()
                    || !value.bytes().all(|b| b.is_ascii_digit())
                {
                    return Err(Error::InvalidResponse);
                }
                length = Some(value.parse().map_err(|_| Error::InvalidResponse)?);
            }
            _ => {}
        }
    }
    if !media_present || (chunked && length.is_some()) {
        return Err(Error::InvalidResponse);
    }
    Ok(match length {
        Some(size) => Framing::ContentLength(size),
        None if chunked => Framing::Chunked,
        None => Framing::CloseDelimited,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ollama_probe::probe_catalog;
    use std::{
        io::{BufRead, BufReader},
        net::TcpListener,
        sync::{atomic::Ordering, Arc},
        thread::{self, JoinHandle},
    };

    const MODEL: &str = "fixture:local";
    const STOP: &str = "{\"model\":\"fixture:local\",\"done\":true,\"done_reason\":\"stop\"}\n";

    fn fixture(server: impl FnOnce(TcpStream) + Send + 'static) -> (OllamaEndpoint, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = OllamaEndpoint::new("127.0.0.1", listener.local_addr().unwrap().port()).unwrap();
        let handle = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
            stream.set_write_timeout(Some(Duration::from_secs(1))).unwrap();
            server(stream);
        });
        (endpoint, handle)
    }

    fn read_post(stream: &mut TcpStream, operation: OllamaOperation, media: &str) -> Value {
        let authority = stream.local_addr().unwrap();
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        for expected in [
            format!("POST {} HTTP/1.1\r\n", operation.path()),
            format!("Host: {authority}\r\n"),
            format!("Accept: {media}\r\n"),
            "Connection: close\r\n".into(),
            "Accept-Encoding: identity\r\n".into(),
            "Content-Type: application/json\r\n".into(),
        ] {
            line.clear();
            reader.read_line(&mut line).unwrap();
            assert_eq!(line, expected);
        }
        line.clear();
        reader.read_line(&mut line).unwrap();
        let size = line.strip_prefix("Content-Length: ").unwrap().trim_end().parse().unwrap();
        line.clear();
        reader.read_line(&mut line).unwrap();
        assert_eq!(line, "\r\n");
        let mut body = vec![0; size];
        reader.read_exact(&mut body).unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    fn chat_payload() -> OllamaChatPayload {
        OllamaChatPayload::new(MODEL, "Return an advisory.", "Fixture data.", &serde_json::json!({
            "type": "object"
        })).unwrap()
    }

    fn fixture_deadline() -> Instant {
        Instant::now() + Duration::from_secs(3)
    }

    #[test]
    fn probe_reads_only_the_two_fixed_routes_over_owned_loopback() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint =
            OllamaEndpoint::new("127.0.0.1", listener.local_addr().unwrap().port()).unwrap();
        listener.set_nonblocking(true).unwrap();
        let fixture = thread::spawn(move || {
            for (path, body) in [
                ("/api/version", r#"{"version":"fixture"}"#),
                ("/api/tags", r#"{"models":[]}"#),
            ] {
                let deadline = Instant::now() + Duration::from_secs(3);
                let mut stream = loop {
                    assert!(Instant::now() < deadline);
                    match listener.accept() {
                        Ok((stream, _)) => break stream,
                        Err(error) if error.kind() == ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5))
                        }
                        Err(error) => panic!("{error}"),
                    }
                };
                // The accepted socket can inherit the listener's nonblocking mode on macOS.
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(1)))
                    .unwrap();
                let mut reader = BufReader::new(&mut stream);
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                assert_eq!(line, format!("GET {path} HTTP/1.0\r\n"));
                for expected in [
                    format!("Host: {}\r\n", endpoint.authority()),
                    "Accept: application/json\r\n".into(),
                    "Connection: close\r\n".into(),
                    "\r\n".into(),
                ] {
                    line.clear();
                    reader.read_line(&mut line).unwrap();
                    assert_eq!(line, expected);
                }
                write!(stream, "HTTP/1.0 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len()).unwrap();
            }
        });
        let cancelled = AtomicBool::new(false);
        let catalog = probe_catalog(
            endpoint,
            |version| version == "fixture",
            &cancelled,
            |candidate| candidate == endpoint,
            |peer, operation, deadline, budget| {
                fetch_metadata(peer, operation, deadline, budget, &cancelled)
            },
        );
        fixture.join().unwrap();
        assert!(catalog.unwrap().models.is_empty());
    }

    #[test]
    fn metadata_requires_a_successful_uncompressed_json_response() {
        for response in [
            b"HTTP/1.0 302 Found\r\nContent-Type: application/json".as_slice(),
            b"HTTP/1.0 200 OK\r\nContent-Type: text/html",
            b"HTTP/1.0 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip",
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked",
            b"HTTP/1.0 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1\r\nContent-Length: 2",
        ] {
            assert_eq!(response_framing(response, JSON, false), Err(Error::InvalidResponse));
        }
    }

    #[test]
    fn show_posts_the_exact_installed_name_with_verbosity_disabled() {
        let (endpoint, server) = fixture(|mut socket| {
            assert_eq!(
                read_post(&mut socket, OllamaOperation::Show, JSON),
                serde_json::json!({ "model": MODEL, "verbose": false })
            );
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}")
                .unwrap();
        });
        let body = fetch_show_guarded(
            endpoint, MODEL, fixture_deadline(), 16, &AtomicBool::new(false),
            |socket| socket.peer_addr().unwrap() == endpoint.socket_addr(),
        );
        assert_eq!(body, Ok(b"{}".to_vec()));
        server.join().unwrap();
    }

    #[test]
    fn denying_the_connected_peer_sends_no_request_bytes() {
        for operation in [OllamaOperation::Tags, OllamaOperation::Show, OllamaOperation::Chat] {
            let (endpoint, server) = fixture(|mut socket| {
                assert_eq!(socket.read(&mut [0]).unwrap(), 0);
            });
            let cancelled = AtomicBool::new(false);
            let authorize = |socket: &TcpStream| {
                assert_eq!(socket.peer_addr().unwrap(), endpoint.socket_addr());
                false
            };
            let deadline = fixture_deadline();
            let denied = match operation {
                OllamaOperation::Tags => {
                    fetch_metadata_guarded(endpoint, operation, deadline, 16, &cancelled, authorize)
                        .map(|_| ())
                }
                OllamaOperation::Show => {
                    fetch_show_guarded(endpoint, MODEL, deadline, 16, &cancelled, authorize)
                        .map(|_| ())
                }
                OllamaOperation::Chat => {
                    stream_chat_guarded(endpoint, &chat_payload(), deadline, 16, &cancelled, authorize, |_| {})
                        .map(|_| ())
                }
                _ => unreachable!(),
            };
            assert_eq!(denied, Err(Error::ContainmentUnavailable));
            server.join().unwrap();
        }
    }

    #[test]
    fn chat_joins_ndjson_across_fragmented_http_chunks() {
        let frame = concat!(
            "{\"model\":\"fixture:local\",\"done\":false,",
            "\"message\":{\"role\":\"assistant\",\"content\":\"café\"}}\n"
        );
        let delivered = frame.len() + STOP.len();
        let (endpoint, server) = fixture(move |mut socket| {
            assert_eq!(
                read_post(&mut socket, OllamaOperation::Chat, NDJSON),
                serde_json::json!({
                    "model": MODEL, "stream": true, "think": false, "keep_alive": "30s",
                    "options": {"num_ctx": 2048, "num_predict": 512},
                    "format": {"type": "object"},
                    "messages": [
                        {"role": "system", "content": "Return an advisory."},
                        {"role": "user", "content": "Fixture data."}
                    ]
                })
            );
            for bytes in [
                b"HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r".as_slice(),
                b"\nTransfer-Encoding: Chunked\r\n\r\n",
            ] {
                socket.write_all(bytes).unwrap();
            }
            for byte in frame.bytes().chain(STOP.bytes()) {
                socket.write_all(b"1\r\n").unwrap();
                socket.write_all(&[byte]).unwrap();
                socket.write_all(b"\r\n").unwrap();
            }
            socket.write_all(b"0\r\n\r\n").unwrap();
            assert_eq!(socket.read(&mut [0]).unwrap(), 0);
        });
        let mut progress = Vec::new();
        let result = stream_chat_guarded(
            endpoint, &chat_payload(), fixture_deadline(), delivered, &AtomicBool::new(false),
            |_| true, |bytes| progress.push(bytes),
        );
        assert_eq!(result, Ok("café".into()));
        assert_eq!(progress, [delivered]);
        server.join().unwrap();
    }

    #[test]
    fn chat_rejects_ambiguous_headers_and_oversized_requests() {
        for headers in [
            "Content-Type: application/json\r\nContent-Length: 2",
            "Content-Type: application/x-ndjson\r\nContent-Length: 1, 1",
            "Content-Type: application/x-ndjson\r\nContent-Length: 1\r\nTransfer-Encoding: chunked",
            "Content-Type: application/x-ndjson\r\nTransfer-Encoding: gzip, chunked",
            "Content-Type: application/x-ndjson\r\nContent-Type: application/x-ndjson",
        ] {
            let response = format!("HTTP/1.1 200 OK\r\n{headers}");
            assert_eq!(response_framing(response.as_bytes(), NDJSON, true), Err(Error::InvalidResponse));
        }
        assert!(matches!(
            OllamaChatPayload::new(MODEL, "", &"a".repeat(MAX_REQUEST_BYTES), &serde_json::json!({})),
            Err(Error::ResponseTooLarge)
        ));
    }

    #[test]
    fn chat_requires_complete_http_framing_and_one_stop_frame() {
        let chunked = "Transfer-Encoding: chunked";
        for (framing, body, budget, expected) in [
            (chunked.into(), format!("{:x}\r\n{STOP}\r\n", STOP.len()), 1024, Error::InvalidResponse),
            (chunked.into(), format!("{:x};ext\r\n{STOP}\r\n0\r\n\r\n", STOP.len()), 1024, Error::InvalidResponse),
            (chunked.into(), format!("{:x}\r\n{STOP}\r\n0\r\nX-Trailer: x\r\n\r\n", STOP.len()), 1024, Error::InvalidResponse),
            (format!("Content-Length: {}", STOP.len() * 2), STOP.repeat(2), 1024, Error::InvalidResponse),
            (format!("Content-Length: {}", STOP.len() + 1), STOP.to_owned(), 1024, Error::InvalidResponse),
            (format!("Content-Length: {}", STOP.len()), String::new(), 4, Error::ResponseTooLarge),
        ] {
            let (endpoint, server) = fixture(move |mut socket| {
                read_post(&mut socket, OllamaOperation::Chat, NDJSON);
                let response = format!("HTTP/1.1 200 OK\r\nContent-Type: {NDJSON}\r\n{framing}\r\n\r\n{body}");
                socket.write_all(response.as_bytes()).unwrap();
            });
            assert_eq!(
                stream_chat_guarded(
                    endpoint, &chat_payload(), fixture_deadline(), budget, &AtomicBool::new(false),
                    |_| true, |_| panic!("published progress for an incomplete response"),
                ),
                Err(expected)
            );
            server.join().unwrap();
        }
    }

    #[test]
    fn cancellation_closes_chat_while_an_ndjson_line_is_incomplete() {
        let cancelled = Arc::new(AtomicBool::new(false));
        let fixture_cancelled = Arc::clone(&cancelled);
        let (endpoint, server) = fixture(move |mut socket| {
            read_post(&mut socket, OllamaOperation::Chat, NDJSON);
            write!(
                socket,
                "HTTP/1.1 200 OK\r\nContent-Type: {NDJSON}\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{{\"\r\n"
            ).unwrap();
            fixture_cancelled.store(true, Ordering::Release);
            assert!(matches!(
                socket.read(&mut [0]).map_err(|error| error.kind()),
                Ok(0) | Err(ErrorKind::ConnectionReset)
            ));
        });
        assert_eq!(
            stream_chat_guarded(
                endpoint, &chat_payload(), fixture_deadline(), 1024, &cancelled,
                |_| true, |_| panic!("reported cancelled response"),
            ),
            Err(Error::Cancelled)
        );
        server.join().unwrap();
    }
}
