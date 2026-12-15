//! [INPUT]: Uses the Gemini HTTPS transport with a synthetic connector and response frames.
//! [OUTPUT]: Covers scoped dispatch, cancellation and bounded response framing.
//! [POS]: Exercises the transport contract without opening real provider connections.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::io::{self, Cursor};
use std::sync::{Arc, Mutex};
use std::task::Context;

use tokio::io::ReadBuf;

use super::*;
use crate::{
    byok_provider::{ProviderKind, Request},
    gemini_api::{GeminiResponse, PreparedRequest},
};

#[tokio::test]
async fn openai_catalog_sends_only_bearer_auth_to_its_fixed_host() {
    let mut fixture = Fixture::new();
    fixture.response = concat!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 98\r\n\r\n",
        r#"{"object":"list","data":[{"id":"gpt-5.4-mini","object":"model","created":1,"owned_by":"fixture"}]}"#
    ).as_bytes();
    let request = Request::list_models(ProviderKind::OpenAi);
    let secret = ProviderSecret::new(Zeroizing::new(SECRET.to_vec())).unwrap();
    let bytes = send_with(
        &fixture,
        &request.wire(),
        &secret,
        Instant::now() + REQUEST_TIMEOUT,
        || true,
        &CancellationToken::new(),
    )
    .await
    .unwrap();
    let Ok(crate::byok_provider::Response::Catalog(catalog)) =
        request.decode(&bytes, secret.as_bytes())
    else {
        panic!("expected an OpenAI model catalog");
    };
    assert!(catalog.contains("gpt-5.4-mini"));
    let trace = fixture.trace.lock().unwrap();
    assert_eq!(trace.events, ["dns", "connect", "tls", "write", "close"]);
    assert_eq!(
        trace.written.as_slice(),
        b"GET /v1/models HTTP/1.1\r\nHost: api.openai.com\r\nAccept: application/json\r\nAccept-Encoding: identity\r\nConnection: close\r\nAuthorization: Bearer fixture-provider-secret\r\n\r\n"
    );
}

#[tokio::test]
async fn anthropic_catalog_sends_the_reviewed_version_and_its_own_key_header() {
    let mut fixture = Fixture::new();
    fixture.response = concat!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 148\r\n\r\n",
        r#"{"data":[{"type":"model","id":"claude-haiku-5-5","lifecycle":"active"}],"has_more":false,"first_id":"claude-haiku-5-5","last_id":"claude-haiku-5-5"}"#
    ).as_bytes();
    let request = Request::list_models(ProviderKind::Anthropic);
    let secret = ProviderSecret::new(Zeroizing::new(SECRET.to_vec())).unwrap();
    let response = send_with(
        &fixture,
        &request.wire(),
        &secret,
        Instant::now() + REQUEST_TIMEOUT,
        || true,
        &CancellationToken::new(),
    )
    .await
    .unwrap();
    let Ok(crate::byok_provider::Response::Catalog(catalog)) =
        request.decode(&response, secret.as_bytes())
    else {
        panic!("expected a Claude model catalog");
    };
    assert!(catalog.contains("claude-haiku-5-5"));
    assert_eq!(
        fixture.trace.lock().unwrap().written.as_slice(),
        b"GET /v1/models?limit=32 HTTP/1.1\r\nHost: api.anthropic.com\r\nAccept: application/json\r\nAccept-Encoding: identity\r\nConnection: close\r\nanthropic-version: 2026-10-21\r\nx-api-key: fixture-provider-secret\r\n\r\n"
    );
}

#[tokio::test]
async fn chat_catalog_bearer_keys_stay_on_the_selected_provider_route() {
    use crate::chat_completions_api::Provider::{Groq, NvidiaNim};

    for (provider, host, path) in [
        (Groq, "api.groq.com", "/openai/v1/models"),
        (NvidiaNim, "integrate.api.nvidia.com", "/v1/models"),
    ] {
        let mut fixture = Fixture::new();
        fixture.response = concat!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 27\r\n\r\n",
            r#"{"object":"list","data":[]}"#
        )
        .as_bytes();
        let request = Request::list_models(ProviderKind::Chat(provider));
        let secret = ProviderSecret::new(Zeroizing::new(SECRET.to_vec())).unwrap();
        let bytes = send_with(
            &fixture,
            &request.wire(),
            &secret,
            Instant::now() + REQUEST_TIMEOUT,
            || true,
            &CancellationToken::new(),
        )
        .await
        .unwrap();
        assert!(matches!(
            request.decode(&bytes, secret.as_bytes()),
            Ok(crate::byok_provider::Response::Catalog(_))
        ));
        let expected = format!(
            "GET {path} HTTP/1.1\r\nHost: {host}\r\nAccept: application/json\r\nAccept-Encoding: identity\r\nConnection: close\r\nAuthorization: Bearer fixture-provider-secret\r\n\r\n"
        );
        assert_eq!(fixture.trace.lock().unwrap().written, expected.as_bytes());
    }
}

#[tokio::test]
async fn custom_catalog_binds_the_approved_port_path_and_authority() {
    use crate::chat_completions_api::Provider::Custom;
    use crate::custom_provider_endpoint::CustomProviderEndpoint;

    let endpoint = CustomProviderEndpoint::parse("https://api.example:8443/team/v1").unwrap();
    let request = Request::list_models(ProviderKind::Chat(Custom));
    let wire = request.wire().with_custom_endpoint(&endpoint);
    let secret = ProviderSecret::new(Zeroizing::new(SECRET.to_vec())).unwrap();
    let mut fixture = Fixture::new();
    fixture.answers = vec![
        "8.8.8.8:8443".parse().unwrap(),
        "127.0.0.1:8443".parse().unwrap(),
    ];
    fixture.peer = fixture.answers[0];
    assert_eq!(
        send_with(
            &fixture,
            &wire,
            &secret,
            Instant::now() + REQUEST_TIMEOUT,
            || true,
            &CancellationToken::new()
        )
        .await
        .unwrap_err(),
        GeminiError::AddressRejected
    );
    assert!(fixture.trace.lock().unwrap().written.is_empty());

    fixture.answers.pop();
    assert!(send_with(
        &fixture,
        &wire,
        &secret,
        Instant::now() + REQUEST_TIMEOUT,
        || true,
        &CancellationToken::new()
    )
    .await
    .is_ok());
    assert_eq!(
        fixture.trace.lock().unwrap().written,
        b"GET /team/v1/models HTTP/1.1\r\nHost: api.example:8443\r\nAccept: application/json\r\nAccept-Encoding: identity\r\nConnection: close\r\nAuthorization: Bearer fixture-provider-secret\r\n\r\n"
    );
}

async fn send_gemini(
    connector: &impl Connector,
    request: PreparedRequest,
    secret: &ProviderSecret,
    deadline: Instant,
    permit: impl Fn() -> bool + Send + Sync,
    cancellation: &CancellationToken,
) -> Result<GeminiResponse, GeminiError> {
    let request = Request::Gemini(request);
    let body = send_with(
        connector,
        &request.wire(),
        secret,
        deadline,
        permit,
        cancellation,
    )
    .await?;
    let Request::Gemini(request) = request else {
        unreachable!()
    };
    request.decode(&body, secret.as_bytes())
}

const SECRET: &[u8] = b"fixture-provider-secret";
const CATALOG_REPLY: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 13\r\n\r\n{\"models\":[]}";

#[derive(Default)]
struct Trace {
    events: Vec<&'static str>,
    written: Vec<u8>,
}

struct Fixture {
    trace: Arc<Mutex<Trace>>,
    answers: Vec<SocketAddr>,
    peer: SocketAddr,
    tls_valid: bool,
    response: &'static [u8],
    cancel_on_read: Option<CancellationToken>,
}

impl Fixture {
    fn new() -> Self {
        let address = "8.8.8.8:443".parse().unwrap();
        Self {
            trace: Arc::new(Mutex::new(Trace::default())),
            answers: vec![address],
            peer: address,
            tls_valid: true,
            response: CATALOG_REPLY,
            cancel_on_read: None,
        }
    }

    async fn send(
        &self,
        permit: impl Fn() -> bool + Send + Sync,
        cancellation: &CancellationToken,
    ) -> Result<GeminiResponse, GeminiError> {
        let secret = ProviderSecret::new(Zeroizing::new(SECRET.to_vec())).unwrap();
        send_gemini(
            self,
            PreparedRequest::list_models(),
            &secret,
            Instant::now() + REQUEST_TIMEOUT,
            permit,
            cancellation,
        )
        .await
    }
}

impl Connector for Fixture {
    type Socket = ();
    type Tls = FixtureStream;

    async fn resolve(&self) -> Result<Vec<SocketAddr>, GeminiError> {
        self.trace.lock().unwrap().events.push("dns");
        Ok(self.answers.clone())
    }

    async fn connect(&self, target: SocketAddr) -> Result<((), SocketAddr), GeminiError> {
        self.trace.lock().unwrap().events.push("connect");
        assert_eq!(target, self.answers[0]);
        Ok(((), self.peer))
    }

    async fn tls(&self, (): ()) -> Result<FixtureStream, GeminiError> {
        self.trace.lock().unwrap().events.push("tls");
        if !self.tls_valid {
            return Err(GeminiError::Tls);
        }
        Ok(FixtureStream {
            trace: Arc::clone(&self.trace),
            response: Cursor::new(self.response),
            cancel_on_read: self.cancel_on_read.clone(),
        })
    }
}

struct FixtureStream {
    trace: Arc<Mutex<Trace>>,
    response: Cursor<&'static [u8]>,
    cancel_on_read: Option<CancellationToken>,
}

impl AsyncRead for FixtureStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Some(cancel) = &self.cancel_on_read {
            cancel.cancel();
            return Poll::Pending;
        }
        Pin::new(&mut self.response).poll_read(cx, buf)
    }
}

impl AsyncWrite for FixtureStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut trace = self.trace.lock().unwrap();
        trace.events.push("write");
        trace.written.extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl Drop for FixtureStream {
    fn drop(&mut self) {
        self.trace.lock().unwrap().events.push("close");
    }
}

#[tokio::test]
async fn writes_one_fixed_request_and_discards_redirects() {
    let mut fixture = Fixture::new();
    let cancel = CancellationToken::new();
    assert!(
        matches!(fixture.send(|| true, &cancel).await, Ok(GeminiResponse::Catalog(page)) if page.models().is_empty())
    );
    {
        let trace = fixture.trace.lock().unwrap();
        assert_eq!(trace.events, ["dns", "connect", "tls", "write", "close"]);
        assert_eq!(trace.written.as_slice(), b"GET /v1beta/models?pageSize=32 HTTP/1.1\r\nHost: generativelanguage.googleapis.com\r\nAccept: application/json\r\nAccept-Encoding: identity\r\nConnection: close\r\nx-goog-api-key: fixture-provider-secret\r\n\r\n");
    }
    fixture.response = b"HTTP/1.1 302 Found\r\nLocation: https://example.invalid/\r\nContent-Length: 23\r\n\r\nfixture-provider-secret";
    fixture.trace = Arc::new(Mutex::new(Trace::default()));
    assert!(matches!(
        fixture.send(|| true, &cancel).await,
        Err(GeminiError::Redirect)
    ));
    assert_eq!(
        fixture.trace.lock().unwrap().events,
        ["dns", "connect", "tls", "write", "close"]
    );
}

#[tokio::test]
async fn posts_the_frozen_body_and_rejects_outbound_secret_reflection() {
    let GeminiResponse::Catalog(catalog) = PreparedRequest::list_models().decode(
        br#"{"models":[{"name":"models/gemini-2.5-flash","inputTokenLimit":1024,"outputTokenLimit":512,"supportedGenerationMethods":["generateContent"]}]}"#,
        SECRET,
    ).unwrap() else {
        panic!("expected catalog");
    };
    let model = &catalog.models()[0];
    let mut fixture = Fixture::new();
    fixture.response = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{\"candidates\":[{\"finishReason\":\"STOP\",\"content\":{\"parts\":[{\"text\":\"answer\"}]}}]}";
    let cancellation = CancellationToken::new();
    let secret = ProviderSecret::new(Zeroizing::new(SECRET.to_vec())).unwrap();
    let request = PreparedRequest::generate_text(model, "monitoring").unwrap();
    let expected_body = request.body().to_vec();
    let result = send_gemini(
        &fixture,
        request,
        &secret,
        Instant::now() + REQUEST_TIMEOUT,
        || true,
        &cancellation,
    )
    .await;
    assert!(matches!(result, Ok(GeminiResponse::Text(result)) if result.text == "answer"));
    {
        let trace = fixture.trace.lock().unwrap();
        let written = std::str::from_utf8(&trace.written).unwrap();
        let (head, body) = written.split_once("\r\n\r\n").unwrap();
        assert!(
            head.starts_with("POST /v1beta/models/gemini-2.5-flash:generateContent HTTP/1.1\r\n")
        );
        assert!(head.contains(&format!("\r\nContent-Length: {}\r\n", expected_body.len())));
        assert!(head.ends_with("\r\nx-goog-api-key: fixture-provider-secret"));
        assert_eq!(body.as_bytes(), expected_body);
    }

    fixture.trace = Arc::new(Mutex::new(Trace::default()));
    let reflected = PreparedRequest::generate_text(model, "CVE-2024-1234").unwrap();
    let secret = ProviderSecret::new(Zeroizing::new(b"CVE-2024-1234".to_vec())).unwrap();
    let result = send_gemini(
        &fixture,
        reflected,
        &secret,
        Instant::now() + REQUEST_TIMEOUT,
        || true,
        &cancellation,
    )
    .await;
    assert!(matches!(result, Err(GeminiError::SecretReflected)));
    assert!(fixture.trace.lock().unwrap().events.is_empty());
}

#[tokio::test]
async fn rejects_denial_bad_dns_peer_and_tls_before_writing() {
    let mut fixture = Fixture::new();
    let cancel = CancellationToken::new();
    assert!(matches!(
        fixture.send(|| false, &cancel).await,
        Err(GeminiError::Denied)
    ));
    assert!(fixture.trace.lock().unwrap().events.is_empty());

    assert!(matches!(
        fixture
            .send(|| fixture.trace.lock().unwrap().events.is_empty(), &cancel)
            .await,
        Err(GeminiError::Denied)
    ));
    assert_eq!(fixture.trace.lock().unwrap().events, ["dns"]);
    fixture.trace.lock().unwrap().events.clear();
    fixture.answers.push("169.254.169.254:443".parse().unwrap());
    assert!(matches!(
        fixture.send(|| true, &cancel).await,
        Err(GeminiError::AddressRejected)
    ));
    assert_eq!(fixture.trace.lock().unwrap().events, ["dns"]);

    fixture.trace.lock().unwrap().events.clear();
    fixture.answers.pop();
    fixture.peer = "8.8.4.4:443".parse().unwrap();
    assert!(matches!(
        fixture.send(|| true, &cancel).await,
        Err(GeminiError::AddressRejected)
    ));
    assert_eq!(fixture.trace.lock().unwrap().events, ["dns", "connect"]);

    fixture.trace.lock().unwrap().events.clear();
    fixture.peer = fixture.answers[0];
    fixture.tls_valid = false;
    assert!(matches!(
        fixture.send(|| true, &cancel).await,
        Err(GeminiError::Tls)
    ));
    assert_eq!(
        fixture.trace.lock().unwrap().events,
        ["dns", "connect", "tls"]
    );

    fixture.trace.lock().unwrap().events.clear();
    fixture.tls_valid = true;
    let permit = || !fixture.trace.lock().unwrap().events.contains(&"tls");
    assert!(matches!(
        fixture.send(permit, &cancel).await,
        Err(GeminiError::Denied)
    ));
    let trace = fixture.trace.lock().unwrap();
    assert_eq!(trace.events, ["dns", "connect", "tls", "close"]);
    assert!(trace.written.is_empty());
}

#[tokio::test]
async fn closes_the_connection_on_cancellation() {
    let mut fixture = Fixture::new();
    let cancel = CancellationToken::new();
    fixture.cancel_on_read = Some(cancel.clone());
    assert!(matches!(
        fixture.send(|| true, &cancel).await,
        Err(GeminiError::Cancelled)
    ));
    assert_eq!(
        fixture.trace.lock().unwrap().events,
        ["dns", "connect", "tls", "write", "close"]
    );
    fixture.trace.lock().unwrap().events.clear();
    assert!(matches!(
        fixture.send(|| true, &cancel).await,
        Err(GeminiError::Cancelled)
    ));
    assert!(fixture.trace.lock().unwrap().events.is_empty());
}

#[tokio::test]
async fn validates_response_framing_and_bounds() {
    let chunked = b"HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=UTF-8\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n";
    assert_eq!(
        read_response(Cursor::new(chunked), 3)
            .await
            .unwrap()
            .as_slice(),
        b"abc"
    );
    assert!(matches!(
        read_response(Cursor::new(chunked), 2).await,
        Err(GeminiError::TooLarge)
    ));
    let ambiguous = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n";
    let truncated =
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 4\r\n\r\nabc";
    let extra =
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\nabc";
    let invalid_parameter = b"HTTP/1.1 200 OK\r\nContent-Type: application/json; broken\r\nContent-Length: 3\r\n\r\nabc";
    for reply in [
        ambiguous.as_slice(),
        truncated.as_slice(),
        extra.as_slice(),
        invalid_parameter.as_slice(),
    ] {
        assert!(matches!(
            read_response(Cursor::new(reply), 4).await,
            Err(GeminiError::InvalidResponse)
        ));
    }
}

#[test]
fn rejects_non_global_and_mapped_addresses() {
    for addr in [
        "127.0.0.1:443",
        "100.100.100.200:443",
        "168.63.129.16:443",
        "[::ffff:8.8.8.8]:443",
        "[64:ff9b::808:808]:443",
        "[2001:db8::1]:443",
        "[2002:0808:0808::]:443",
        "[3fff::9]:443",
        "[fe80::1]:443",
        "[fc00::1]:443",
        "[ff00::1]:443",
    ] {
        assert!(!is_global(addr.parse().unwrap()));
    }
    assert!(is_global("[2001:4860:4860::8888]:443".parse().unwrap()));
}
