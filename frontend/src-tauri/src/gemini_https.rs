//! [INPUT]: Uses the provider-owned frozen request, a scoped native credential, and the live dispatch authorization.
//! [OUTPUT]: Sends one bounded HTTPS request and returns a bounded response body or a stable error.
//! [POS]: Owns the directly connected provider socket and releases it when the dispatch ends or is cancelled.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::future::{poll_fn, Future};
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::Poll;
use std::time::{Duration, Instant};

use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, BufReader};
use tokio::net::{lookup_host, TcpStream};
use tokio::time::{sleep_until, timeout};
use tokio_util::sync::CancellationToken;
use zeroize::{Zeroize, Zeroizing};

use crate::ai_provider_keychain::ProviderSecret;
use crate::byok_provider::{ProviderKind, WireRequest};
use crate::gemini_api::{contains_secret, GeminiError};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_DNS_ANSWERS: usize = 32;
const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_HEADER_COUNT: usize = 64;
const MAX_LINE_BYTES: usize = 4096;
const MAX_CHUNKS: usize = 4096;

pub(super) fn failure_code(provider: ProviderKind, error: GeminiError) -> &'static str {
    if provider == ProviderKind::Gemini {
        return error.code();
    }
    provider.code(match error {
        GeminiError::Authentication => "authentication_failed",
        GeminiError::RateLimited => "rate_limited",
        GeminiError::Cancelled => "cancelled",
        GeminiError::Denied => "denied",
        GeminiError::Timeout => "timeout",
        GeminiError::Redirect => "redirect_rejected",
        GeminiError::AddressRejected => "address_rejected",
        GeminiError::SecretReflected => "secret_reflected",
        GeminiError::TooLarge => "too_large",
        GeminiError::Upstream => "upstream_failed",
        GeminiError::InvalidResponse => "invalid_response",
        _ => "transport_unavailable",
    })
}

pub(crate) async fn send(
    request: &WireRequest<'_>,
    secret: &ProviderSecret,
    deadline: Instant,
    permit: impl Fn() -> bool + Send + Sync,
    cancellation: &CancellationToken,
) -> Result<Zeroizing<Vec<u8>>, GeminiError> {
    send_with(
        &DirectConnector(request.host(), request.port()),
        request,
        secret,
        deadline,
        permit,
        cancellation,
    )
    .await
}

struct Dispatch<'a, P> {
    deadline: Instant,
    permit: P,
    cancellation: &'a CancellationToken,
}

impl<P: Fn() -> bool> Dispatch<'_, P> {
    fn check(&self) -> Result<(), GeminiError> {
        if self.cancellation.is_cancelled() {
            return Err(GeminiError::Cancelled);
        }
        if Instant::now() >= self.deadline {
            return Err(GeminiError::Timeout);
        }
        if !(self.permit)() {
            return Err(GeminiError::Denied);
        }
        Ok(())
    }
}

trait Connector: Sync {
    type Socket: Send;
    type Tls: AsyncRead + AsyncWrite + Send + Unpin;

    fn resolve(&self) -> impl Future<Output = Result<Vec<SocketAddr>, GeminiError>> + Send;
    fn connect(
        &self,
        target: SocketAddr,
    ) -> impl Future<Output = Result<(Self::Socket, SocketAddr), GeminiError>> + Send;
    fn tls(
        &self,
        socket: Self::Socket,
    ) -> impl Future<Output = Result<Self::Tls, GeminiError>> + Send;
}

struct DirectConnector<'a>(&'a str, u16);

impl Connector for DirectConnector<'_> {
    type Socket = TcpStream;
    type Tls = tokio_native_tls::TlsStream<TcpStream>;

    async fn resolve(&self) -> Result<Vec<SocketAddr>, GeminiError> {
        let absolute_name = format!("{}.", self.0);
        let addresses = lookup_host((absolute_name.as_str(), self.1))
            .await
            .map_err(|_| GeminiError::Dns)?;
        Ok(addresses.take(MAX_DNS_ANSWERS + 1).collect())
    }

    async fn connect(&self, target: SocketAddr) -> Result<(Self::Socket, SocketAddr), GeminiError> {
        let stream = TcpStream::connect(target)
            .await
            .map_err(|_| GeminiError::Connect)?;
        let peer = stream.peer_addr().map_err(|_| GeminiError::Connect)?;
        Ok((stream, peer))
    }

    async fn tls(&self, socket: Self::Socket) -> Result<Self::Tls, GeminiError> {
        let connector = native_tls::TlsConnector::builder()
            .min_protocol_version(Some(native_tls::Protocol::Tlsv12))
            .use_sni(true)
            .build()
            .map_err(|_| GeminiError::Tls)?;
        tokio_native_tls::TlsConnector::from(connector)
            .connect(self.0, socket)
            .await
            .map_err(|_| GeminiError::Tls)
    }
}

async fn send_with(
    connector: &impl Connector,
    request: &WireRequest<'_>,
    secret: &ProviderSecret,
    deadline: Instant,
    permit: impl Fn() -> bool + Send + Sync,
    cancellation: &CancellationToken,
) -> Result<Zeroizing<Vec<u8>>, GeminiError> {
    let deadline = deadline.min(Instant::now() + REQUEST_TIMEOUT);
    let dispatch = Dispatch {
        deadline,
        permit,
        cancellation,
    };
    tokio::select! {
        biased;
        _ = cancellation.cancelled() => Err(GeminiError::Cancelled),
        _ = sleep_until(deadline.into()) => Err(GeminiError::Timeout),
        result = exchange(connector, request, secret.as_bytes(), &dispatch) => result,
    }
}

async fn exchange(
    connector: &impl Connector,
    request: &WireRequest<'_>,
    secret: &[u8],
    dispatch: &Dispatch<'_, impl Fn() -> bool + Sync>,
) -> Result<Zeroizing<Vec<u8>>, GeminiError> {
    if request.host().is_empty() || request.operation_path().is_empty() {
        return Err(GeminiError::AddressRejected);
    }
    if request.provider != ProviderKind::Gemini
        && !secret.iter().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(byte, b'-' | b'_')
                || (request.provider.is_custom()
                    && matches!(byte, b'.' | b'~' | b'+' | b'/' | b'='))
        })
    {
        return Err(GeminiError::Authentication);
    }
    if request_contains_secret(request, secret) {
        return Err(GeminiError::SecretReflected);
    }
    dispatch.check()?;
    let addresses = connector.resolve().await?;
    let target = vetted_target(&addresses, request.port())?;
    dispatch.check()?;
    let (socket, peer) = timeout(CONNECT_TIMEOUT, connector.connect(target))
        .await
        .map_err(|_| GeminiError::Timeout)??;
    if peer != target || !is_global(peer) {
        return Err(GeminiError::AddressRejected);
    }
    dispatch.check()?;
    let mut tls = timeout(CONNECT_TIMEOUT, connector.tls(socket))
        .await
        .map_err(|_| GeminiError::Timeout)??;

    write_request(&mut tls, request, secret, dispatch).await?;
    let body = read_response(tls, request.response_limit).await?;
    dispatch.check()?;
    Ok(body)
}

fn vetted_target(addresses: &[SocketAddr], port: u16) -> Result<SocketAddr, GeminiError> {
    let Some(target) = addresses.first() else {
        return Err(GeminiError::Dns);
    };
    if addresses.len() > MAX_DNS_ANSWERS
        || addresses
            .iter()
            .any(|&addr| addr.port() != port || !is_global(addr))
    {
        return Err(GeminiError::AddressRejected);
    }
    Ok(*target)
}

fn is_global(address: SocketAddr) -> bool {
    match address {
        SocketAddr::V4(addr) => !matches!(
            addr.ip().octets(),
            [0 | 10 | 127 | 224..=255, ..]
                | [100, 64..=127, ..]
                | [168, 63, 129, 16]
                | [169, 254, ..]
                | [172, 16..=31, ..]
                | [192, 0, 0 | 2, _]
                | [192, 88, 99, _]
                | [192, 168, ..]
                | [198, 18 | 19, ..]
                | [198, 51, 100, _]
                | [203, 0, 113, _]
        ),
        SocketAddr::V6(addr) => {
            let [first, second, ..] = addr.ip().segments();
            // The global unicast prefix excludes mapped, translation, local and multicast space.
            addr.scope_id() == 0
                && addr.flowinfo() == 0
                && (0x2000..=0x3fff).contains(&first)
                && !matches!(
                    (first, second),
                    (0x2001, 0..=0x01ff | 0x0db8) | (0x2002, _) | (0x3fff, 0..=0x0fff)
                )
        }
    }
}

fn request_contains_secret(request: &WireRequest<'_>, secret: &[u8]) -> bool {
    if contains_secret(request.operation_path().as_bytes(), secret)
        || contains_secret(request.authority().as_bytes(), secret)
        || contains_secret(request.body, secret)
    {
        return true;
    }
    if !secret.iter().any(|&byte| matches!(byte, b'"' | b'\\')) {
        return false;
    }
    // ProviderSecret admits only ASCII graphic bytes. JSON escapes these two bytes.
    let mut escaped = Zeroizing::new(Vec::with_capacity(secret.len() * 2));
    for &byte in secret {
        if matches!(byte, b'"' | b'\\') {
            escaped.push(b'\\');
        }
        escaped.push(byte);
    }
    contains_secret(request.body, &escaped)
}

async fn write_request(
    stream: &mut (impl AsyncWrite + Unpin),
    request: &WireRequest<'_>,
    secret: &[u8],
    dispatch: &Dispatch<'_, impl Fn() -> bool>,
) -> Result<(), GeminiError> {
    let host = request.authority();
    let auth = request.provider.auth_prefix().as_bytes();
    let mut fixed = format!(
        "{} {} HTTP/1.1\r\nHost: {host}\r\nAccept: application/json\r\nAccept-Encoding: identity\r\nConnection: close\r\n",
        request.method, request.operation_path(),
    );
    if let Some((name, version)) = request.version_header {
        use std::fmt::Write as _;
        let _ = write!(fixed, "{name}: {version}\r\n");
    }
    let content = if request.body.is_empty() {
        String::new()
    } else {
        format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            request.body.len()
        )
    };
    let mut head = Zeroizing::new(Vec::with_capacity(
        fixed.len() + content.len() + auth.len() + secret.len() + 4,
    ));
    head.extend_from_slice(fixed.as_bytes());
    head.extend_from_slice(content.as_bytes());
    head.extend_from_slice(auth);
    head.extend_from_slice(secret);
    head.extend_from_slice(b"\r\n\r\n");
    write_approved(stream, &head, dispatch).await?;
    drop(head);
    write_approved(stream, request.body, dispatch).await?;
    poll_fn(|cx| {
        if let Err(error) = dispatch.check() {
            return Poll::Ready(Err(error));
        }
        Pin::new(&mut *stream)
            .poll_flush(cx)
            .map(|result| result.map_err(|_| GeminiError::Io))
    })
    .await
}

async fn write_approved(
    stream: &mut (impl AsyncWrite + Unpin),
    mut bytes: &[u8],
    dispatch: &Dispatch<'_, impl Fn() -> bool>,
) -> Result<(), GeminiError> {
    while !bytes.is_empty() {
        let count = poll_fn(|cx| {
            if let Err(error) = dispatch.check() {
                return Poll::Ready(Err(error));
            }
            Pin::new(&mut *stream)
                .poll_write(cx, bytes)
                .map(|result| result.map_err(|_| GeminiError::Io))
        })
        .await?;
        if count == 0 {
            return Err(GeminiError::Io);
        }
        bytes = &bytes[count..];
    }
    Ok(())
}

enum Framing {
    Length(usize),
    Chunked,
    Close,
}

async fn read_response(
    stream: impl AsyncRead + Unpin,
    limit: usize,
) -> Result<Zeroizing<Vec<u8>>, GeminiError> {
    let mut stream = BufReader::new(stream);
    let mut head = Zeroizing::new(Vec::with_capacity(MAX_HEADER_BYTES));
    let mut line = Zeroizing::new(Vec::with_capacity(MAX_LINE_BYTES));
    loop {
        read_line(
            &mut stream,
            &mut line,
            (MAX_HEADER_BYTES - head.len()).min(MAX_LINE_BYTES),
        )
        .await?;
        head.extend_from_slice(&line);
        if line.as_slice() == b"\r\n" {
            break;
        }
    }
    let framing = response_framing(&head)?;
    drop(head);
    let mut body = Zeroizing::new(Vec::new());
    match framing {
        Framing::Length(length) => {
            if length > limit {
                return Err(GeminiError::TooLarge);
            }
            body.resize(length, 0);
            read_exact(&mut stream, &mut body).await?;
        }
        Framing::Chunked => {
            body.reserve_exact(limit);
            read_chunks(&mut stream, &mut body, &mut line, limit).await?;
        }
        Framing::Close => {
            body.reserve_exact(limit + 1);
            (&mut stream)
                .take((limit + 1) as u64)
                .read_to_end(&mut body)
                .await
                .map_err(response_read_error)?;
            if body.len() > limit {
                return Err(GeminiError::TooLarge);
            }
        }
    }
    if !stream.buffer().is_empty() {
        return Err(GeminiError::InvalidResponse);
    }
    Ok(body)
}

async fn read_line(
    stream: &mut (impl tokio::io::AsyncBufRead + Unpin),
    line: &mut Vec<u8>,
    limit: usize,
) -> Result<(), GeminiError> {
    line.as_mut_slice().zeroize();
    line.clear();
    stream
        .take(limit as u64)
        .read_until(b'\n', line)
        .await
        .map_err(response_read_error)?;
    if !line.ends_with(b"\r\n") {
        return Err(if line.len() == limit {
            GeminiError::TooLarge
        } else {
            GeminiError::InvalidResponse
        });
    }
    Ok(())
}

async fn read_exact(
    stream: &mut (impl AsyncRead + Unpin),
    out: &mut [u8],
) -> Result<(), GeminiError> {
    stream
        .read_exact(out)
        .await
        .map(|_| ())
        .map_err(response_read_error)
}

fn response_read_error(error: std::io::Error) -> GeminiError {
    if error.kind() == std::io::ErrorKind::UnexpectedEof {
        GeminiError::InvalidResponse
    } else {
        GeminiError::Io
    }
}

fn response_framing(head: &[u8]) -> Result<Framing, GeminiError> {
    let mut headers = [httparse::EMPTY_HEADER; MAX_HEADER_COUNT];
    let mut response = httparse::Response::new(&mut headers);
    if head.starts_with(b"\r\n")
        || response.parse(head).ok() != Some(httparse::Status::Complete(head.len()))
    {
        return Err(GeminiError::InvalidResponse);
    }
    match response.code {
        Some(200) => (),
        Some(300..=399) => return Err(GeminiError::Redirect),
        Some(401 | 403) => return Err(GeminiError::Authentication),
        Some(429) => return Err(GeminiError::RateLimited),
        Some(400..=599) => return Err(GeminiError::Upstream),
        _ => return Err(GeminiError::InvalidResponse),
    }

    let mut length = None;
    let mut chunked = false;
    let mut identity = false;
    let mut json = false;
    for header in response.headers.iter() {
        if header.name.eq_ignore_ascii_case("content-length") {
            if length.is_some()
                || header.value.is_empty()
                || !header.value.iter().all(u8::is_ascii_digit)
            {
                return Err(GeminiError::InvalidResponse);
            }
            length = Some(parse_number(header.value, 10)?);
        } else if header.name.eq_ignore_ascii_case("transfer-encoding") {
            if chunked
                || response.version != Some(1)
                || !header.value.eq_ignore_ascii_case(b"chunked")
            {
                return Err(GeminiError::InvalidResponse);
            }
            chunked = true;
        } else if header.name.eq_ignore_ascii_case("content-encoding") {
            if identity || !header.value.eq_ignore_ascii_case(b"identity") {
                return Err(GeminiError::InvalidResponse);
            }
            identity = true;
        } else if header.name.eq_ignore_ascii_case("content-type") {
            if json || !is_json_type(header.value) {
                return Err(GeminiError::InvalidResponse);
            }
            json = true;
        }
    }
    match (json, length, chunked) {
        (true, Some(length), false) => Ok(Framing::Length(length)),
        (true, None, true) => Ok(Framing::Chunked),
        (true, None, false) => Ok(Framing::Close),
        _ => Err(GeminiError::InvalidResponse),
    }
}

fn is_json_type(value: &[u8]) -> bool {
    let Ok(value) = std::str::from_utf8(value) else {
        return false;
    };
    let Some((mime, charset)) = value.split_once(';') else {
        return value.trim().eq_ignore_ascii_case("application/json");
    };
    mime.trim().eq_ignore_ascii_case("application/json")
        && charset.split_once('=').is_some_and(|(name, value)| {
            name.trim().eq_ignore_ascii_case("charset")
                && (value.trim().eq_ignore_ascii_case("utf-8")
                    || value.trim().eq_ignore_ascii_case("\"utf-8\""))
        })
}

fn parse_number(bytes: &[u8], radix: u32) -> Result<usize, GeminiError> {
    let value = std::str::from_utf8(bytes).map_err(|_| GeminiError::InvalidResponse)?;
    usize::from_str_radix(value, radix).map_err(|_| GeminiError::TooLarge)
}

async fn read_chunks(
    stream: &mut (impl tokio::io::AsyncBufRead + Unpin),
    body: &mut Vec<u8>,
    line: &mut Vec<u8>,
    limit: usize,
) -> Result<(), GeminiError> {
    for _ in 0..=MAX_CHUNKS {
        read_line(stream, line, MAX_LINE_BYTES).await?;
        let size = &line[..line.len() - 2];
        if size.is_empty() || !size.iter().all(u8::is_ascii_hexdigit) {
            return Err(GeminiError::InvalidResponse);
        }
        let size = parse_number(size, 16)?;
        if size == 0 {
            read_line(stream, line, MAX_LINE_BYTES).await?;
            return if line.as_slice() == b"\r\n" {
                Ok(())
            } else {
                Err(GeminiError::InvalidResponse)
            };
        }
        let offset = body.len();
        if size > limit - offset {
            return Err(GeminiError::TooLarge);
        }
        body.resize(offset + size, 0);
        read_exact(stream, &mut body[offset..]).await?;
        let mut delimiter = [0; 2];
        read_exact(stream, &mut delimiter).await?;
        if delimiter != *b"\r\n" {
            return Err(GeminiError::InvalidResponse);
        }
    }
    Err(GeminiError::TooLarge)
}

#[cfg(test)]
#[path = "gemini_https_tests.rs"]
mod tests;
