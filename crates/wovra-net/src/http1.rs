//! Bounded HTTP/1.1 framing over TLS 1.3 streams plus `PrefixedStream` so the
//! mTLS business port can hand WebSocket upgrade requests directly to `tokio-tungstenite`.
//! Every read/write operation is bounded by an explicit overall timeout.

use crate::error::{NetError, Result};
use std::{
    collections::BTreeMap,
    io,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

pub const MAX_HEADER_BYTES: usize = 16 * 1024;
pub const MAX_PAIRING_BODY_BYTES: usize = 16 * 1024;
pub const MAX_OBJECT_BYTES: usize = 64 * 1024 * 1024;
pub const OBJECT_CHUNK_BYTES: usize = 1024 * 1024;
pub const DEFAULT_HEAD_TIMEOUT: Duration = Duration::from_secs(15);
pub const DEFAULT_BODY_TIMEOUT: Duration = Duration::from_secs(30);
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone)]
pub struct HttpRequestHead {
    pub method: String,
    pub path: String,
    pub headers: BTreeMap<String, String>,
    /// Exact raw bytes of the request head (used when upgrading to WebSocket).
    pub raw_head: Vec<u8>,
    /// Any body bytes already read beyond `\r\n\r\n`.
    pub leftover: Vec<u8>,
}

impl HttpRequestHead {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(&name.to_ascii_lowercase()).map(String::as_str)
    }

    pub fn is_websocket_upgrade(&self) -> bool {
        self.header("upgrade")
            .is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
    }

    pub fn content_length(&self) -> Result<usize> {
        match self.header("content-length") {
            None => Ok(0),
            Some(v) => v
                .trim()
                .parse::<usize>()
                .map_err(|_| NetError::Invalid("malformed Content-Length".into())),
        }
    }

    /// Splits `/path?query` into `(path, query_map)`.
    pub fn path_and_query(&self) -> (&str, BTreeMap<String, String>) {
        match self.path.split_once('?') {
            None => (&self.path, BTreeMap::new()),
            Some((p, q)) => {
                let mut map = BTreeMap::new();
                for pair in q.split('&') {
                    if let Some((k, v)) = pair.split_once('=') {
                        map.insert(k.to_owned(), v.to_owned());
                    }
                }
                (p, map)
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(&name.to_ascii_lowercase()).map(String::as_str)
    }
}

/// Parses `Content-Range: bytes <start>-<end>/<total>` into `(start, end_incl, total)`.
pub fn parse_content_range_span(header: &str) -> Option<(usize, usize, usize)> {
    let rest = header.trim().strip_prefix("bytes ")?;
    let (span, total_str) = rest.split_once('/')?;
    let total: usize = total_str.trim().parse().ok()?;
    let (start_str, end_str) = span.trim().split_once('-')?;
    let start: usize = start_str.trim().parse().ok()?;
    let end_incl: usize = end_str.trim().parse().ok()?;
    if total == 0 || start > end_incl || end_incl >= total {
        return None;
    }
    Some((start, end_incl, total))
}

/// Reads an HTTP/1.1 request head up to `MAX_HEADER_BYTES` within `DEFAULT_HEAD_TIMEOUT`.
pub async fn read_request_head<S: AsyncRead + Unpin>(stream: &mut S) -> Result<HttpRequestHead> {
    tokio::time::timeout(DEFAULT_HEAD_TIMEOUT, read_request_head_inner(stream))
        .await
        .map_err(|_| NetError::Network("HTTP request head read timed out".into()))?
}

async fn read_request_head_inner<S: AsyncRead + Unpin>(stream: &mut S) -> Result<HttpRequestHead> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 2048];
    let header_end = loop {
        if let Some(pos) = find_crlf_crlf(&buf) {
            break pos + 4;
        }
        if buf.len() >= MAX_HEADER_BYTES {
            return Err(NetError::Invalid("HTTP header exceeds limit".into()));
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(NetError::Network("unexpected EOF reading HTTP request".into()));
        }
        let take = n.min(MAX_HEADER_BYTES.saturating_sub(buf.len()) + 4);
        buf.extend_from_slice(&tmp[..take]);
    };

    let raw_head = buf[..header_end].to_vec();
    let leftover = buf[header_end..].to_vec();
    let head_str = std::str::from_utf8(&raw_head)
        .map_err(|_| NetError::Invalid("non-UTF8 HTTP header".into()))?;
    let mut lines = head_str.split("\r\n");
    let req_line = lines
        .next()
        .ok_or_else(|| NetError::Invalid("empty HTTP request".into()))?;
    let mut parts = req_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| NetError::Invalid("missing HTTP method".into()))?
        .to_owned();
    let path = parts
        .next()
        .ok_or_else(|| NetError::Invalid("missing HTTP path".into()))?
        .to_owned();
    let _version = parts
        .next()
        .ok_or_else(|| NetError::Invalid("missing HTTP version".into()))?;

    let mut headers = BTreeMap::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    Ok(HttpRequestHead { method, path, headers, raw_head, leftover })
}

/// Reads the exact request body (`Content-Length`) bounded by `max_bytes` within `DEFAULT_BODY_TIMEOUT`.
pub async fn read_body<S: AsyncRead + Unpin>(
    stream: &mut S,
    head: &HttpRequestHead,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    tokio::time::timeout(DEFAULT_BODY_TIMEOUT, read_body_inner(stream, head, max_bytes))
        .await
        .map_err(|_| NetError::Network("HTTP request body read timed out".into()))?
}

async fn read_body_inner<S: AsyncRead + Unpin>(
    stream: &mut S,
    head: &HttpRequestHead,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    let len = head.content_length()?;
    if len > max_bytes {
        return Err(NetError::Invalid(format!(
            "request body {len} bytes exceeds limit {max_bytes}"
        )));
    }
    let mut body = Vec::with_capacity(len);
    let initial = head.leftover.len().min(len);
    body.extend_from_slice(&head.leftover[..initial]);
    while body.len() < len {
        let mut chunk = vec![0u8; (len - body.len()).min(64 * 1024)];
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(NetError::Network("unexpected EOF reading request body".into()));
        }
        body.extend_from_slice(&chunk[..n]);
    }
    Ok(body)
}

pub async fn write_head_response<S: AsyncWrite + Unpin>(
    stream: &mut S,
    status: u16,
    reason: &str,
    content_length: usize,
    extra_headers: &[(&str, &str)],
) -> Result<()> {
    tokio::time::timeout(DEFAULT_BODY_TIMEOUT, async {
        let mut head = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Length: {content_length}\r\nConnection: close\r\n"
        );
        for (k, v) in extra_headers {
            head.push_str(k);
            head.push_str(": ");
            head.push_str(v);
            head.push_str("\r\n");
        }
        head.push_str("\r\n");
        stream.write_all(head.as_bytes()).await?;
        stream.flush().await?;
        Ok(())
    })
    .await
    .map_err(|_| NetError::Network("HTTP HEAD response write timed out".into()))?
}

pub async fn write_response<S: AsyncWrite + Unpin>(
    stream: &mut S,
    status: u16,
    reason: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> Result<()> {
    tokio::time::timeout(
        DEFAULT_BODY_TIMEOUT,
        write_response_inner(stream, status, reason, extra_headers, body),
    )
    .await
    .map_err(|_| NetError::Network("HTTP response write timed out".into()))?
}

async fn write_response_inner<S: AsyncWrite + Unpin>(
    stream: &mut S,
    status: u16,
    reason: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> Result<()> {
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        head.push_str(k);
        head.push_str(": ");
        head.push_str(v);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await?;
    if !body.is_empty() {
        stream.write_all(body).await?;
    }
    stream.flush().await?;
    Ok(())
}

pub async fn write_json_response<S: AsyncWrite + Unpin>(
    stream: &mut S,
    status: u16,
    reason: &str,
    value: &serde_json::Value,
) -> Result<()> {
    write_json_response_with_headers(stream, status, reason, &[], value).await
}

pub async fn write_json_response_with_headers<S: AsyncWrite + Unpin>(
    stream: &mut S,
    status: u16,
    reason: &str,
    extra_headers: &[(&str, &str)],
    value: &serde_json::Value,
) -> Result<()> {
    let body = serde_json::to_vec(value)?;
    let mut headers = Vec::with_capacity(extra_headers.len() + 1);
    headers.push(("Content-Type", "application/json"));
    headers.extend_from_slice(extra_headers);
    write_response(stream, status, reason, &headers, &body).await
}

/// Sends one HTTP/1.1 request on a TLS stream and reads the bounded response within `DEFAULT_REQUEST_TIMEOUT`.
pub async fn send_http_request<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    method: &str,
    path: &str,
    host: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
    max_resp_bytes: usize,
) -> Result<HttpResponse> {
    tokio::time::timeout(
        DEFAULT_REQUEST_TIMEOUT,
        send_http_request_inner(stream, method, path, host, extra_headers, body, max_resp_bytes),
    )
    .await
    .map_err(|_| NetError::Network("HTTP request/response timed out".into()))?
}

async fn send_http_request_inner<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    method: &str,
    path: &str,
    host: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
    max_resp_bytes: usize,
) -> Result<HttpResponse> {
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        req.push_str(k);
        req.push_str(": ");
        req.push_str(v);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await?;
    if !body.is_empty() {
        stream.write_all(body).await?;
    }
    stream.flush().await?;

    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = find_crlf_crlf(&buf) {
            break pos + 4;
        }
        if buf.len() >= MAX_HEADER_BYTES {
            return Err(NetError::Invalid("HTTP response header exceeds limit".into()));
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(NetError::Network("unexpected EOF reading HTTP response".into()));
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let head_str = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| NetError::Invalid("non-UTF8 HTTP response header".into()))?;
    let mut lines = head_str.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| NetError::Invalid("empty HTTP response".into()))?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| NetError::Invalid(format!("malformed HTTP status line: {status_line}")))?;

    let mut headers = BTreeMap::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }

    let expected_len = headers
        .get("content-length")
        .map(|v| {
            v.trim()
                .parse::<usize>()
                .map_err(|_| NetError::Invalid("malformed response Content-Length".into()))
        })
        .transpose()?;

    // RFC 9110: responses to HEAD requests never carry a message body even when Content-Length > 0.
    if method.eq_ignore_ascii_case("HEAD") {
        return Ok(HttpResponse {
            status,
            headers,
            body: Vec::new(),
        });
    }

    if let Some(len) = expected_len
        && len > max_resp_bytes
    {
        return Err(NetError::Invalid(format!(
            "response body {len} bytes exceeds limit {max_resp_bytes}"
        )));
    }

    let mut resp_body = buf[header_end..].to_vec();
    match expected_len {
        Some(len) => {
            resp_body.truncate(len);
            while resp_body.len() < len {
                let mut chunk = vec![0u8; (len - resp_body.len()).min(64 * 1024)];
                let n = stream.read(&mut chunk).await?;
                if n == 0 {
                    return Err(NetError::Network("truncated HTTP response body".into()));
                }
                resp_body.extend_from_slice(&chunk[..n]);
            }
        }
        None => {
            while resp_body.len() < max_resp_bytes {
                let n = stream.read(&mut tmp).await?;
                if n == 0 {
                    break;
                }
                if resp_body.len() + n > max_resp_bytes {
                    return Err(NetError::Invalid("response exceeds max bytes".into()));
                }
                resp_body.extend_from_slice(&tmp[..n]);
            }
        }
    }

    Ok(HttpResponse { status, headers, body: resp_body })
}

fn find_crlf_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Replays already-read bytes before delegating reads to the underlying stream.
pub struct PrefixedStream<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S> PrefixedStream<S> {
    pub fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self { prefix, pos: 0, inner }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let remaining = &self.prefix[self.pos..];
            let take = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..take]);
            self.pos += take;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
