//! HTTP/1.1 `101 Switching Protocols` client WebSocket handshake and coalesced byte-stream adapter.

use super::{compute_websocket_accept, generate_websocket_key};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

/// Maximum HTTP/1.1 response header block accepted during WebSocket client upgrade (64 KiB).
pub const MAX_WS_HTTP_HEAD_BYTES: usize = 64 * 1024;

const MAX_WS_ERROR_BODY_BYTES: usize = 2 * 1024 * 1024;

/// Successful HTTP/1.1 `101 Switching Protocols` client handshake outcome.
#[derive(Debug, Clone)]
pub struct WsClientHandshakeOk {
    /// Raw `(name, value)` headers from the server's `101` response.
    pub headers: Vec<(String, String)>,
    /// Negotiated `Sec-WebSocket-Protocol` header value, if present.
    pub selected_protocol: Option<String>,
    /// Coalesced post-`101` WebSocket frame bytes already read past `\r\n\r\n`.
    pub coalesced_bytes: Vec<u8>,
}

/// Error returned by [`client_http11_ws_handshake`].
#[derive(Debug)]
pub enum WsHandshakeError {
    /// Underlying socket read/write error or oversized header block.
    Io(io::Error),
    /// Malformed HTTP status line or mismatched `Sec-WebSocket-Accept`.
    Protocol(String),
    /// Server rejected the upgrade with a non-`101` HTTP response.
    HttpStatus {
        status: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    },
}

/// Perform an RFC 6455 HTTP/1.1 client WebSocket upgrade over `stream`, returning any coalesced
/// post-`101` bytes read after `\r\n\r\n` on `101 Switching Protocols`, or [`WsHandshakeError::HttpStatus`]
/// with `(status, headers, body)` on non-`101` responses.
pub async fn client_http11_ws_handshake<S>(
    stream: &mut S,
    path_and_query: &str,
    host_header: &str,
    extra_headers: &[(&str, &str)],
) -> Result<WsClientHandshakeOk, WsHandshakeError>
where
    S: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    let ws_key = generate_websocket_key();
    let expected_accept = compute_websocket_accept(&ws_key);

    let mut req = String::with_capacity(512);
    req.push_str("GET ");
    req.push_str(path_and_query);
    req.push_str(" HTTP/1.1\r\nHost: ");
    req.push_str(host_header);
    req.push_str(
        "\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: ",
    );
    req.push_str(&ws_key);
    req.push_str("\r\n");

    for &(name, val) in extra_headers {
        if !name.is_empty()
            && !name.bytes().any(|b| matches!(b, b'\r' | b'\n' | b'\0' | b':'))
            && !val.bytes().any(|b| matches!(b, b'\r' | b'\n' | b'\0'))
        {
            req.push_str(name);
            req.push_str(": ");
            req.push_str(val);
            req.push_str("\r\n");
        }
    }
    req.push_str("\r\n");

    stream
        .write_all(req.as_bytes())
        .await
        .map_err(WsHandshakeError::Io)?;
    stream.flush().await.map_err(WsHandshakeError::Io)?;

    let mut raw_buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(idx) = raw_buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break idx;
        }
        if raw_buf.len() > MAX_WS_HTTP_HEAD_BYTES {
            return Err(WsHandshakeError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP WebSocket upgrade response headers exceed 64 KiB limit",
            )));
        }
        let n = stream.read(&mut chunk).await.map_err(WsHandshakeError::Io)?;
        if n == 0 {
            return Err(WsHandshakeError::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "EOF before end of WebSocket HTTP upgrade headers",
            )));
        }
        raw_buf.extend_from_slice(&chunk[..n]);
    };

    let head_bytes = &raw_buf[..head_end];
    let mut coalesced = raw_buf[head_end + 4..].to_vec();
    let (status, headers) =
        parse_http_response_head(head_bytes).map_err(WsHandshakeError::Protocol)?;

    if status != 101 {
        let content_len = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
            .and_then(|(_, v)| v.trim().parse::<usize>().ok());

        let body = match content_len {
            Some(0) => Vec::new(),
            Some(cl) => {
                let target = cl.min(MAX_WS_ERROR_BODY_BYTES);
                if coalesced.len() >= target {
                    coalesced.truncate(target);
                    coalesced
                } else {
                    let rem = target - coalesced.len();
                    let _ = stream.take(rem as u64).read_to_end(&mut coalesced).await;
                    coalesced
                }
            }
            None => {
                if coalesced.is_empty() {
                    let mut extra = vec![0u8; 16 * 1024];
                    if let Ok(n) = stream.read(&mut extra).await {
                        extra.truncate(n);
                        coalesced = extra;
                    }
                }
                coalesced
            }
        };
        return Err(WsHandshakeError::HttpStatus {
            status,
            headers,
            body,
        });
    }

    let mut got_accept = None;
    let mut selected_protocol = None;
    for (k, v) in &headers {
        if k.eq_ignore_ascii_case("sec-websocket-accept") {
            got_accept = Some(v.trim());
        } else if k.eq_ignore_ascii_case("sec-websocket-protocol") {
            selected_protocol = Some(v.trim().to_string());
        }
    }
    if let Some(acc) = got_accept {
        if acc != expected_accept {
            return Err(WsHandshakeError::Protocol(format!(
                "invalid Sec-WebSocket-Accept header: got '{acc}', expected '{expected_accept}'"
            )));
        }
    }

    Ok(WsClientHandshakeOk {
        headers,
        selected_protocol,
        coalesced_bytes: coalesced,
    })
}

/// Zero-copy `AsyncRead` adapter draining coalesced post-`101` bytes before delegating to `inner`.
pub struct PrefixedReader<R> {
    inner: R,
    prefix: Vec<u8>,
    pos: usize,
}

impl<R> PrefixedReader<R> {
    pub fn new(inner: R, prefix: Vec<u8>) -> Self {
        Self {
            inner,
            prefix,
            pos: 0,
        }
    }

    pub fn into_parts(mut self) -> (R, Vec<u8>) {
        let remaining = if self.pos < self.prefix.len() {
            self.prefix.split_off(self.pos)
        } else {
            Vec::new()
        };
        (self.inner, remaining)
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for PrefixedReader<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let avail = &self.prefix[self.pos..];
            let take = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..take]);
            self.pos += take;
            if self.pos >= self.prefix.len() {
                self.prefix.clear();
                self.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

fn parse_http_response_head(raw: &[u8]) -> Result<(u16, Vec<(String, String)>), String> {
    let text = String::from_utf8_lossy(raw);
    let mut lines = text.split("\r\n");
    let status_line = lines.next().ok_or_else(|| "empty status line".to_string())?;
    let mut parts = status_line.split_whitespace();
    let proto = parts
        .next()
        .ok_or_else(|| "missing HTTP version".to_string())?;
    if !proto.starts_with("HTTP/") {
        return Err(format!("invalid HTTP protocol '{proto}'"));
    }
    let code_str = parts
        .next()
        .ok_or_else(|| "missing HTTP status code".to_string())?;
    let status: u16 = code_str
        .parse()
        .map_err(|_| format!("invalid HTTP status code '{code_str}'"))?;

    let mut headers = Vec::new();
    for line in lines {
        let trimmed = line.trim_end_matches('\r');
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    Ok((status, headers))
}
