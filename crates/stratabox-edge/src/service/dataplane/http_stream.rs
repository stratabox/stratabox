//! Buffered HTTP/1.1 response header & fixed/EOF/chunked body streaming helpers over Aether
//! `TcpTunnel` streams.

use crate::state::{ActiveStreamGuard, SandboxRecord};
use axum::body::Bytes;
use std::io;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt};

pub(super) struct BufferedStream<S> {
    inner: S,
    buf: Vec<u8>,
    pos: usize,
}

impl<S: AsyncRead + Unpin> BufferedStream<S> {
    pub(super) fn new(inner: S) -> Self {
        Self {
            inner,
            buf: Vec::with_capacity(8192),
            pos: 0,
        }
    }

    pub(super) async fn read_http_head(&mut self, max_bytes: usize) -> io::Result<Vec<u8>> {
        let mut temp = [0u8; 4096];
        loop {
            if let Some((head_end, delim_len)) = find_header_end(&self.buf[self.pos..]) {
                let start = self.pos;
                let end = start + head_end;
                self.pos = end + delim_len;
                let head = self.buf[start..end].to_vec();
                self.compact_if_drained();
                return Ok(head);
            }
            if self.buf.len().saturating_sub(self.pos) > max_bytes {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "HTTP response header block exceeds maximum size",
                ));
            }
            let n = self.inner.read(&mut temp).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF before end of HTTP response headers",
                ));
            }
            self.buf.extend_from_slice(&temp[..n]);
        }
    }

    fn compact_if_drained(&mut self) {
        if self.pos >= self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        } else if self.pos >= 16 * 1024 {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
    }

    pub(super) async fn read_some(&mut self, max_len: usize) -> io::Result<Bytes> {
        if max_len == 0 {
            return Ok(Bytes::new());
        }
        if self.pos < self.buf.len() {
            let avail = (self.buf.len() - self.pos).min(max_len);
            let out = Bytes::copy_from_slice(&self.buf[self.pos..self.pos + avail]);
            self.pos += avail;
            self.compact_if_drained();
            return Ok(out);
        }
        let mut chunk = vec![0u8; max_len.min(16 * 1024)];
        let n = self.inner.read(&mut chunk).await?;
        chunk.truncate(n);
        Ok(Bytes::from(chunk))
    }

    pub(super) async fn read_exact_bytes(&mut self, mut len: usize) -> io::Result<Bytes> {
        let mut out = Vec::with_capacity(len.min(64 * 1024));
        if self.pos < self.buf.len() {
            let take = (self.buf.len() - self.pos).min(len);
            out.extend_from_slice(&self.buf[self.pos..self.pos + take]);
            self.pos += take;
            len -= take;
            self.compact_if_drained();
        }
        if len > 0 {
            let prev = out.len();
            out.resize(prev + len, 0);
            self.inner.read_exact(&mut out[prev..]).await?;
        }
        Ok(Bytes::from(out))
    }

    pub(super) async fn read_line(&mut self, max_len: usize) -> io::Result<String> {
        let mut line = Vec::new();
        let mut temp = [0u8; 512];
        loop {
            if self.pos < self.buf.len() {
                if let Some(rel_nl) = self.buf[self.pos..].iter().position(|&b| b == b'\n') {
                    line.extend_from_slice(&self.buf[self.pos..self.pos + rel_nl + 1]);
                    self.pos += rel_nl + 1;
                    self.compact_if_drained();
                    while matches!(line.last(), Some(b'\r' | b'\n')) {
                        line.pop();
                    }
                    return String::from_utf8(line)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e));
                }
                line.extend_from_slice(&self.buf[self.pos..]);
                self.pos = self.buf.len();
                self.compact_if_drained();
            }
            if line.len() > max_len {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "chunk header line too long",
                ));
            }
            let n = self.inner.read(&mut temp).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF in chunked stream",
                ));
            }
            self.buf.extend_from_slice(&temp[..n]);
        }
    }
}

fn find_header_end(buf: &[u8]) -> Option<(usize, usize)> {
    if let Some(idx) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
        return Some((idx, 4));
    }
    buf.windows(2)
        .position(|w| w == b"\n\n")
        .map(|idx| (idx, 2))
}

pub(super) fn stream_fixed_body<S>(
    reader: BufferedStream<S>,
    total_len: u64,
    record: Arc<SandboxRecord>,
    stream_guard: ActiveStreamGuard,
) -> impl futures::Stream<Item = Result<Bytes, io::Error>> + Send
where
    S: AsyncRead + Unpin + Send + 'static,
{
    futures::stream::unfold(
        (reader, total_len, record, stream_guard),
        |(mut rdr, rem, rec, guard)| async move {
            if rem == 0 {
                return None;
            }
            let step = (rem.min(32 * 1024)) as usize;
            match rdr.read_some(step).await {
                Ok(bytes) if bytes.is_empty() => None,
                Ok(bytes) => {
                    rec.touch_active();
                    let next_rem = rem.saturating_sub(bytes.len() as u64);
                    Some((Ok(bytes), (rdr, next_rem, rec, guard)))
                }
                Err(e) => Some((Err(e), (rdr, 0, rec, guard))),
            }
        },
    )
}

pub(super) fn stream_eof_body<S>(
    reader: BufferedStream<S>,
    record: Arc<SandboxRecord>,
    stream_guard: ActiveStreamGuard,
) -> impl futures::Stream<Item = Result<Bytes, io::Error>> + Send
where
    S: AsyncRead + Unpin + Send + 'static,
{
    futures::stream::unfold(
        (reader, false, record, stream_guard),
        |(mut rdr, done, rec, guard)| async move {
            if done {
                return None;
            }
            match rdr.read_some(32 * 1024).await {
                Ok(bytes) if bytes.is_empty() => None,
                Ok(bytes) => {
                    rec.touch_active();
                    Some((Ok(bytes), (rdr, false, rec, guard)))
                }
                Err(e) => Some((Err(e), (rdr, true, rec, guard))),
            }
        },
    )
}

pub(super) fn stream_chunked_body<S>(
    reader: BufferedStream<S>,
    record: Arc<SandboxRecord>,
    stream_guard: ActiveStreamGuard,
) -> impl futures::Stream<Item = Result<Bytes, io::Error>> + Send
where
    S: AsyncRead + Unpin + Send + 'static,
{
    futures::stream::unfold(
        (reader, false, record, stream_guard),
        |(mut rdr, done, rec, guard)| async move {
            if done {
                return None;
            }
            let size_line = match rdr.read_line(1024).await {
                Ok(l) => l,
                Err(e) => return Some((Err(e), (rdr, true, rec, guard))),
            };
            let hex_part = size_line.split(';').next().unwrap_or("").trim();
            let chunk_len = match usize::from_str_radix(hex_part, 16) {
                Ok(n) => n,
                Err(e) => {
                    return Some((
                        Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("invalid chunk size '{hex_part}': {e}"),
                        )),
                        (rdr, true, rec, guard),
                    ));
                }
            };
            if chunk_len == 0 {
                while let Ok(trailer) = rdr.read_line(4096).await {
                    if trailer.is_empty() {
                        break;
                    }
                }
                return None;
            }
            let payload = match rdr.read_exact_bytes(chunk_len).await {
                Ok(b) => b,
                Err(e) => return Some((Err(e), (rdr, true, rec, guard))),
            };
            let _ = rdr.read_line(16).await;
            rec.touch_active();
            Some((Ok(payload), (rdr, false, rec, guard)))
        },
    )
}
