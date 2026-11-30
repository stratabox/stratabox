//! Firecracker `--api-sock` HTTP/1.1 client (`micro_http` keep-alive safe) and host-side
//! `vsock.sock` UDS multiplexer (`"CONNECT <port>\n"` -> `"OK <ephemeral_port>\n"`).

use crate::common::aether_ready::wait_for_aether_ping_ready;
use crate::common::uds::{connect_unix_stream_any_path, is_transient_uds_connect_error};
use serde_json::Value;
use std::io;
use std::path::Path;
use std::time::{Duration, Instant};
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::traits::BoxedAetherStream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Child;

/// Default upper bound for Firecracker host-side vsock UDS connect + `"CONNECT <port>\n"` /
/// `"OK <port>\n"` handshake so a stalled guest cannot block callers indefinitely.
pub const DEFAULT_FC_VSOCK_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Default upper bound for connecting to Firecracker's `--api-sock` across transient startup
/// `ENOENT`, `bind()`-before-`listen()` `ECONNREFUSED`, and backlog `EAGAIN` windows.
pub(crate) const DEFAULT_FC_API_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Connect to in-guest `aether` through Firecracker's host-side `vsock` Unix Domain Socket
/// multiplexer (`"CONNECT <port>\n"` -> `"OK <host_ephemeral_port>\n"`), bounded by `timeout`.
///
/// Reads the ASCII handshake response one byte at a time up to `'\n'` so no bytes of the
/// subsequent binary `RpcResponseFrame` stream are consumed.
pub async fn connect_firecracker_vsock_uds_with_timeout(
    vsock_uds_path: &Path,
    port: u32,
    timeout: Duration,
) -> io::Result<tokio::net::UnixStream> {
    tokio::time::timeout(timeout, async {
        let mut stream = {
            let mut attempts = 0u32;
            loop {
                match connect_unix_stream_any_path(vsock_uds_path).await {
                    Ok(s) => break s,
                    Err(e)
                        if attempts < 20
                            && (matches!(
                                e.kind(),
                                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                            ) || matches!(
                                e.raw_os_error(),
                                Some(libc::EAGAIN | libc::EINTR)
                            )) =>
                    {
                        attempts += 1;
                        tokio::time::sleep(Duration::from_millis(2)).await;
                    }
                    Err(e) => return Err(e),
                }
            }
        };
        let cmd = format!("CONNECT {port}\n");
        stream.write_all(cmd.as_bytes()).await?;
        stream.flush().await?;

        let mut line = Vec::with_capacity(32);
        let mut byte = [0u8; 1];
        loop {
            let n = stream.read(&mut byte).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "EOF before Firecracker vsock OK handshake",
                ));
            }
            line.push(byte[0]);
            if byte[0] == b'\n' {
                break;
            }
            if line.len() > 128 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Firecracker vsock handshake header exceeded 128 bytes",
                ));
            }
        }

        let reply = String::from_utf8_lossy(&line);
        if !reply.starts_with("OK ") {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!(
                    "Firecracker vsock rejected CONNECT {port}: {}",
                    reply.trim()
                ),
            ));
        }
        Ok(stream)
    })
    .await
    .map_err(|_| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            format!(
                "timed out after {}ms waiting for Firecracker vsock CONNECT {port} handshake",
                timeout.as_millis()
            ),
        )
    })?
}

/// Connect to in-guest `aether` through Firecracker's host-side `vsock` UDS multiplexer using
/// [`DEFAULT_FC_VSOCK_CONNECT_TIMEOUT`].
pub async fn connect_firecracker_vsock_uds(
    vsock_uds_path: &Path,
    port: u32,
) -> io::Result<tokio::net::UnixStream> {
    connect_firecracker_vsock_uds_with_timeout(
        vsock_uds_path,
        port,
        DEFAULT_FC_VSOCK_CONNECT_TIMEOUT,
    )
    .await
}

pub async fn connect_firecracker_aether(
    vsock_uds_path: &Path,
    port: u32,
) -> ApiResult<BoxedAetherStream> {
    let stream = connect_firecracker_vsock_uds(vsock_uds_path, port)
        .await
        .map_err(|e| {
            let msg = format!(
                "failed connecting to Firecracker vsock UDS {}:{port}: {e}",
                vsock_uds_path.display()
            );
            if e.kind() == io::ErrorKind::TimedOut {
                ApiError::timeout(msg)
            } else {
                ApiError::sandbox_failed(msg)
            }
        })?;
    Ok(Box::new(stream))
}

fn check_fc_child_alive(
    child: &mut Option<&mut Child>,
    api_sock: &Path,
    last_err: Option<&io::Error>,
) -> ApiResult<()> {
    if let Some(c) = child.as_deref_mut() {
        if let Ok(Some(st)) = c.try_wait() {
            let msg = match last_err {
                Some(e) => format!(
                    "Firecracker exited early ({st}) while waiting for API socket {} ({e})",
                    api_sock.display()
                ),
                None => format!(
                    "Firecracker exited early ({st}) while waiting for API socket {}",
                    api_sock.display()
                ),
            };
            return Err(ApiError::sandbox_failed(msg));
        }
    }
    Ok(())
}

/// Connect to Firecracker's `--api-sock` within `timeout`, retrying transient `ENOENT`,
/// `bind()`-before-`listen()` `ECONNREFUSED`, `EAGAIN`, and `EINTR` without ever opening
/// empty probe connections on Firecracker's single-threaded `micro_http` server.
async fn connect_fc_api_stream(
    mut child: Option<&mut Child>,
    api_sock: &Path,
    timeout: Duration,
) -> ApiResult<tokio::net::UnixStream> {
    let started = Instant::now();
    let deadline = started + timeout;
    let mut attempts = 0u32;
    let mut last_err = io::Error::new(io::ErrorKind::NotFound, "Firecracker API socket not ready");

    loop {
        check_fc_child_alive(&mut child, api_sock, None)?;

        if attempts > 0 && Instant::now() >= deadline {
            break;
        }
        attempts += 1;

        match connect_unix_stream_any_path(api_sock).await {
            Ok(stream) => return Ok(stream),
            Err(err) => {
                if !is_transient_uds_connect_error(&err) {
                    check_fc_child_alive(&mut child, api_sock, Some(&err))?;
                    return Err(ApiError::internal(format!(
                        "failed connecting to Firecracker API socket {}: {err}",
                        api_sock.display()
                    )));
                }
                last_err = err;
            }
        }

        check_fc_child_alive(&mut child, api_sock, Some(&last_err))?;

        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let sleep_dur = Duration::from_millis(10).min(deadline.saturating_duration_since(now));
        tokio::time::sleep(sleep_dur).await;
    }

    check_fc_child_alive(&mut child, api_sock, Some(&last_err))?;

    Err(ApiError::timeout(format!(
        "timed out after {}ms connecting to Firecracker API socket {}: {last_err}",
        started.elapsed().as_millis(),
        api_sock.display()
    )))
}

/// Send a single HTTP/1.1 request over Firecracker's `--api-sock`.
///
/// Firecracker's `micro_http` server keeps connections open (`Connection: keep-alive`) and omits
/// `Content-Length` on `204 No Content`. We read byte-by-byte until `\r\n\r\n`, immediately
/// return empty body on `204`/`1xx`/`304`, and otherwise `read_exact` `Content-Length` bytes.
pub(crate) async fn fc_api_request(
    api_sock: &Path,
    method: &str,
    uri_path: &str,
    body: &Value,
) -> ApiResult<(u16, String)> {
    fc_api_request_with_child(
        None,
        api_sock,
        DEFAULT_FC_API_CONNECT_TIMEOUT,
        method,
        uri_path,
        body,
    )
    .await
}

pub(crate) async fn fc_api_request_with_child(
    child: Option<&mut Child>,
    api_sock: &Path,
    connect_timeout: Duration,
    method: &str,
    uri_path: &str,
    body: &Value,
) -> ApiResult<(u16, String)> {
    let payload = serde_json::to_vec(body).map_err(|e| ApiError::internal(e.to_string()))?;
    let mut stream = connect_fc_api_stream(child, api_sock, connect_timeout).await?;

    let req_head = format!(
        "{method} {uri_path} HTTP/1.1\r\n\
         Host: localhost\r\n\
         Accept: application/json\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\r\n",
        payload.len()
    );

    let io_fut = async {
        stream.write_all(req_head.as_bytes()).await?;
        stream.write_all(&payload).await?;
        stream.flush().await?;

        let mut hdr = Vec::with_capacity(256);
        let mut b = [0u8; 1];
        while !hdr.ends_with(b"\r\n\r\n") {
            let n = stream.read(&mut b).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF reading Firecracker HTTP headers",
                ));
            }
            hdr.push(b[0]);
            if hdr.len() > 16 * 1024 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Firecracker HTTP header exceeded 16 KiB",
                ));
            }
        }

        let hdr_str = String::from_utf8_lossy(&hdr);
        let mut lines = hdr_str.lines();
        let status = lines
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(500);

        if status == 204 || status == 304 || (100..200).contains(&status) {
            return Ok::<(u16, String), io::Error>((status, String::new()));
        }

        let mut content_len = 0usize;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("content-length") {
                    content_len = v.trim().parse::<usize>().unwrap_or(0);
                }
            }
        }

        if content_len == 0 {
            return Ok((status, String::new()));
        }

        let mut resp_buf = vec![0u8; content_len];
        stream.read_exact(&mut resp_buf).await?;
        Ok((status, String::from_utf8_lossy(&resp_buf).into_owned()))
    };

    tokio::time::timeout(Duration::from_secs(20), io_fut)
        .await
        .map_err(|_| ApiError::timeout(format!("Firecracker API {method} {uri_path} timed out")))?
        .map_err(|e| {
            ApiError::internal(format!(
                "Firecracker API {method} {uri_path} I/O error: {e}"
            ))
        })
}

pub(crate) async fn fc_expect_2xx(
    api_sock: &Path,
    method: &str,
    uri_path: &str,
    body: Value,
) -> ApiResult<()> {
    let (status, resp_body) = fc_api_request(api_sock, method, uri_path, &body).await?;
    if (200..300).contains(&status) {
        Ok(())
    } else {
        Err(ApiError::internal(format!(
            "Firecracker API {method} {uri_path} failed with HTTP {status}: {}",
            resp_body.trim()
        )))
    }
}

pub(crate) async fn fc_expect_2xx_with_child(
    child: Option<&mut Child>,
    api_sock: &Path,
    connect_timeout: Duration,
    method: &str,
    uri_path: &str,
    body: Value,
) -> ApiResult<()> {
    let (status, resp_body) =
        fc_api_request_with_child(child, api_sock, connect_timeout, method, uri_path, &body)
            .await?;
    if (200..300).contains(&status) {
        Ok(())
    } else {
        Err(ApiError::internal(format!(
            "Firecracker API {method} {uri_path} failed with HTTP {status}: {}",
            resp_body.trim()
        )))
    }
}

pub(crate) async fn wait_for_fc_vsock_ready(
    child: &mut Child,
    vsock_uds_path: &Path,
    port: u32,
    timeout_ms: u64,
) -> ApiResult<()> {
    let vsock_owned = vsock_uds_path.to_path_buf();
    let timeout_prefix = format!("Firecracker guest vsock {port}");
    wait_for_aether_ping_ready(
        timeout_ms,
        Duration::from_millis(15),
        Duration::from_millis(1_500),
        "microvm booting",
        &timeout_prefix,
        |last_err| {
            if let Ok(Some(st)) = child.try_wait() {
                return Err(ApiError::sandbox_failed(format!(
                    "Firecracker exited prematurely with status {st} ({last_err})"
                )));
            }
            Ok(())
        },
        |step_timeout| {
            let p = vsock_owned.clone();
            async move {
                match connect_firecracker_vsock_uds_with_timeout(&p, port, step_timeout).await {
                    Err(e) if e.kind() == io::ErrorKind::NotFound => None,
                    other => Some(other),
                }
            }
        },
    )
    .await
}
