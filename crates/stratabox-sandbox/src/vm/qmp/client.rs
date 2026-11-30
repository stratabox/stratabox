//! QEMU Machine Protocol (QMP) Unix domain socket client and greeting/capability handshake.

use crate::common::uds::{connect_unix_stream_any_path, is_transient_uds_connect_error};
use serde_json::{json, Value};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;
use std::time::{Duration, Instant};
use stratabox_proto::error::{ApiError, ApiResult};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Child;

enum QmpHandshakeError {
    TransientIo(io::Error),
    Protocol(ApiError),
}

fn read_qemu_log_tail(explicit_log: Option<&Path>, qmp_sock: &Path) -> String {
    let candidate = explicit_log
        .map(Path::to_path_buf)
        .or_else(|| qmp_sock.parent().map(|d| d.join("qemu.log")));
    let Some(path) = candidate else {
        return String::new();
    };
    let Ok(mut f) = File::open(&path) else {
        return String::new();
    };
    if let Ok(meta) = f.metadata() {
        let start = meta.len().saturating_sub(2048);
        let _ = f.seek(SeekFrom::Start(start));
    }
    let mut buf = Vec::with_capacity(2048);
    if f.read_to_end(&mut buf).is_err() || buf.is_empty() {
        return String::new();
    }
    String::from_utf8_lossy(&buf).trim().to_string()
}

fn check_qemu_child_alive(
    child: &mut Option<&mut Child>,
    qmp_sock: &Path,
    qemu_log_path: Option<&Path>,
) -> ApiResult<()> {
    if let Some(c) = child.as_deref_mut() {
        if let Ok(Some(st)) = c.try_wait() {
            let tail = read_qemu_log_tail(qemu_log_path, qmp_sock);
            let msg = if tail.is_empty() {
                format!(
                    "QEMU exited early ({st}) while waiting for QMP socket {}",
                    qmp_sock.display()
                )
            } else {
                format!(
                    "QEMU exited early ({st}) while waiting for QMP socket {} (qemu.log='{}')",
                    qmp_sock.display(),
                    tail
                )
            };
            return Err(ApiError::sandbox_failed(msg));
        }
    }
    Ok(())
}

pub(crate) struct QmpClient {
    reader: BufReader<tokio::net::UnixStream>,
}

impl QmpClient {
    /// Connect to `qmp_sock` and complete the QMP greeting + `qmp_capabilities` handshake within
    /// `timeout`, retrying transient `ENOENT` / `bind()`-before-`listen()` `ECONNREFUSED` /
    /// `EAGAIN` / `EINTR` / early reset conditions while polling `child` for premature QEMU exit.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) async fn connect_until_ready(
        child: Option<&mut Child>,
        qmp_sock: &Path,
        timeout: Duration,
    ) -> ApiResult<Self> {
        Self::connect_until_ready_with_log(child, qmp_sock, None, timeout).await
    }

    pub(crate) async fn connect_until_ready_with_log(
        mut child: Option<&mut Child>,
        qmp_sock: &Path,
        qemu_log_path: Option<&Path>,
        timeout: Duration,
    ) -> ApiResult<Self> {
        let started = Instant::now();
        let deadline = started + timeout;
        let mut attempts = 0u32;
        let mut last_err = io::Error::new(io::ErrorKind::NotFound, "QMP socket not ready");

        loop {
            check_qemu_child_alive(&mut child, qmp_sock, qemu_log_path)?;

            if attempts > 0 && Instant::now() >= deadline {
                break;
            }
            attempts += 1;

            match connect_unix_stream_any_path(qmp_sock).await {
                Ok(stream) => {
                    let step_timeout = deadline
                        .saturating_duration_since(Instant::now())
                        .max(Duration::from_millis(50));
                    match Self::handshake_on_stream(stream, step_timeout).await {
                        Ok(client) => return Ok(client),
                        Err(QmpHandshakeError::Protocol(api_err)) => {
                            check_qemu_child_alive(&mut child, qmp_sock, qemu_log_path)?;
                            return Err(api_err);
                        }
                        Err(QmpHandshakeError::TransientIo(io_err)) => {
                            last_err = io_err;
                        }
                    }
                }
                Err(io_err) => {
                    if !is_transient_uds_connect_error(&io_err) {
                        check_qemu_child_alive(&mut child, qmp_sock, qemu_log_path)?;
                        return Err(ApiError::internal(format!(
                            "failed connecting to QEMU QMP socket {} after {}ms: {io_err}",
                            qmp_sock.display(),
                            started.elapsed().as_millis()
                        )));
                    }
                    last_err = io_err;
                }
            }

            check_qemu_child_alive(&mut child, qmp_sock, qemu_log_path)?;

            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let sleep_dur = Duration::from_millis(15).min(deadline.saturating_duration_since(now));
            tokio::time::sleep(sleep_dur).await;
        }

        check_qemu_child_alive(&mut child, qmp_sock, qemu_log_path)?;

        Err(ApiError::timeout(format!(
            "timed out after {}ms connecting to QEMU QMP socket {}: {last_err}",
            started.elapsed().as_millis(),
            qmp_sock.display()
        )))
    }

    async fn handshake_on_stream(
        stream: tokio::net::UnixStream,
        step_timeout: Duration,
    ) -> Result<Self, QmpHandshakeError> {
        tokio::time::timeout(step_timeout, async {
            let mut client = Self {
                reader: BufReader::new(stream),
            };

            let mut greeting_line = String::new();
            let n = client
                .reader
                .read_line(&mut greeting_line)
                .await
                .map_err(QmpHandshakeError::TransientIo)?;
            if n == 0 {
                return Err(QmpHandshakeError::TransientIo(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "QMP socket closed before greeting",
                )));
            }
            let _greeting: Value = serde_json::from_str(&greeting_line).map_err(|e| {
                QmpHandshakeError::Protocol(ApiError::internal(format!(
                    "invalid QMP JSON '{greeting_line}': {e}"
                )))
            })?;

            let mut wire = serde_json::to_vec(&json!({ "execute": "qmp_capabilities" })).unwrap();
            wire.push(b'\n');
            client
                .reader
                .get_mut()
                .write_all(&wire)
                .await
                .map_err(QmpHandshakeError::TransientIo)?;
            client
                .reader
                .get_mut()
                .flush()
                .await
                .map_err(QmpHandshakeError::TransientIo)?;

            loop {
                let mut resp_line = String::new();
                let nr = client
                    .reader
                    .read_line(&mut resp_line)
                    .await
                    .map_err(QmpHandshakeError::TransientIo)?;
                if nr == 0 {
                    return Err(QmpHandshakeError::TransientIo(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "QMP socket closed during qmp_capabilities handshake",
                    )));
                }
                let resp: Value = serde_json::from_str(&resp_line).map_err(|e| {
                    QmpHandshakeError::Protocol(ApiError::internal(format!(
                        "invalid QMP JSON '{resp_line}': {e}"
                    )))
                })?;
                if resp.get("event").is_some() {
                    continue;
                }
                if let Some(err) = resp.get("error") {
                    return Err(QmpHandshakeError::Protocol(ApiError::internal(format!(
                        "QMP command 'qmp_capabilities' returned error: {err}"
                    ))));
                }
                break;
            }

            Ok(client)
        })
        .await
        .map_err(|_| {
            QmpHandshakeError::TransientIo(io::Error::new(
                io::ErrorKind::TimedOut,
                "QMP greeting/capabilities handshake timed out",
            ))
        })?
    }

    async fn read_json_message(&mut self, skip_events: bool) -> ApiResult<Value> {
        loop {
            let mut line = String::new();
            let n = tokio::time::timeout(Duration::from_secs(10), self.reader.read_line(&mut line))
                .await
                .map_err(|_| ApiError::timeout("QMP read timed out"))?
                .map_err(|e| ApiError::internal(format!("QMP read error: {e}")))?;
            if n == 0 {
                return Err(ApiError::sandbox_failed("QMP socket closed unexpectedly"));
            }
            let val: Value = serde_json::from_str(&line)
                .map_err(|e| ApiError::internal(format!("invalid QMP JSON '{line}': {e}")))?;
            if skip_events && val.get("event").is_some() {
                continue;
            }
            return Ok(val);
        }
    }

    pub(crate) async fn execute(&mut self, cmd: &str, args: Option<Value>) -> ApiResult<Value> {
        let payload = match args {
            Some(a) => json!({ "execute": cmd, "arguments": a }),
            None => json!({ "execute": cmd }),
        };
        let mut wire = serde_json::to_vec(&payload).unwrap();
        wire.push(b'\n');
        self.reader
            .get_mut()
            .write_all(&wire)
            .await
            .map_err(|e| ApiError::internal(format!("QMP write '{cmd}' failed: {e}")))?;
        self.reader
            .get_mut()
            .flush()
            .await
            .map_err(|e| ApiError::internal(format!("QMP flush '{cmd}' failed: {e}")))?;

        let resp = self.read_json_message(true).await?;
        if let Some(err) = resp.get("error") {
            return Err(ApiError::internal(format!(
                "QMP command '{cmd}' returned error: {err}"
            )));
        }
        Ok(resp.get("return").cloned().unwrap_or(Value::Null))
    }
}
