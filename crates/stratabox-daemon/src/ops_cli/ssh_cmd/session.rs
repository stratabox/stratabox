//! WebSocket PTY dialer (with standalone `EdgeDaemon` fallback) and full-duplex session loop
//! built over `stratabox_proto::ws`.

use super::raw_term::SshInputEvent;
use super::{build_pty_query_string, SshArgs};
use anyhow::{bail, Context, Result};
use std::io;
use std::time::Duration;
use stratabox_proto::error::ApiError;
use stratabox_proto::models::{
    PtyWsClientControl, PtyWsServerControl, DEFAULT_PTY_COLS, DEFAULT_PTY_ROWS,
};
use stratabox_proto::ws::{
    client_http11_ws_handshake, read_ws_frame, write_ws_frame, PrefixedReader, WsHandshakeError,
    WsOpcode, MAX_WS_FRAME_BYTES,
};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::mpsc;

const WS_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

pub(super) struct WsClientStream {
    tcp: TcpStream,
    coalesced: Vec<u8>,
}

enum DialAttempt {
    Connected(WsClientStream),
    Unmatched404,
    HttpError(u16, String),
}

/// Testable core WebSocket PTY session driver taking an explicit event schedule and output buffer.
pub async fn run_ssh_session_headless(
    args: &SshArgs,
    mut input_events: Vec<(Duration, Vec<u8>)>,
    resize_events: Vec<(Duration, u16, u16)>,
) -> Result<(Vec<u8>, i32)> {
    args.validate()?;
    let cols = args.cols.unwrap_or(DEFAULT_PTY_COLS).max(1);
    let rows = args.rows.unwrap_or(DEFAULT_PTY_ROWS).max(1);
    let use_pty = if args.force_tty {
        true
    } else if args.no_tty {
        false
    } else {
        args.cmd.is_empty()
    };

    let ws_conn = connect_pty_websocket(args, cols, rows, use_pty).await?;
    let (tx, rx) = mpsc::unbounded_channel::<SshInputEvent>();

    let has_inputs = !input_events.is_empty();
    let send_eof_after = !use_pty;
    tokio::spawn(async move {
        for (delay, c, r) in resize_events {
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            if tx.send(SshInputEvent::Resize { cols: c, rows: r }).is_err() {
                return;
            }
        }
        for (delay, bytes) in input_events.drain(..) {
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            if tx.send(SshInputEvent::Stdin(bytes)).is_err() {
                return;
            }
        }
        if send_eof_after || has_inputs {
            let _ = tx.send(SshInputEvent::StdinEof);
        }
    });

    let mut captured = Vec::new();
    let code = drive_ssh_ws_loop(ws_conn, rx, &mut captured).await?;
    Ok((captured, code))
}

pub(super) async fn drive_ssh_ws_loop<W: io::Write>(
    ws_conn: WsClientStream,
    mut in_rx: mpsc::UnboundedReceiver<SshInputEvent>,
    stdout_writer: &mut W,
) -> Result<i32> {
    let WsClientStream { tcp, coalesced } = ws_conn;
    let (tcp_rx, mut tcp_tx) = tcp.into_split();
    let mut reader = PrefixedReader::new(tcp_rx, coalesced);

    let (ws_tx, mut ws_rx) = mpsc::channel(64);
    let reader_task = tokio::spawn(async move {
        loop {
            let res = read_ws_frame(&mut reader).await;
            let is_end = matches!(res, Ok(None) | Err(_));
            if ws_tx.send(res).await.is_err() || is_end {
                break;
            }
        }
    });

    let mut frag_opcode: Option<WsOpcode> = None;
    let mut frag_buf: Vec<u8> = Vec::new();
    let mut remote_exit_code: Option<i32> = None;
    let mut remote_err_msg: Option<String> = None;
    let mut input_open = true;

    loop {
        tokio::select! {
            maybe_in = in_rx.recv(), if input_open => {
                match maybe_in {
                    Some(SshInputEvent::Stdin(bytes)) => {
                        if !bytes.is_empty()
                            && write_ws_frame(&mut tcp_tx, true, WsOpcode::Binary, &bytes, true).await.is_err()
                        {
                            break;
                        }
                    }
                    Some(SshInputEvent::StdinEof) => {
                        let eof_json = serde_json::to_string(&PtyWsClientControl::Eof)?;
                        let _ = write_ws_frame(&mut tcp_tx, true, WsOpcode::Text, eof_json.as_bytes(), true).await;
                    }
                    Some(SshInputEvent::Resize { cols, rows }) => {
                        let resize_json = serde_json::to_string(&PtyWsClientControl::Resize { cols, rows })?;
                        if write_ws_frame(&mut tcp_tx, true, WsOpcode::Text, resize_json.as_bytes(), true).await.is_err() {
                            break;
                        }
                    }
                    Some(SshInputEvent::Signal(sig)) => {
                        let sig_json = serde_json::to_string(&PtyWsClientControl::Signal { signal: sig })?;
                        let _ = write_ws_frame(&mut tcp_tx, true, WsOpcode::Text, sig_json.as_bytes(), true).await;
                    }
                    None => {
                        input_open = false;
                    }
                }
            }
            ws_item = ws_rx.recv() => {
                let Some(ws_res) = ws_item else {
                    break;
                };
                let Some(frame) = ws_res.context("WebSocket stream read error")? else {
                    break;
                };
                match frame.opcode {
                    WsOpcode::Ping => {
                        let _ = write_ws_frame(&mut tcp_tx, true, WsOpcode::Pong, &frame.payload, true).await;
                    }
                    WsOpcode::Pong => {}
                    WsOpcode::Close => {
                        let _ = write_ws_frame(&mut tcp_tx, true, WsOpcode::Close, &[], true).await;
                        break;
                    }
                    WsOpcode::Binary => {
                        if frag_opcode.is_some() {
                            bail!("received new Binary frame while fragmented message was incomplete");
                        }
                        if frame.fin {
                            stdout_writer.write_all(&frame.payload)?;
                            stdout_writer.flush()?;
                        } else {
                            frag_opcode = Some(WsOpcode::Binary);
                            frag_buf = frame.payload;
                        }
                    }
                    WsOpcode::Text => {
                        if frag_opcode.is_some() {
                            bail!("received new Text frame while fragmented message was incomplete");
                        }
                        if frame.fin {
                            if handle_server_text_control(
                                &frame.payload,
                                &mut remote_exit_code,
                                &mut remote_err_msg,
                            ) {
                                let _ = write_ws_frame(&mut tcp_tx, true, WsOpcode::Close, &[], true).await;
                                break;
                            }
                        } else {
                            frag_opcode = Some(WsOpcode::Text);
                            frag_buf = frame.payload;
                        }
                    }
                    WsOpcode::Continuation => {
                        if frag_opcode.is_none() {
                            bail!("received orphan WebSocket Continuation frame");
                        }
                        if frag_buf.len().saturating_add(frame.payload.len()) > MAX_WS_FRAME_BYTES {
                            bail!("fragmented WebSocket message exceeds maximum size ({MAX_WS_FRAME_BYTES} bytes)");
                        }
                        frag_buf.extend_from_slice(&frame.payload);
                        if frame.fin {
                            let Some(op) = frag_opcode.take() else {
                                break;
                            };
                            let full = std::mem::take(&mut frag_buf);
                            if op == WsOpcode::Binary {
                                stdout_writer.write_all(&full)?;
                                stdout_writer.flush()?;
                            } else if handle_server_text_control(
                                &full,
                                &mut remote_exit_code,
                                &mut remote_err_msg,
                            ) {
                                let _ = write_ws_frame(&mut tcp_tx, true, WsOpcode::Close, &[], true).await;
                                break;
                            }
                        }
                    }
                    WsOpcode::Other(_) => {}
                }
            }
        }
    }

    reader_task.abort();
    let _ = tcp_tx.shutdown().await;

    if let Some(err_msg) = remote_err_msg {
        bail!("remote PTY error: {err_msg}");
    }
    Ok(remote_exit_code.unwrap_or(0))
}

/// Returns `true` if a terminal `{"type":"exit",...}` or `{"type":"error",...}` frame arrived.
fn handle_server_text_control(
    payload: &[u8],
    exit_code: &mut Option<i32>,
    err_msg: &mut Option<String>,
) -> bool {
    let Ok(text) = std::str::from_utf8(payload) else {
        return false;
    };
    match serde_json::from_str::<PtyWsServerControl>(text) {
        Ok(PtyWsServerControl::Exit { exit_code: code }) => {
            *exit_code = Some(code);
            true
        }
        Ok(PtyWsServerControl::Error { message }) => {
            *err_msg = Some(message);
            true
        }
        Err(_) => false,
    }
}

pub(super) async fn connect_pty_websocket(
    args: &SshArgs,
    cols: u16,
    rows: u16,
    pty: bool,
) -> Result<WsClientStream> {
    let normalized_ep = normalize_ws_endpoint(&args.endpoint);
    let parsed = reqwest::Url::parse(&normalized_ep)
        .with_context(|| format!("invalid endpoint URL '{}'", args.endpoint))?;
    if parsed.scheme() == "https" {
        bail!("TLS WebSocket ('wss://') is not supported by direct TcpStream client; use HTTP local/VPC endpoint");
    }
    let host = parsed
        .host_str()
        .with_context(|| format!("endpoint '{}' missing host", args.endpoint))?
        .to_string();
    let port = parsed.port_or_known_default().unwrap_or(80);
    let host_header = match parsed.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.clone(),
    };

    let query = build_pty_query_string(args, cols, rows, pty);
    let public_path = format!("/v1/sandboxes/{}/pty?{query}", args.sandbox_id);

    match dial_ws_once(&host, port, &host_header, &public_path, &args.token).await? {
        DialAttempt::Connected(s) => Ok(s),
        DialAttempt::Unmatched404 => {
            // Standalone `EdgeDaemon` fallback (`/v1/edge/sandboxes/{id}/pty`).
            let edge_path = format!("/v1/edge/sandboxes/{}/pty?{query}", args.sandbox_id);
            match dial_ws_once(&host, port, &host_header, &edge_path, &args.token).await? {
                DialAttempt::Connected(s) => Ok(s),
                DialAttempt::Unmatched404 => {
                    bail!("GET {public_path} returned HTTP 404 Not Found")
                }
                DialAttempt::HttpError(code, body) => {
                    bail!("GET {edge_path} returned HTTP {code}: {body}")
                }
            }
        }
        DialAttempt::HttpError(code, body) => {
            bail!("GET {public_path} returned HTTP {code}: {body}")
        }
    }
}

fn normalize_ws_endpoint(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    if let Some(rest) = trimmed.strip_prefix("ws://") {
        format!("http://{rest}")
    } else if let Some(rest) = trimmed.strip_prefix("wss://") {
        format!("https://{rest}")
    } else {
        trimmed.to_string()
    }
}

async fn dial_ws_once(
    host: &str,
    port: u16,
    host_header: &str,
    path_and_query: &str,
    token: &str,
) -> Result<DialAttempt> {
    let mut tcp = tokio::time::timeout(WS_CONNECT_TIMEOUT, TcpStream::connect((host, port)))
        .await
        .with_context(|| format!("timed out connecting to {host}:{port}"))?
        .with_context(|| format!("failed connecting to {host}:{port}"))?;
    let _ = tcp.set_nodelay(true);

    let auth_val = format!("Bearer {}", token.trim());
    let extra: Vec<(&str, &str)> = if token.trim().is_empty() {
        Vec::new()
    } else {
        vec![("Authorization", auth_val.as_str())]
    };

    let hs_res = tokio::time::timeout(
        WS_CONNECT_TIMEOUT,
        client_http11_ws_handshake(&mut tcp, path_and_query, host_header, &extra),
    )
    .await
    .context("timed out waiting for WebSocket handshake response")?;

    match hs_res {
        Ok(hs) => Ok(DialAttempt::Connected(WsClientStream {
            tcp,
            coalesced: hs.coalesced_bytes,
        })),
        Err(WsHandshakeError::HttpStatus {
            status,
            headers,
            body,
        }) => {
            let is_json = headers.iter().any(|(k, v)| {
                k.eq_ignore_ascii_case("content-type")
                    && v.to_ascii_lowercase().contains("application/json")
            });
            if status == 404 && !is_json && body.is_empty() {
                return Ok(DialAttempt::Unmatched404);
            }
            if let Ok(api_err) = serde_json::from_slice::<ApiError>(&body) {
                return Ok(DialAttempt::HttpError(status, api_err.to_string()));
            }
            let msg = String::from_utf8_lossy(&body).trim().to_string();
            Ok(DialAttempt::HttpError(status, msg))
        }
        Err(WsHandshakeError::Protocol(msg)) => bail!("WebSocket handshake protocol error: {msg}"),
        Err(WsHandshakeError::Io(e)) => Err(e).context("WebSocket handshake I/O error"),
    }
}
