//! RFC 6455 WebSocket upgrade & bidirectional frame bridge over `TcpTunnel`, delegating
//! handshake, masking, and framing to `stratabox_proto::ws`.

use super::attach_auto_resume_headers;
use super::port_tunnel::{is_hop_by_hop_header, sanitize_header_line_val};
use crate::service::AutoResumeOutcome;
use crate::state::{ActiveStreamGuard, SandboxRecord};
use axum::body::Body;
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::http::header::{HeaderMap, HeaderName, HeaderValue};
use axum::http::StatusCode;
use axum::response::Response;
use futures::{SinkExt, StreamExt};
use std::sync::Arc;
use stratabox_proto::routes::{HEADER_FORWARD_HOST, HEADER_FORWARD_URI};
use stratabox_proto::ws::{
    client_http11_ws_handshake, read_ws_frame, write_ws_frame, PrefixedReader, WsHandshakeError,
    WsOpcode, MAX_WS_FRAME_BYTES,
};
use stratabox_proto::{ApiError, ApiResult, BoxedAetherStream};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

#[allow(clippy::too_many_arguments)]
pub(super) async fn upgrade_and_bridge_port_ws(
    mut ws: WebSocketUpgrade,
    mut aether_stream: BoxedAetherStream,
    target_uri: &str,
    target_host: &str,
    client_headers: &HeaderMap,
    record: Arc<SandboxRecord>,
    stream_guard: ActiveStreamGuard,
    outcome: AutoResumeOutcome,
    edge_id: &str,
) -> ApiResult<Response> {
    let mut forwarded = Vec::new();
    for (name, val) in client_headers {
        let lower = name.as_str().to_ascii_lowercase();
        if is_hop_by_hop_header(&lower)
            || lower == "host"
            || lower == "sec-websocket-key"
            || lower == "sec-websocket-version"
            || lower == "sec-websocket-extensions"
            || lower == HEADER_FORWARD_URI
            || lower == HEADER_FORWARD_HOST
        {
            continue;
        }
        if let Ok(v_str) = val.to_str() {
            if sanitize_header_line_val(v_str).is_some() {
                forwarded.push((name.as_str(), v_str));
            }
        }
    }

    match client_http11_ws_handshake(&mut aether_stream, target_uri, target_host, &forwarded).await
    {
        Ok(ok) => {
            if let Some(proto) = ok.selected_protocol {
                ws = ws.protocols([proto]);
            }
            let coalesced = ok.coalesced_bytes;
            let mut resp = ws.on_upgrade(move |client_ws| {
                bridge_axum_ws_and_upstream(
                    client_ws,
                    aether_stream,
                    coalesced,
                    record,
                    stream_guard,
                )
            });
            attach_auto_resume_headers(resp.headers_mut(), outcome);
            Ok(resp)
        }
        Err(WsHandshakeError::HttpStatus {
            status,
            headers,
            body,
        }) => {
            let status_code = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY);
            let mut resp_headers = HeaderMap::new();
            for (k, v) in &headers {
                let lower = k.to_ascii_lowercase();
                if is_hop_by_hop_header(&lower) {
                    continue;
                }
                if let (Ok(hn), Ok(hv)) = (
                    HeaderName::from_bytes(k.as_bytes()),
                    HeaderValue::from_bytes(v.as_bytes()),
                ) {
                    resp_headers.append(hn, hv);
                }
            }
            attach_auto_resume_headers(&mut resp_headers, outcome);
            let mut resp = Response::new(Body::from(body));
            *resp.status_mut() = status_code;
            *resp.headers_mut() = resp_headers;
            Ok(resp)
        }
        Err(WsHandshakeError::Io(e)) => Err(ApiError::sandbox_failed(format!(
            "failed WebSocket upgrade over sandbox port tunnel: {e}"
        ))
        .with_edge_id(edge_id)),
        Err(WsHandshakeError::Protocol(msg)) => Err(ApiError::sandbox_failed(format!(
            "malformed WebSocket upgrade response from sandbox port: {msg}"
        ))
        .with_edge_id(edge_id)),
    }
}

async fn bridge_axum_ws_and_upstream<S>(
    client_ws: WebSocket,
    upstream: S,
    coalesced_bytes: Vec<u8>,
    record: Arc<SandboxRecord>,
    _stream_guard: ActiveStreamGuard,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut client_tx, mut client_rx) = client_ws.split();
    let (upstream_rx, mut upstream_tx) = tokio::io::split(upstream);
    let mut upstream_rdr = PrefixedReader::new(upstream_rx, coalesced_bytes);

    let (u_tx, mut u_rx) = mpsc::channel(64);
    let reader_task = tokio::spawn(async move {
        loop {
            let res = read_ws_frame(&mut upstream_rdr).await;
            let is_end = matches!(res, Ok(None) | Err(_));
            if u_tx.send(res).await.is_err() || is_end {
                break;
            }
        }
    });

    let mut frag_opcode: Option<WsOpcode> = None;
    let mut frag_buf: Vec<u8> = Vec::new();

    loop {
        tokio::select! {
            c_msg = client_rx.next() => {
                match c_msg {
                    Some(Ok(Message::Text(t))) => {
                        record.touch_active();
                        if write_ws_frame(&mut upstream_tx, true, WsOpcode::Text, t.as_bytes(), true).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Binary(b))) => {
                        record.touch_active();
                        if write_ws_frame(&mut upstream_tx, true, WsOpcode::Binary, &b, true).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Ping(p))) => {
                        if write_ws_frame(&mut upstream_tx, true, WsOpcode::Ping, &p, true).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Pong(p))) => {
                        if write_ws_frame(&mut upstream_tx, true, WsOpcode::Pong, &p, true).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Close(cf))) => {
                        let mut close_payload = Vec::new();
                        if let Some(c) = cf {
                            close_payload.extend_from_slice(&c.code.to_be_bytes());
                            close_payload.extend_from_slice(c.reason.as_bytes());
                        }
                        let _ = write_ws_frame(&mut upstream_tx, true, WsOpcode::Close, &close_payload, true).await;
                        break;
                    }
                    Some(Err(_)) | None => {
                        let _ = write_ws_frame(&mut upstream_tx, true, WsOpcode::Close, &[], true).await;
                        break;
                    }
                }
            }
            u_item = u_rx.recv() => {
                let Some(frame) = (match u_item {
                    Some(Ok(opt)) => opt,
                    Some(Err(_)) | None => break,
                }) else {
                    break;
                };
                match frame.opcode {
                    WsOpcode::Ping => {
                        let _ = write_ws_frame(&mut upstream_tx, true, WsOpcode::Pong, &frame.payload, true).await;
                        if client_tx.send(Message::Ping(frame.payload.into())).await.is_err() {
                            break;
                        }
                    }
                    WsOpcode::Pong => {
                        let _ = client_tx.send(Message::Pong(frame.payload.into())).await;
                    }
                    WsOpcode::Close => {
                        let cf = if frame.payload.len() >= 2 {
                            let code = u16::from_be_bytes([frame.payload[0], frame.payload[1]]);
                            let reason = String::from_utf8_lossy(&frame.payload[2..]).into_owned();
                            Some(CloseFrame {
                                code,
                                reason: reason.into(),
                            })
                        } else {
                            None
                        };
                        let _ = client_tx.send(Message::Close(cf)).await;
                        break;
                    }
                    WsOpcode::Text | WsOpcode::Binary => {
                        if frag_opcode.is_some() {
                            break;
                        }
                        record.touch_active();
                        if frame.fin {
                            let out_msg = if frame.opcode == WsOpcode::Text {
                                match String::from_utf8(frame.payload) {
                                    Ok(s) => Message::Text(s.into()),
                                    Err(e) => Message::Binary(e.into_bytes().into()),
                                }
                            } else {
                                Message::Binary(frame.payload.into())
                            };
                            if client_tx.send(out_msg).await.is_err() {
                                break;
                            }
                        } else {
                            frag_opcode = Some(frame.opcode);
                            frag_buf = frame.payload;
                        }
                    }
                    WsOpcode::Continuation => {
                        if frag_opcode.is_none()
                            || frag_buf.len().saturating_add(frame.payload.len()) > MAX_WS_FRAME_BYTES
                        {
                            break;
                        }
                        record.touch_active();
                        frag_buf.extend_from_slice(&frame.payload);
                        if frame.fin {
                            let Some(op) = frag_opcode.take() else {
                                break;
                            };
                            let full = std::mem::take(&mut frag_buf);
                            let out_msg = if op == WsOpcode::Text {
                                match String::from_utf8(full) {
                                    Ok(s) => Message::Text(s.into()),
                                    Err(e) => Message::Binary(e.into_bytes().into()),
                                }
                            } else {
                                Message::Binary(full.into())
                            };
                            if client_tx.send(out_msg).await.is_err() {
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
    let _ = client_tx.close().await;
    let _ = upstream_tx.shutdown().await;
}
