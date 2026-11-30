//! Upstream `Edge` HTTP/1.1 WebSocket upgrade dialer and full-duplex Axum <-> RFC 6455 frame
//! bridge delegating handshake and framing to `stratabox_proto::ws`.

use super::is_hop_by_hop_header;
use axum::body::Body;
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::http::header::{HeaderMap, HeaderName, HeaderValue};
use axum::http::StatusCode;
use axum::response::Response;
use futures::{SinkExt, StreamExt};
use std::time::Duration;
use stratabox_proto::constants::{HEADER_AUTO_RESUMED, HEADER_AUTO_RESUME_MS};
use stratabox_proto::error::{ApiError, ApiResult, ErrorCode};
use stratabox_proto::ws::{
    client_http11_ws_handshake, read_ws_frame, write_ws_frame, PrefixedReader, WsHandshakeError,
    WsOpcode, MAX_WS_FRAME_BYTES,
};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::mpsc;

const EDGE_WS_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Dial an upstream `Edge` HTTP/1.1 WebSocket endpoint (`EDGE_SANDBOX_PTY_WS` or
/// `EDGE_SANDBOX_PORT_TUNNEL`), propagating upstream non-`101` HTTP errors faithfully and
/// bridging frames bidirectionally upon `101 Switching Protocols`.
pub(in crate::apiserver) async fn proxy_ws_to_edge(
    mut ws: WebSocketUpgrade,
    edge_id: &str,
    edge_endpoint: &str,
    edge_path_and_query: &str,
    forward_headers: Option<&HeaderMap>,
) -> ApiResult<Response> {
    let parsed_url = reqwest::Url::parse(edge_endpoint).map_err(|e| {
        ApiError::internal(format!("invalid edge endpoint URL '{edge_endpoint}': {e}"))
            .with_edge_id(edge_id)
    })?;
    let host = parsed_url
        .host_str()
        .ok_or_else(|| {
            ApiError::internal(format!("edge endpoint '{edge_endpoint}' missing host"))
                .with_edge_id(edge_id)
        })?
        .to_string();
    let port = parsed_url.port_or_known_default().unwrap_or(80);
    let host_header = match parsed_url.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.clone(),
    };

    let mut tcp = tokio::time::timeout(
        EDGE_WS_CONNECT_TIMEOUT,
        TcpStream::connect((host.as_str(), port)),
    )
    .await
    .map_err(|_| {
        ApiError::timeout(format!(
            "connecting to edge '{edge_id}' ({host}:{port}) timed out"
        ))
        .with_edge_id(edge_id)
    })?
    .map_err(|e| {
        ApiError::sandbox_failed(format!("owning edge '{edge_id}' unreachable: {e}"))
            .with_edge_id(edge_id)
    })?;
    let _ = tcp.set_nodelay(true);

    let mut owned_extra: Vec<(String, String)> = Vec::new();
    if let Some(hdrs) = forward_headers {
        for (name, val) in hdrs {
            let lower = name.as_str().to_ascii_lowercase();
            if is_hop_by_hop_header(&lower)
                || lower == "host"
                || lower == "sec-websocket-key"
                || lower == "sec-websocket-version"
                || lower == "sec-websocket-extensions"
            {
                continue;
            }
            if let Ok(v_str) = val.to_str() {
                owned_extra.push((name.as_str().to_string(), v_str.to_string()));
            }
        }
    }
    let extra_refs: Vec<(&str, &str)> = owned_extra
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();

    let hs_res = tokio::time::timeout(
        EDGE_WS_CONNECT_TIMEOUT,
        client_http11_ws_handshake(&mut tcp, edge_path_and_query, &host_header, &extra_refs),
    )
    .await
    .map_err(|_| {
        ApiError::timeout(format!(
            "timed out awaiting WebSocket upgrade response from edge '{edge_id}'"
        ))
        .with_edge_id(edge_id)
    })?;

    let hs = match hs_res {
        Ok(ok) => ok,
        Err(WsHandshakeError::HttpStatus {
            status,
            headers,
            body,
        }) => {
            let mut is_json = false;
            let mut resp_headers = HeaderMap::new();
            for (k, v) in &headers {
                let lower = k.to_ascii_lowercase();
                if lower == "content-type" && v.to_ascii_lowercase().contains("application/json") {
                    is_json = true;
                }
                if !is_hop_by_hop_header(&lower) {
                    if let (Ok(hn), Ok(hv)) = (
                        HeaderName::from_bytes(k.as_bytes()),
                        HeaderValue::from_bytes(v.as_bytes()),
                    ) {
                        resp_headers.append(hn, hv);
                    }
                }
            }

            if is_json {
                if let Ok(mut api_err) = serde_json::from_slice::<ApiError>(&body) {
                    if api_err.edge_id.is_none() {
                        api_err = api_err.with_edge_id(edge_id);
                    }
                    return Err(api_err);
                }
            }

            if forward_headers.is_some() {
                let http_status = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY);
                let mut resp = Response::new(Body::from(body));
                *resp.status_mut() = http_status;
                *resp.headers_mut() = resp_headers;
                return Ok(resp);
            }

            let code = ErrorCode::from_http_status(status);
            let msg = String::from_utf8_lossy(&body).trim().to_string();
            return Err(ApiError::new(
                code,
                if msg.is_empty() {
                    format!("edge '{edge_id}' returned HTTP {status}")
                } else {
                    msg
                },
            )
            .with_edge_id(edge_id));
        }
        Err(WsHandshakeError::Protocol(msg)) => {
            return Err(
                ApiError::internal(format!("WebSocket handshake error from edge '{edge_id}': {msg}"))
                    .with_edge_id(edge_id),
            );
        }
        Err(WsHandshakeError::Io(e)) => {
            return Err(ApiError::sandbox_failed(format!(
                "failed reading WebSocket upgrade response from edge '{edge_id}': {e}"
            ))
            .with_edge_id(edge_id));
        }
    };

    let mut forwarded_edge_hdrs = HeaderMap::new();
    for (k, v) in &hs.headers {
        if k.eq_ignore_ascii_case(HEADER_AUTO_RESUMED) {
            if let Ok(hv) = HeaderValue::from_str(v.trim()) {
                forwarded_edge_hdrs.insert(HeaderName::from_static(HEADER_AUTO_RESUMED), hv);
            }
        } else if k.eq_ignore_ascii_case(HEADER_AUTO_RESUME_MS) {
            if let Ok(hv) = HeaderValue::from_str(v.trim()) {
                forwarded_edge_hdrs.insert(HeaderName::from_static(HEADER_AUTO_RESUME_MS), hv);
            }
        }
    }

    if let Some(proto) = hs.selected_protocol {
        ws = ws.protocols([proto]);
    }

    let coalesced = hs.coalesced_bytes;
    let mut resp =
        ws.on_upgrade(move |client_ws| bridge_axum_and_edge_ws(client_ws, tcp, coalesced));
    for (k, v) in forwarded_edge_hdrs {
        if let Some(hn) = k {
            resp.headers_mut().insert(hn, v);
        }
    }
    Ok(resp)
}

async fn bridge_axum_and_edge_ws(client_ws: WebSocket, tcp: TcpStream, coalesced: Vec<u8>) {
    let (mut client_tx, mut client_rx) = client_ws.split();
    let (edge_rx, mut edge_tx) = tcp.into_split();
    let mut edge_rdr = PrefixedReader::new(edge_rx, coalesced);

    let (u_tx, mut u_rx) = mpsc::channel(64);
    let reader_task = tokio::spawn(async move {
        loop {
            let res = read_ws_frame(&mut edge_rdr).await;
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
                        if write_ws_frame(&mut edge_tx, true, WsOpcode::Text, t.as_bytes(), true).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Binary(b))) => {
                        if write_ws_frame(&mut edge_tx, true, WsOpcode::Binary, &b, true).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Ping(p))) => {
                        if write_ws_frame(&mut edge_tx, true, WsOpcode::Ping, &p, true).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Pong(p))) => {
                        if write_ws_frame(&mut edge_tx, true, WsOpcode::Pong, &p, true).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Close(cf))) => {
                        let mut close_payload = Vec::new();
                        if let Some(c) = cf {
                            close_payload.extend_from_slice(&c.code.to_be_bytes());
                            close_payload.extend_from_slice(c.reason.as_bytes());
                        }
                        let _ = write_ws_frame(&mut edge_tx, true, WsOpcode::Close, &close_payload, true).await;
                        break;
                    }
                    Some(Err(_)) | None => {
                        let _ = write_ws_frame(&mut edge_tx, true, WsOpcode::Close, &[], true).await;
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
                        let _ = write_ws_frame(&mut edge_tx, true, WsOpcode::Pong, &frame.payload, true).await;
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
                        if frame.fin {
                            let out_msg = decode_ws_message(frame.opcode, frame.payload);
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
                        frag_buf.extend_from_slice(&frame.payload);
                        if frame.fin {
                            let Some(op) = frag_opcode.take() else {
                                break;
                            };
                            let full = std::mem::take(&mut frag_buf);
                            if client_tx.send(decode_ws_message(op, full)).await.is_err() {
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
    let _ = edge_tx.shutdown().await;
}

fn decode_ws_message(op: WsOpcode, payload: Vec<u8>) -> Message {
    if op == WsOpcode::Text {
        match String::from_utf8(payload) {
            Ok(s) => Message::Text(s.into()),
            Err(e) => Message::Binary(e.into_bytes().into()),
        }
    } else {
        Message::Binary(payload.into())
    }
}
