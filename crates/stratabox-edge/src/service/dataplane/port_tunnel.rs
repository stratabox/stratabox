//! `EDGE_SANDBOX_PORT_TUNNEL` (`ANY /v1/edge/sandboxes/{id}/port/{port}`) HTTP/1.1 forwarder
//! and WebSocket upgrade entrypoint over Aether `TcpTunnel`.

use super::attach_auto_resume_headers;
use super::http_stream::{stream_chunked_body, stream_eof_body, stream_fixed_body, BufferedStream};
use super::ws_tunnel::upgrade_and_bridge_port_ws;
use crate::service::{AutoResumeOutcome, EdgeDaemon};
use crate::state::{ActiveStreamGuard, SandboxRecord};
use axum::body::{Body, Bytes};
use axum::extract::ws::WebSocketUpgrade;
use axum::extract::{FromRequestParts, Path, Request, State};
use axum::http::header::{self, HeaderMap, HeaderName, HeaderValue};
use axum::http::{Method, StatusCode};
use axum::response::Response;
use std::sync::Arc;
use stratabox_proto::routes::{HEADER_FORWARD_HOST, HEADER_FORWARD_URI};
use stratabox_proto::ws::MAX_WS_FRAME_BYTES;
use stratabox_proto::{ApiError, ApiResult, BoxedAetherStream};
use tokio::io::AsyncWriteExt;

const MAX_HTTP_HEADER_BLOCK_BYTES: usize = 64 * 1024;
const MAX_TUNNEL_REQUEST_BODY_BYTES: usize = 256 * 1024 * 1024;

fn is_websocket_upgrade(headers: &HeaderMap) -> bool {
    headers
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| {
            s.split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("websocket"))
        })
}

pub(super) fn sanitize_header_line_val(raw: &str) -> Option<&str> {
    if raw.contains('\r') || raw.contains('\n') || raw.contains('\0') {
        None
    } else {
        Some(raw)
    }
}

pub(super) fn is_hop_by_hop_header(lower_name: &str) -> bool {
    matches!(
        lower_name,
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    )
}

/// Axum handler for `ANY /v1/edge/sandboxes/{id}/port/{port}` (`EDGE_SANDBOX_PORT_TUNNEL`),
/// supporting both HTTP/1.1 streaming requests and RFC 6455 WebSocket upgrades over `TcpTunnel`.
pub(crate) async fn handle_port_tunnel(
    State(edge): State<EdgeDaemon>,
    Path((id, port)): Path<(String, u16)>,
    req: Request,
) -> ApiResult<Response> {
    if port == 0 {
        return Err(
            ApiError::invalid_argument("port must be between 1 and 65535")
                .with_edge_id(edge.edge_id()),
        );
    }

    let (mut parts, body) = req.into_parts();

    let target_uri = match parts
        .headers
        .get(HEADER_FORWARD_URI)
        .and_then(|v| v.to_str().ok())
        .and_then(sanitize_header_line_val)
    {
        Some(u) if u.starts_with('/') => u.to_string(),
        Some(u) => format!("/{u}"),
        None => parts
            .uri
            .query()
            .map(|q| format!("/?{q}"))
            .unwrap_or_else(|| "/".to_string()),
    };

    let target_host = parts
        .headers
        .get(HEADER_FORWARD_HOST)
        .and_then(|v| v.to_str().ok())
        .and_then(sanitize_header_line_val)
        .or_else(|| {
            parts
                .headers
                .get(header::HOST)
                .and_then(|v| v.to_str().ok())
                .and_then(sanitize_header_line_val)
        })
        .map(str::to_string)
        .unwrap_or_else(|| format!("127.0.0.1:{port}"));

    if is_websocket_upgrade(&parts.headers) {
        let forwarded_headers = parts.headers.clone();
        let ws = WebSocketUpgrade::from_request_parts(&mut parts, &edge)
            .await
            .map_err(|e| {
                ApiError::invalid_argument(format!(
                    "invalid WebSocket upgrade request: {}",
                    e.body_text()
                ))
                .with_edge_id(edge.edge_id())
            })?
            .max_frame_size(MAX_WS_FRAME_BYTES)
            .max_message_size(MAX_WS_FRAME_BYTES);

        let (aether_stream, record, stream_guard, outcome) =
            edge.open_tcp_tunnel_guarded(&id, port).await?;
        upgrade_and_bridge_port_ws(
            ws,
            aether_stream,
            &target_uri,
            &target_host,
            &forwarded_headers,
            record,
            stream_guard,
            outcome,
            edge.edge_id(),
        )
        .await
    } else {
        let req_bytes = axum::body::to_bytes(body, MAX_TUNNEL_REQUEST_BODY_BYTES)
            .await
            .map_err(|e| {
                ApiError::invalid_argument(format!("failed reading tunnel HTTP request body: {e}"))
                    .with_edge_id(edge.edge_id())
            })?;

        let (mut aether_stream, record, stream_guard, outcome) =
            edge.open_tcp_tunnel_guarded(&id, port).await?;
        forward_http_over_tunnel(
            &parts.method,
            &target_uri,
            &target_host,
            &parts.headers,
            &req_bytes,
            &mut aether_stream,
            record,
            stream_guard,
            outcome,
            edge.edge_id(),
        )
        .await
    }
}

#[allow(clippy::too_many_arguments)]
async fn forward_http_over_tunnel(
    method: &Method,
    target_uri: &str,
    target_host: &str,
    headers: &HeaderMap,
    body_bytes: &Bytes,
    aether_stream: &mut BoxedAetherStream,
    record: Arc<SandboxRecord>,
    stream_guard: ActiveStreamGuard,
    outcome: AutoResumeOutcome,
    edge_id: &str,
) -> ApiResult<Response> {
    let mut head_buf = String::with_capacity(512);
    head_buf.push_str(method.as_str());
    head_buf.push(' ');
    head_buf.push_str(target_uri);
    head_buf.push_str(" HTTP/1.1\r\nHost: ");
    head_buf.push_str(target_host);
    head_buf.push_str("\r\nConnection: close\r\n");

    if !body_bytes.is_empty() || matches!(*method, Method::POST | Method::PUT | Method::PATCH) {
        head_buf.push_str(&format!("Content-Length: {}\r\n", body_bytes.len()));
    }

    for (name, val) in headers {
        let lower = name.as_str().to_ascii_lowercase();
        if is_hop_by_hop_header(&lower)
            || lower == "host"
            || lower == "content-length"
            || lower == HEADER_FORWARD_URI
            || lower == HEADER_FORWARD_HOST
        {
            continue;
        }
        if let Ok(v_str) = val.to_str() {
            if sanitize_header_line_val(v_str).is_some() {
                head_buf.push_str(name.as_str());
                head_buf.push_str(": ");
                head_buf.push_str(v_str);
                head_buf.push_str("\r\n");
            }
        }
    }
    head_buf.push_str("\r\n");

    let mut owned_stream = std::mem::replace(
        aether_stream,
        Box::new(tokio::io::empty()) as BoxedAetherStream,
    );

    owned_stream
        .write_all(head_buf.as_bytes())
        .await
        .map_err(|e| {
            ApiError::sandbox_failed(format!("failed sending HTTP request to sandbox port: {e}"))
                .with_edge_id(edge_id)
        })?;
    if !body_bytes.is_empty() {
        owned_stream.write_all(body_bytes).await.map_err(|e| {
            ApiError::sandbox_failed(format!("failed sending HTTP body to sandbox port: {e}"))
                .with_edge_id(edge_id)
        })?;
    }
    owned_stream.flush().await.map_err(|e| {
        ApiError::sandbox_failed(format!("failed flushing HTTP request to sandbox port: {e}"))
            .with_edge_id(edge_id)
    })?;

    record.touch_active();

    let mut reader = BufferedStream::new(owned_stream);
    let raw_head = reader
        .read_http_head(MAX_HTTP_HEADER_BLOCK_BYTES)
        .await
        .map_err(|e| {
            ApiError::sandbox_failed(format!(
                "failed reading HTTP response headers from sandbox port: {e}"
            ))
            .with_edge_id(edge_id)
        })?;

    let parsed = parse_http_response_head_struct(&raw_head).map_err(|msg| {
        ApiError::sandbox_failed(format!("malformed HTTP response from sandbox port: {msg}"))
            .with_edge_id(edge_id)
    })?;

    let status = StatusCode::from_u16(parsed.status).unwrap_or(StatusCode::BAD_GATEWAY);
    let mut resp_headers = HeaderMap::new();
    let mut is_chunked = false;
    let mut content_length: Option<u64> = None;

    for (k, v) in &parsed.headers {
        let lower = k.to_ascii_lowercase();
        if lower == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked") {
            is_chunked = true;
            continue;
        }
        if lower == "content-length" {
            if let Ok(n) = v.trim().parse::<u64>() {
                content_length = Some(n);
            }
        }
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
    if is_chunked {
        resp_headers.remove(header::CONTENT_LENGTH);
    }
    attach_auto_resume_headers(&mut resp_headers, outcome);

    let no_body = *method == Method::HEAD
        || parsed.status == 204
        || parsed.status == 304
        || (100..200).contains(&parsed.status);

    let body = if no_body {
        drop(stream_guard);
        Body::empty()
    } else if is_chunked {
        Body::from_stream(stream_chunked_body(reader, record, stream_guard))
    } else if let Some(len) = content_length {
        Body::from_stream(stream_fixed_body(reader, len, record, stream_guard))
    } else {
        Body::from_stream(stream_eof_body(reader, record, stream_guard))
    };

    let mut resp = Response::new(body);
    *resp.status_mut() = status;
    *resp.headers_mut() = resp_headers;
    Ok(resp)
}

struct ParsedHttpHead {
    status: u16,
    headers: Vec<(String, String)>,
}

#[cfg(test)]
pub(super) fn parse_http_response_head(raw: &[u8]) -> Result<(u16, Vec<(String, String)>), String> {
    parse_http_response_head_struct(raw).map(|p| (p.status, p.headers))
}

fn parse_http_response_head_struct(raw: &[u8]) -> Result<ParsedHttpHead, String> {
    let text = String::from_utf8_lossy(raw);
    let mut lines = text.split("\r\n");
    let status_line_raw = lines
        .next()
        .ok_or_else(|| "empty status line".to_string())?;
    let (status_line, header_lines): (&str, Vec<&str>) =
        if status_line_raw.contains('\n') && !text.contains("\r\n") {
            let mut lf_iter = text.split('\n');
            let first = lf_iter.next().unwrap_or("");
            (first, lf_iter.collect())
        } else {
            (status_line_raw, lines.collect())
        };

    let mut parts = status_line.split_whitespace();
    let proto = parts
        .next()
        .ok_or_else(|| "missing HTTP version".to_string())?;
    if !proto.starts_with("HTTP/") {
        return Err(format!("invalid HTTP protocol prefix '{proto}'"));
    }
    let code_str = parts
        .next()
        .ok_or_else(|| "missing HTTP status code".to_string())?;
    let status: u16 = code_str
        .parse()
        .map_err(|_| format!("invalid HTTP status code '{code_str}'"))?;

    let mut headers = Vec::new();
    for line in header_lines {
        let trimmed = line.trim_end_matches('\r');
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }

    Ok(ParsedHttpHead { status, headers })
}
