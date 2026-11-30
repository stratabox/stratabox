//! Stateless wildcard subdomain reverse proxy (`https://<port>-<sandbox_id>.<domain>`) and
//! RFC 6455 upstream WebSocket tunneling for `ApiServer`.
//!
//! Routing is strictly `O(1)` with zero resting per-sandbox state:
//! 1. Extract `(port, sandbox_id)` directly from the `Host` header's leading label.
//! 2. Extract `edge_id` in `O(1)` from `sandbox_id` (`stratabox-<edge_id>-<code>-<uid>`).
//! 3. Look up `edge.endpoint` from the `Watcher` fleet snapshot and tunnel HTTP or WebSocket
//!    traffic straight to `/v1/edge/sandboxes/{sandbox_id}/port/{port}`.

mod host_parser;
#[cfg(test)]
mod tests;
mod tunnel_proxy;

pub use host_parser::{parse_preview_host, PreviewTarget};
pub(super) use tunnel_proxy::proxy_ws_to_edge;

use super::dataplane::strip_token_from_raw_query;
use super::proxy::extract_forwarded_edge_headers;
use super::ApiServer;
use crate::util::{map_edge_transport_error, maybe_extract_bearer_token};
use axum::body::Body;
use axum::extract::ws::WebSocketUpgrade;
use axum::extract::{FromRequestParts, Request, State};
use axum::http::header::{self, HeaderMap, HeaderName, HeaderValue};
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use futures::StreamExt;
use host_parser::extract_request_host;
use std::io;
use std::sync::Arc;
use std::time::Instant;
use stratabox_proto::constants::{HEADER_AUTO_RESUMED, HEADER_AUTO_RESUME_MS};
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::routes::{HEADER_FORWARD_HOST, HEADER_FORWARD_URI};
use stratabox_proto::ws::MAX_WS_FRAME_BYTES;

pub(crate) fn is_websocket_upgrade(headers: &HeaderMap) -> bool {
    headers
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| {
            s.split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("websocket"))
        })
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

fn extract_query_token(raw_query: Option<&str>) -> Option<String> {
    let q = raw_query?;
    for pair in q.split('&') {
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        if k == "token" && !v.trim().is_empty() {
            return Some(v.trim().to_string());
        }
    }
    None
}

async fn detect_stratabox_preview_token(
    srv: &ApiServer,
    headers: &HeaderMap,
    raw_query: Option<&str>,
) -> Option<(String, bool, bool)> {
    if let Ok(Some(bearer)) = maybe_extract_bearer_token(headers) {
        if bearer.starts_with("stratabox-")
            || srv.iam.authenticate_and_check(&bearer, None, None).await.is_ok()
        {
            let query_also_sbx = extract_query_token(raw_query)
                .is_some_and(|qt| qt.starts_with("stratabox-") || qt == bearer);
            return Some((bearer, true, query_also_sbx));
        }
    }
    if let Some(qtok) = extract_query_token(raw_query) {
        if qtok.starts_with("stratabox-")
            || srv.iam.authenticate_and_check(&qtok, None, None).await.is_ok()
        {
            return Some((qtok, false, true));
        }
    }
    None
}

/// Outer Axum middleware intercepting Preview URL subdomain traffic (`<port>-<sandbox_id>.<domain>`)
/// before normal `ApiServer` route matching.
pub(super) async fn preview_host_middleware(
    State(srv): State<Arc<ApiServer>>,
    req: Request,
    next: Next,
) -> Response {
    let maybe_target = extract_request_host(&req).and_then(|host| {
        parse_preview_host(host, srv.config.preview_base_domain.as_deref())
    });

    let Some(target) = maybe_target else {
        return next.run(req).await;
    };

    let method = req.method().as_str().to_string();
    let started = Instant::now();
    let resp = match handle_preview_request(&srv, target, req).await {
        Ok(r) => r,
        Err(err) => err.into_response(),
    };
    srv.metrics
        .record_http_request(&method, "preview_proxy", resp.status().as_u16(), started.elapsed());
    resp
}

async fn handle_preview_request(
    srv: &Arc<ApiServer>,
    target: PreviewTarget,
    req: Request,
) -> ApiResult<Response> {
    let sandbox_id_str = target.sandbox_id.as_str();
    let raw_query = req.uri().query();

    let (edge_id, endpoint, strip_auth_header, strip_query_token) =
        match detect_stratabox_preview_token(srv, req.headers(), raw_query).await {
            Some((tok, from_hdr, from_query)) => {
                let (_auth, eid, ep) = srv
                    .authorize_sandbox_access(&tok, None, sandbox_id_str)
                    .await?;
                (eid, ep, from_hdr, from_query)
            }
            None => {
                let (eid, ep) = srv.resolve_sandbox_edge(sandbox_id_str).await?;
                (eid, ep, false, false)
            }
        };

    let orig_host = extract_request_host(&req)
        .unwrap_or("localhost")
        .to_string();
    let orig_path_and_query = if strip_query_token {
        let stripped_q = strip_token_from_raw_query(req.uri().query());
        if stripped_q.is_empty() {
            req.uri().path().to_string()
        } else {
            format!("{}?{stripped_q}", req.uri().path())
        }
    } else {
        req.uri()
            .path_and_query()
            .map(|pq| pq.as_str().to_string())
            .unwrap_or_else(|| "/".to_string())
    };

    let edge_tunnel_path = format!(
        "/v1/edge/sandboxes/{}/port/{}",
        target.sandbox_id, target.port
    );

    if is_websocket_upgrade(req.headers()) {
        let (mut parts, _body) = req.into_parts();
        if strip_auth_header {
            parts.headers.remove(header::AUTHORIZATION);
        }
        let mut extra_headers = parts.headers.clone();
        if let Ok(hv) = HeaderValue::from_str(&orig_path_and_query) {
            extra_headers.insert(HeaderName::from_static(HEADER_FORWARD_URI), hv);
        }
        if let Ok(hv) = HeaderValue::from_str(&orig_host) {
            extra_headers.insert(HeaderName::from_static(HEADER_FORWARD_HOST), hv);
        }

        let ws = WebSocketUpgrade::from_request_parts(&mut parts, srv)
            .await
            .map_err(|e| {
                ApiError::invalid_argument(format!(
                    "invalid WebSocket upgrade request: {}",
                    e.body_text()
                ))
            })?
            .max_frame_size(MAX_WS_FRAME_BYTES)
            .max_message_size(MAX_WS_FRAME_BYTES);

        proxy_ws_to_edge(
            ws,
            &edge_id,
            &endpoint,
            &edge_tunnel_path,
            Some(&extra_headers),
        )
        .await
    } else {
        proxy_http_to_edge_port(
            srv,
            &edge_id,
            &endpoint,
            &edge_tunnel_path,
            &orig_path_and_query,
            &orig_host,
            strip_auth_header,
            req,
        )
        .await
    }
}

#[allow(clippy::too_many_arguments)]
async fn proxy_http_to_edge_port(
    srv: &ApiServer,
    edge_id: &str,
    edge_endpoint: &str,
    edge_tunnel_path: &str,
    orig_path_and_query: &str,
    orig_host: &str,
    strip_auth_header: bool,
    req: Request,
) -> ApiResult<Response> {
    let (parts, body) = req.into_parts();
    let url = format!("{}{edge_tunnel_path}", edge_endpoint.trim_end_matches('/'));

    let reqwest_method =
        reqwest::Method::from_bytes(parts.method.as_str().as_bytes()).map_err(|e| {
            ApiError::invalid_argument(format!("unsupported HTTP method '{}': {e}", parts.method))
        })?;

    let mut builder = srv
        .preview_http_client
        .request(reqwest_method, &url)
        .header(HEADER_FORWARD_URI, orig_path_and_query)
        .header(HEADER_FORWARD_HOST, orig_host);

    for (name, val) in &parts.headers {
        let lower = name.as_str().to_ascii_lowercase();
        if is_hop_by_hop_header(&lower)
            || lower == "host"
            || lower == HEADER_FORWARD_URI
            || lower == HEADER_FORWARD_HOST
            || (strip_auth_header && lower == "authorization")
        {
            continue;
        }
        if let (Ok(rn), Ok(rv)) = (
            reqwest::header::HeaderName::from_bytes(name.as_str().as_bytes()),
            reqwest::header::HeaderValue::from_bytes(val.as_bytes()),
        ) {
            builder = builder.header(rn, rv);
        }
    }

    let req_body = reqwest::Body::wrap_stream(body.into_data_stream());
    let upstream_resp = builder
        .body(req_body)
        .send()
        .await
        .map_err(|e| map_edge_transport_error(e, edge_id, false))?;

    let status =
        StatusCode::from_u16(upstream_resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let mut resp_headers = extract_forwarded_edge_headers(upstream_resp.headers());

    for (name, val) in upstream_resp.headers() {
        let lower = name.as_str().to_ascii_lowercase();
        if is_hop_by_hop_header(&lower)
            || lower == HEADER_AUTO_RESUMED
            || lower == HEADER_AUTO_RESUME_MS
        {
            continue;
        }
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(name.as_str().as_bytes()),
            HeaderValue::from_bytes(val.as_bytes()),
        ) {
            resp_headers.append(hn, hv);
        }
    }

    let stream = upstream_resp
        .bytes_stream()
        .map(|item| item.map_err(io::Error::other));
    let mut out = Response::new(Body::from_stream(stream));
    *out.status_mut() = status;
    *out.headers_mut() = resp_headers;
    Ok(out)
}
