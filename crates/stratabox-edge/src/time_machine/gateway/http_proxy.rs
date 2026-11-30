//! Forward HTTP proxy request parsing, `Proxy-Authorization` capability extraction, SSRF &
//! `blocked_repos` enforcement, and upstream request forwarding.

use super::pypi_routes::{handle_pypi_route, verify_pypi_filename_allowed};
use super::registry_routes::{handle_l7_capability_route, handle_npm_route};
use super::{format_host_port, TimeMachineGateway};
use crate::time_machine::git_guard::{normalize_host, GitBlockDecision};
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::header::{
    ACCEPT, AUTHORIZATION, CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, HOST, PROXY_AUTHENTICATE,
    PROXY_AUTHORIZATION, TRANSFER_ENCODING, UPGRADE,
};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use base64::engine::general_purpose::{STANDARD as B64_STD, STANDARD_NO_PAD as B64_NO_PAD};
use base64::Engine as _;
use std::sync::atomic::Ordering;
use std::sync::Arc;

const MAX_PROXY_REQUEST_BODY_BYTES: usize = 64 * 1024 * 1024;

pub(super) async fn handle_gateway_http_request(
    State(gw): State<Arc<TimeMachineGateway>>,
    req: Request,
) -> Response {
    if req.method() == Method::CONNECT {
        let raw_target = req.uri().to_string();
        let Some(token) = extract_proxy_token_from_headers(
            req.headers(),
            req.uri().authority().map(|a| a.as_str()),
        ) else {
            return proxy_auth_required_response();
        };
        let Some(session) = gw.lookup_token(&token) else {
            return invalid_token_response();
        };
        if let Some(decision) = session
            .policy
            .blocked_repos
            .check_connect_target(&raw_target)
        {
            gw.blocked_repo_requests_total
                .fetch_add(1, Ordering::Relaxed);
            return blocked_repo_response(&decision);
        }
        return json_response(
            StatusCode::BAD_GATEWAY,
            serde_json::json!({"error": "connect_requires_tcp_tunnel"}),
        );
    }

    let path = req.uri().path().to_string();

    // 1. Direct path-prefixed L7 capability URLs (`/l7/<token>/...`), including proxy-to-self.
    if let Some(after_l7) = path.strip_prefix("/l7/") {
        let (token, sub_rest) = match after_l7.split_once('/') {
            Some((t, r)) => (t, r),
            None => (after_l7, ""),
        };
        let Some(session) = gw.lookup_token(token) else {
            return invalid_token_response();
        };
        return handle_l7_capability_route(&gw, &session, sub_rest, req).await;
    }

    // 2. Standard HTTP proxy request (`GET http://github.com/owner/repo.git/info/refs HTTP/1.1`
    //    or origin-form with `Proxy-Authorization` + `Host`).
    handle_http_proxy_request(&gw, req).await
}

async fn handle_http_proxy_request(gw: &Arc<TimeMachineGateway>, req: Request) -> Response {
    let authority_str = req.uri().authority().map(|a| a.as_str().to_string());
    let Some(token) = extract_proxy_token_from_headers(req.headers(), authority_str.as_deref())
    else {
        return proxy_auth_required_response();
    };
    let Some(session) = gw.lookup_token(&token) else {
        return invalid_token_response();
    };

    // Extract `(scheme, host, port, path, query)` from absolute-form URI or `Host` header.
    let scheme = req
        .uri()
        .scheme_str()
        .unwrap_or("http")
        .to_ascii_lowercase();
    let raw_authority = authority_str.or_else(|| {
        req.headers()
            .get(HOST)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    });
    let Some(raw_auth) = raw_authority else {
        return json_response(
            StatusCode::BAD_REQUEST,
            serde_json::json!({"error": "missing_target_host"}),
        );
    };

    let default_port = if scheme == "https" { 443 } else { 80 };
    let (host, port) = split_authority_host_port(&raw_auth, default_port);
    let path = if req.uri().path().is_empty() {
        "/".to_string()
    } else {
        req.uri().path().to_string()
    };
    let query = req.uri().query().map(str::to_string);

    // If a client proxied a `/l7/<token>/...` URL through `HTTP_PROXY` to the gateway itself,
    // dispatch directly without looping.
    if gw.is_self_gateway_endpoint(&host, port) {
        if let Some(after_l7) = path.strip_prefix("/l7/") {
            let (path_tok, sub_rest) = match after_l7.split_once('/') {
                Some((t, r)) => (t, r),
                None => (after_l7, ""),
            };
            let Some(path_sess) = gw.lookup_token(path_tok) else {
                return invalid_token_response();
            };
            return handle_l7_capability_route(gw, &path_sess, sub_rest, req).await;
        }
    }

    if let Some(reason) = gw.is_disallowed_ssrf_target(&host, port) {
        return json_response(
            StatusCode::FORBIDDEN,
            serde_json::json!({"error": "ssrf_blocked", "message": reason}),
        );
    }

    // Enforce `blocked_repos` across all HTTP proxy traffic.
    if let Some(decision) =
        session
            .policy
            .blocked_repos
            .check_http_request(Some(&host), &path, query.as_deref())
    {
        gw.blocked_repo_requests_total
            .fetch_add(1, Ordering::Relaxed);
        return blocked_repo_response(&decision);
    }

    // Prevent `knowledge_cutoff` bypass if a client queries PyPI / npm directly over `HTTP_PROXY`.
    if let Some(ref cutoff) = session.policy.knowledge_cutoff {
        let pypi_host = host_from_base_url(&gw.cfg.pypi_upstream_url);
        let npm_host = host_from_base_url(&gw.cfg.npm_upstream_url);
        let gw_base = gw.gateway_base_url(req.headers());

        if host == "pypi.org" || pypi_host.as_deref() == Some(host.as_str()) {
            let pypi_sub = path.trim_start_matches('/');
            return handle_pypi_route(gw, &session, pypi_sub, &gw_base, &session.token, req).await;
        }
        if host == "files.pythonhosted.org" {
            let fname_lower = path.rsplit('/').next().unwrap_or("").to_ascii_lowercase();
            if !verify_pypi_filename_allowed(gw, &session, &fname_lower, cutoff).await {
                gw.filtered_packages_total.fetch_add(1, Ordering::Relaxed);
                return StatusCode::NOT_FOUND.into_response();
            }
        }
        if host == "registry.npmjs.org" || npm_host.as_deref() == Some(host.as_str()) {
            let npm_sub = path.trim_start_matches('/');
            return handle_npm_route(gw, &session, npm_sub, &gw_base, &session.token, req).await;
        }
    }

    forward_http_request(gw, &scheme, &host, port, &path, query.as_deref(), req).await
}

pub(super) async fn forward_http_request(
    gw: &Arc<TimeMachineGateway>,
    scheme: &str,
    host: &str,
    port: u16,
    path: &str,
    query: Option<&str>,
    req: Request,
) -> Response {
    let target_url = if let Some(override_base) = gw.resolve_upstream_override_base(host) {
        let base = override_base.trim_end_matches('/');
        match query {
            Some(q) => format!("{base}{path}?{q}"),
            None => format!("{base}{path}"),
        }
    } else {
        let is_default_port =
            (scheme == "http" && port == 80) || (scheme == "https" && port == 443);
        let hp = if is_default_port {
            if host.contains(':') {
                format!("[{host}]")
            } else {
                host.to_string()
            }
        } else {
            format_host_port(host, port)
        };
        match query {
            Some(q) => format!("{scheme}://{hp}{path}?{q}"),
            None => format!("{scheme}://{hp}{path}"),
        }
    };

    let method = match reqwest::Method::from_bytes(req.method().as_str().as_bytes()) {
        Ok(m) => m,
        Err(_) => return StatusCode::METHOD_NOT_ALLOWED.into_response(),
    };

    let orig_headers = req.headers().clone();
    let body_bytes = match axum::body::to_bytes(req.into_body(), MAX_PROXY_REQUEST_BODY_BYTES).await
    {
        Ok(b) => b,
        Err(_) => return StatusCode::PAYLOAD_TOO_LARGE.into_response(),
    };

    let mut builder = gw.http_client.request(method, &target_url);
    for (name, val) in &orig_headers {
        if is_hop_by_hop_header(name.as_str()) || name == HOST {
            continue;
        }
        builder = builder.header(name, val);
    }
    builder = builder.header(HOST, host);
    if !body_bytes.is_empty() {
        builder = builder.body(body_bytes.to_vec());
    }

    match builder.send().await {
        Ok(up_resp) => convert_reqwest_response(up_resp).await,
        Err(err) => json_response(
            StatusCode::BAD_GATEWAY,
            serde_json::json!({
                "error": "upstream_unreachable",
                "target": target_url,
                "message": err.to_string()
            }),
        ),
    }
}

pub(super) async fn passthrough_get(
    client: &reqwest::Client,
    url: &str,
    accept: Option<&HeaderValue>,
) -> Response {
    let mut b = client.get(url);
    if let Some(acc) = accept {
        b = b.header(ACCEPT, acc);
    }
    match b.send().await {
        Ok(resp) => convert_reqwest_response(resp).await,
        Err(err) => json_response(
            StatusCode::BAD_GATEWAY,
            serde_json::json!({
                "error": "upstream_unreachable",
                "message": err.to_string()
            }),
        ),
    }
}

async fn convert_reqwest_response(up_resp: reqwest::Response) -> Response {
    let status = StatusCode::from_u16(up_resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let mut resp_builder = Response::builder().status(status);
    for (name, val) in up_resp.headers() {
        if is_hop_by_hop_header(name.as_str()) || name == CONTENT_LENGTH {
            continue;
        }
        resp_builder = resp_builder.header(name, val);
    }
    let bytes = up_resp.bytes().await.unwrap_or_default();
    resp_builder
        .body(Body::from(bytes))
        .unwrap_or_else(|_| status.into_response())
}

fn is_hop_by_hop_header(name: &str) -> bool {
    name.eq_ignore_ascii_case(CONNECTION.as_str())
        || name.eq_ignore_ascii_case("keep-alive")
        || name.eq_ignore_ascii_case(PROXY_AUTHORIZATION.as_str())
        || name.eq_ignore_ascii_case(PROXY_AUTHENTICATE.as_str())
        || name.eq_ignore_ascii_case("proxy-connection")
        || name.eq_ignore_ascii_case("te")
        || name.eq_ignore_ascii_case("trailer")
        || name.eq_ignore_ascii_case(TRANSFER_ENCODING.as_str())
        || name.eq_ignore_ascii_case(UPGRADE.as_str())
}

pub(super) fn json_response(status: StatusCode, payload: serde_json::Value) -> Response {
    let bytes = serde_json::to_vec(&payload).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(bytes))
        .unwrap_or_else(|_| status.into_response())
}

pub(super) fn blocked_repo_response(decision: &GitBlockDecision) -> Response {
    json_response(
        StatusCode::FORBIDDEN,
        serde_json::json!({
            "error": "blocked_repository",
            "matched_rule": decision.matched_rule,
            "message": decision.reason,
        }),
    )
}

pub(super) fn proxy_auth_required_response() -> Response {
    Response::builder()
        .status(StatusCode::PROXY_AUTHENTICATION_REQUIRED)
        .header(PROXY_AUTHENTICATE, "Basic realm=\"stratabox-l7\"")
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(
            r#"{"error":"proxy_auth_required","message":"missing Proxy-Authorization capability token"}"#,
        ))
        .unwrap_or_else(|_| StatusCode::PROXY_AUTHENTICATION_REQUIRED.into_response())
}

pub(super) fn invalid_token_response() -> Response {
    json_response(
        StatusCode::UNAUTHORIZED,
        serde_json::json!({
            "error": "invalid_l7_token",
            "message": "unknown or revoked StrataBox L7 capability token"
        }),
    )
}

pub(super) fn extract_token_from_auth_value(raw_header_val: &str) -> Option<String> {
    let trimmed = raw_header_val.trim();
    if trimmed.len() > 6 && trimmed[..6].eq_ignore_ascii_case("basic ") {
        let encoded = trimmed[6..].trim();
        let decoded_bytes = B64_STD
            .decode(encoded)
            .or_else(|_| B64_NO_PAD.decode(encoded))
            .ok()?;
        let creds = String::from_utf8(decoded_bytes).ok()?;
        let tok = match creds.split_once(':') {
            Some((_, pw)) => pw.trim(),
            None => creds.trim(),
        };
        return (!tok.is_empty()).then(|| tok.to_string());
    }
    if trimmed.len() > 7 && trimmed[..7].eq_ignore_ascii_case("bearer ") {
        let tok = trimmed[7..].trim();
        return (!tok.is_empty()).then(|| tok.to_string());
    }
    None
}

pub(super) fn extract_proxy_token_from_headers(
    headers: &HeaderMap,
    uri_authority: Option<&str>,
) -> Option<String> {
    if let Some(val) = headers
        .get(PROXY_AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        if let Some(tok) = extract_token_from_auth_value(val) {
            return Some(tok);
        }
    }
    if let Some(auth) = uri_authority {
        if let Some((userinfo, _)) = auth.rsplit_once('@') {
            let tok = match userinfo.split_once(':') {
                Some((_, pw)) => pw,
                None => userinfo,
            };
            if !tok.is_empty() {
                return Some(tok.to_string());
            }
        }
    }
    if let Some(val) = headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok()) {
        if let Some(tok) = extract_token_from_auth_value(val) {
            return Some(tok);
        }
    }
    None
}

pub(super) fn split_authority_host_port(raw_auth: &str, default_port: u16) -> (String, u16) {
    let without_user = match raw_auth.rsplit_once('@') {
        Some((_, rest)) => rest,
        None => raw_auth,
    };
    let trimmed = without_user.trim();
    if let Some(after_open) = trimmed.strip_prefix('[') {
        if let Some((v6, after_close)) = after_open.split_once(']') {
            let port = after_close
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok())
                .unwrap_or(default_port);
            return (v6.to_ascii_lowercase(), port);
        }
    }
    if let Some((h, p_str)) = trimmed.rsplit_once(':') {
        if !h.contains(':') {
            if let Ok(p) = p_str.parse::<u16>() {
                return (normalize_host(h), p);
            }
        }
    }
    (normalize_host(trimmed), default_port)
}

pub(super) fn parse_http_target_url(
    url: &str,
) -> Option<(String, String, u16, String, Option<String>)> {
    let (scheme_raw, after_scheme) = url.split_once("://")?;
    let scheme = scheme_raw.to_ascii_lowercase();
    let default_port = if scheme == "https" { 443 } else { 80 };
    let (auth, rest) = match after_scheme.split_once('/') {
        Some((a, r)) => (a, format!("/{r}")),
        None => (after_scheme, "/".to_string()),
    };
    let (host, port) = split_authority_host_port(auth, default_port);
    if host.is_empty() {
        return None;
    }
    let without_frag = rest.split('#').next().unwrap_or(&rest);
    let (path, query) = match without_frag.split_once('?') {
        Some((p, q)) => (p.to_string(), Some(q.to_string())),
        None => (without_frag.to_string(), None),
    };
    Some((scheme, host, port, path, query))
}

fn host_from_base_url(url: &str) -> Option<String> {
    let (_, host, _, _, _) = parse_http_target_url(url)?;
    Some(host)
}
