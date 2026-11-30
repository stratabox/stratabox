//! HTTPS `CONNECT` raw TCP tunnel handler with capability authentication, `blocked_repos` &
//! `knowledge_cutoff` guard, TLS `ClientHello` SNI inspection, and plaintext HTTP-in-tunnel check.

use super::http_proxy::{
    extract_token_from_auth_value, parse_http_target_url, split_authority_host_port,
};
use super::{format_host_port, TimeMachineGateway};
use crate::time_machine::git_guard::{extract_tls_client_hello_sni, normalize_host};
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const MAX_CONNECT_HEADER_BYTES: usize = 16 * 1024;

pub(super) async fn handle_connect_stream(
    gw: Arc<TimeMachineGateway>,
    mut client_stream: TcpStream,
    _peer_addr: SocketAddr,
) {
    let Some(header_bytes) = read_connect_headers(&mut client_stream).await else {
        return;
    };
    let header_text = String::from_utf8_lossy(&header_bytes);
    let mut lines = header_text.split("\r\n");
    let Some(request_line) = lines.next() else {
        return;
    };
    let mut parts = request_line.split_whitespace();
    let Some(method) = parts.next() else {
        return;
    };
    let Some(raw_target) = parts.next() else {
        return;
    };
    if !method.eq_ignore_ascii_case("CONNECT") {
        let _ = write_raw_http_error(
            &mut client_stream,
            400,
            "Bad Request",
            r#"{"error":"bad_request"}"#,
            None,
        )
        .await;
        return;
    }

    let mut proxy_auth: Option<String> = None;
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("proxy-authorization")
                || k.trim().eq_ignore_ascii_case("authorization")
            {
                if let Some(tok) = extract_token_from_auth_value(v) {
                    proxy_auth = Some(tok);
                    break;
                }
            }
        }
    }
    if proxy_auth.is_none() {
        if let Some((userinfo, _)) = raw_target.rsplit_once('@') {
            let tok = match userinfo.split_once(':') {
                Some((_, pw)) => pw,
                None => userinfo,
            };
            if !tok.is_empty() {
                proxy_auth = Some(tok.to_string());
            }
        }
    }

    let Some(token) = proxy_auth else {
        let _ = write_raw_http_error(
            &mut client_stream,
            407,
            "Proxy Authentication Required",
            r#"{"error":"proxy_auth_required"}"#,
            Some(("Proxy-Authenticate", "Basic realm=\"stratabox-l7\"")),
        )
        .await;
        return;
    };

    let Some(session) = gw.lookup_token(&token) else {
        let _ = write_raw_http_error(
            &mut client_stream,
            401,
            "Unauthorized",
            r#"{"error":"invalid_l7_token","message":"unknown or revoked StrataBox L7 capability token"}"#,
            None,
        )
        .await;
        return;
    };

    // 1. Enforce `blocked_repos` on `CONNECT host:port[/path]`.
    if let Some(decision) = session
        .policy
        .blocked_repos
        .check_connect_target(raw_target)
    {
        gw.blocked_repo_requests_total
            .fetch_add(1, Ordering::Relaxed);
        let body = serde_json::json!({
            "error": "blocked_repository",
            "matched_rule": decision.matched_rule,
            "message": decision.reason,
        })
        .to_string();
        let _ = write_raw_http_error(&mut client_stream, 403, "Forbidden", &body, None).await;
        return;
    }

    let authority_part = raw_target.split('/').next().unwrap_or(raw_target);
    let (host, port) = split_authority_host_port(authority_part, 443);

    // 2. Prevent opaque TLS `CONNECT` bypass of `knowledge_cutoff` against PyPI / npm.
    if session.policy.knowledge_cutoff.is_some()
        && matches!(
            host.as_str(),
            "pypi.org" | "files.pythonhosted.org" | "registry.npmjs.org"
        )
    {
        let _ = write_raw_http_error(
            &mut client_stream,
            403,
            "Forbidden",
            r#"{"error":"cutoff_tls_tunnel_denied","message":"opaque CONNECT tunnel to package registry denied while knowledge_cutoff is active; use PIP_INDEX_URL / NPM_CONFIG_REGISTRY"}"#,
            None,
        )
        .await;
        return;
    }

    // 3. Enforce SSRF / self-loop checks.
    if let Some(reason) = gw.is_disallowed_ssrf_target(&host, port) {
        let body = serde_json::json!({"error": "ssrf_blocked", "message": reason}).to_string();
        let _ = write_raw_http_error(&mut client_stream, 403, "Forbidden", &body, None).await;
        return;
    }

    // 4. Connect upstream TCP target (honoring `upstream_overrides` if configured).
    let connect_host_port = if let Some(override_base) = gw.resolve_upstream_override_base(&host) {
        if let Some((_, ov_host, ov_port, _, _)) = parse_http_target_url(override_base) {
            format_host_port(&ov_host, ov_port)
        } else {
            format_host_port(&host, port)
        }
    } else {
        format_host_port(&host, port)
    };

    let mut upstream_stream = match tokio::time::timeout(
        Duration::from_secs(10),
        TcpStream::connect(&connect_host_port),
    )
    .await
    {
        Ok(Ok(s)) => s,
        _ => {
            let _ = write_raw_http_error(
                &mut client_stream,
                502,
                "Bad Gateway",
                r#"{"error":"upstream_connect_failed"}"#,
                None,
            )
            .await;
            return;
        }
    };
    let _ = upstream_stream.set_nodelay(true);

    if client_stream
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .is_err()
    {
        return;
    }

    // 5. Inspect initial client tunnel payload to catch IP-literal TLS SNI (`ClientHello`) or
    //    plaintext HTTP-in-CONNECT bypasses before forwarding bytes to upstream.
    let mut first_buf = [0u8; 4096];
    match tokio::time::timeout(Duration::from_secs(15), client_stream.read(&mut first_buf)).await {
        Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return,
        Ok(Ok(n)) => {
            let first_slice = &first_buf[..n];
            if let Some(sni_host) = extract_tls_client_hello_sni(first_slice) {
                if session
                    .policy
                    .blocked_repos
                    .check_opaque_tls_host(&sni_host)
                    .is_some()
                {
                    gw.blocked_repo_requests_total
                        .fetch_add(1, Ordering::Relaxed);
                    return;
                }
                if session.policy.knowledge_cutoff.is_some()
                    && matches!(
                        sni_host.as_str(),
                        "pypi.org" | "files.pythonhosted.org" | "registry.npmjs.org"
                    )
                {
                    return;
                }
            } else if !session.policy.blocked_repos.is_empty() {
                if let Some((inner_host, inner_path, inner_query)) =
                    try_parse_http_in_tunnel(first_slice, &host)
                {
                    if let Some(decision) = session.policy.blocked_repos.check_http_request(
                        Some(&inner_host),
                        &inner_path,
                        inner_query.as_deref(),
                    ) {
                        gw.blocked_repo_requests_total
                            .fetch_add(1, Ordering::Relaxed);
                        let body = serde_json::json!({
                            "error": "blocked_repository",
                            "matched_rule": decision.matched_rule,
                            "message": decision.reason,
                        })
                        .to_string();
                        let _ =
                            write_raw_http_error(&mut client_stream, 403, "Forbidden", &body, None)
                                .await;
                        return;
                    }
                }
            }

            if upstream_stream.write_all(first_slice).await.is_err() {
                return;
            }
        }
    }

    let _ = tokio::io::copy_bidirectional(&mut client_stream, &mut upstream_stream).await;
}

async fn read_connect_headers(stream: &mut TcpStream) -> Option<Vec<u8>> {
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 1024];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);

    loop {
        if buf.len() >= MAX_CONNECT_HEADER_BYTES {
            return None;
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return None;
        }
        let n = tokio::time::timeout(deadline - now, stream.read(&mut chunk))
            .await
            .ok()?
            .ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = find_double_crlf(&buf) {
            buf.truncate(pos + 4);
            return Some(buf);
        }
    }
}

fn find_double_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

async fn write_raw_http_error(
    stream: &mut TcpStream,
    code: u16,
    reason: &str,
    body: &str,
    extra_header: Option<(&str, &str)>,
) -> std::io::Result<()> {
    let extra = match extra_header {
        Some((k, v)) => format!("{k}: {v}\r\n"),
        None => String::new(),
    };
    let resp = format!(
        "HTTP/1.1 {code} {reason}\r\n{extra}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await
}

pub(super) fn try_parse_http_in_tunnel(
    first_bytes: &[u8],
    fallback_host: &str,
) -> Option<(String, String, Option<String>)> {
    let text = std::str::from_utf8(first_bytes).ok()?;
    let mut lines = text.split("\r\n");
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?;
    if !matches!(
        method,
        "GET" | "HEAD" | "POST" | "PUT" | "DELETE" | "OPTIONS" | "PATCH"
    ) {
        return None;
    }
    let raw_uri = parts.next()?;
    let mut host = fallback_host.to_string();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("host") {
                host = normalize_host(v);
                break;
            }
        }
    }
    let (path, query) = if raw_uri.starts_with("http://") || raw_uri.starts_with("https://") {
        let (_, h, _, p, q) = parse_http_target_url(raw_uri)?;
        host = h;
        (p, q)
    } else {
        match raw_uri.split_once('?') {
            Some((p, q)) => (p.to_string(), Some(q.to_string())),
            None => (raw_uri.to_string(), None),
        }
    };
    Some((host, path, query))
}
