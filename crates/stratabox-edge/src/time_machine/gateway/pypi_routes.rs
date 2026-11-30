//! `/l7/<token>/pypi/...` Simple JSON (PEP 691), Simple HTML (PEP 503), `/pypi/{pkg}/json`,
//! and direct wheel/sdist download verification handlers.

use super::http_proxy::{json_response, passthrough_get};
use super::{SandboxL7Session, TimeMachineGateway};
use crate::time_machine::cutoff::{KnowledgeCutoff, UtcTimestamp};
use crate::time_machine::pypi::{
    extract_pypi_pkg_from_filename, extract_timestamps_from_pep691_json,
    extract_timestamps_from_pypi_json, filter_pep503_simple_html, filter_pep691_simple_json,
    filter_pypi_package_json, html_has_anchor_without_upload_time, normalize_pep503_package_name,
    PypiFilterOutcome,
};
use axum::body::Body;
use axum::extract::Request;
use axum::http::header::{ACCEPT, CONTENT_TYPE};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use std::collections::BTreeMap;
use std::sync::atomic::Ordering;
use std::sync::Arc;

pub(super) async fn handle_pypi_route(
    gw: &Arc<TimeMachineGateway>,
    session: &Arc<SandboxL7Session>,
    pypi_sub: &str,
    gw_base: &str,
    token: &str,
    req: Request,
) -> Response {
    let upstream_base = gw.cfg.pypi_upstream_url.trim_end_matches('/');
    let artifact_prefix = format!("{gw_base}/l7/{token}/pypi-artifact");
    let cutoff = session.policy.knowledge_cutoff.as_ref();

    // Case A: Simple index root (`/l7/<token>/pypi/simple` or `pypi/simple/`).
    if pypi_sub == "simple" || pypi_sub == "simple/" {
        let url = format!("{upstream_base}/simple/");
        return passthrough_get(&gw.http_client, &url, req.headers().get(ACCEPT)).await;
    }

    // Case B: Simple package endpoint (`simple/{pkg}` or `simple/{pkg}/`).
    if let Some(after_simple) = pypi_sub.strip_prefix("simple/") {
        let pkg = after_simple.trim_matches('/');
        if pkg.is_empty() || pkg.contains('/') {
            return StatusCode::NOT_FOUND.into_response();
        }

        let accept_hdr = req
            .headers()
            .get(ACCEPT)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);

        let (status, content_type, upstream_url, body_bytes) =
            fetch_pypi_simple_upstream(&gw.http_client, upstream_base, pkg, accept_hdr.as_deref())
                .await;

        if status != StatusCode::OK {
            return Response::builder()
                .status(status)
                .header(CONTENT_TYPE, &content_type)
                .body(Body::from(body_bytes))
                .unwrap_or_else(|_| status.into_response());
        }

        let ct_lower = content_type.to_ascii_lowercase();
        let trimmed_body = trim_ascii_start(&body_bytes);
        let is_json = ct_lower.contains("json") || trimmed_body.starts_with(b"{");

        if is_json {
            let need_fallback = cutoff.is_some() && pep691_has_missing_upload_time(&body_bytes);
            let fallback_map = if need_fallback {
                Some(fetch_pypi_fallback_timestamps(&gw.http_client, upstream_base, pkg).await)
            } else {
                None
            };

            match filter_pep691_simple_json(
                &body_bytes,
                cutoff,
                fallback_map.as_ref(),
                &upstream_url,
                &artifact_prefix,
            ) {
                Ok(outcome) => {
                    let filtered_n = match &outcome {
                        PypiFilterOutcome::Allowed { filtered_count, .. } => *filtered_count,
                        PypiFilterOutcome::AllFilteredOut { filtered_count, .. } => *filtered_count,
                    };
                    if filtered_n > 0 {
                        gw.filtered_packages_total
                            .fetch_add(filtered_n, Ordering::Relaxed);
                    }
                    session.record_pypi_outcome(&outcome);
                    match outcome {
                        PypiFilterOutcome::Allowed { body, .. } => Response::builder()
                            .status(StatusCode::OK)
                            .header(CONTENT_TYPE, content_type)
                            .body(Body::from(body))
                            .unwrap_or_else(|_| StatusCode::OK.into_response()),
                        PypiFilterOutcome::AllFilteredOut { .. } => json_response(
                            StatusCode::NOT_FOUND,
                            serde_json::json!({
                                "error": "package_after_knowledge_cutoff",
                                "package": pkg,
                                "message": format!("no releases of '{pkg}' predate knowledge_cutoff")
                            }),
                        ),
                    }
                }
                Err(err) => json_response(
                    StatusCode::BAD_GATEWAY,
                    serde_json::json!({"error": "upstream_pypi_parse_error", "message": err}),
                ),
            }
        } else {
            let html_str = String::from_utf8_lossy(&body_bytes);
            let fallback_map = if cutoff.is_some() && html_has_anchor_without_upload_time(&html_str)
            {
                Some(fetch_pypi_fallback_timestamps(&gw.http_client, upstream_base, pkg).await)
            } else {
                None
            };

            let outcome = filter_pep503_simple_html(
                &html_str,
                cutoff,
                fallback_map.as_ref(),
                &upstream_url,
                &artifact_prefix,
            );
            let filtered_n = match &outcome {
                PypiFilterOutcome::Allowed { filtered_count, .. } => *filtered_count,
                PypiFilterOutcome::AllFilteredOut { filtered_count, .. } => *filtered_count,
            };
            if filtered_n > 0 {
                gw.filtered_packages_total
                    .fetch_add(filtered_n, Ordering::Relaxed);
            }
            session.record_pypi_outcome(&outcome);
            match outcome {
                PypiFilterOutcome::Allowed { body, .. } => Response::builder()
                    .status(StatusCode::OK)
                    .header(CONTENT_TYPE, content_type)
                    .body(Body::from(body))
                    .unwrap_or_else(|_| StatusCode::OK.into_response()),
                PypiFilterOutcome::AllFilteredOut { .. } => Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .header(CONTENT_TYPE, "text/plain; charset=utf-8")
                    .body(Body::from(format!(
                        "404 Not Found: no releases of '{pkg}' predate knowledge_cutoff"
                    )))
                    .unwrap_or_else(|_| StatusCode::NOT_FOUND.into_response()),
            }
        }
    } else if pypi_sub.ends_with("/json") {
        // Case C: `/pypi/{pkg}/json` or `/{pkg}/json` or `/pypi/{pkg}/{ver}/json`.
        let rel = pypi_sub.strip_prefix("pypi/").unwrap_or(pypi_sub);
        let upstream_url = format!("{upstream_base}/pypi/{rel}");
        let resp = match gw
            .http_client
            .get(&upstream_url)
            .header(ACCEPT, "application/json")
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => {
                return json_response(
                    StatusCode::BAD_GATEWAY,
                    serde_json::json!({"error": "upstream_pypi_unreachable", "message": e.to_string()}),
                );
            }
        };
        let status =
            StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
        let body_bytes = resp.bytes().await.unwrap_or_default().to_vec();
        if status != StatusCode::OK {
            return Response::builder()
                .status(status)
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(body_bytes))
                .unwrap_or_else(|_| status.into_response());
        }

        match filter_pypi_package_json(&body_bytes, cutoff, &upstream_url, &artifact_prefix) {
            Ok(outcome) => {
                let filtered_n = match &outcome {
                    PypiFilterOutcome::Allowed { filtered_count, .. } => *filtered_count,
                    PypiFilterOutcome::AllFilteredOut { filtered_count, .. } => *filtered_count,
                };
                if filtered_n > 0 {
                    gw.filtered_packages_total
                        .fetch_add(filtered_n, Ordering::Relaxed);
                }
                session.record_pypi_outcome(&outcome);
                match outcome {
                    PypiFilterOutcome::Allowed { body, .. } => Response::builder()
                        .status(StatusCode::OK)
                        .header(CONTENT_TYPE, "application/json")
                        .body(Body::from(body))
                        .unwrap_or_else(|_| StatusCode::OK.into_response()),
                    PypiFilterOutcome::AllFilteredOut { .. } => json_response(
                        StatusCode::NOT_FOUND,
                        serde_json::json!({
                            "error": "package_after_knowledge_cutoff",
                            "message": "no releases predate knowledge_cutoff"
                        }),
                    ),
                }
            }
            Err(err) => json_response(
                StatusCode::BAD_GATEWAY,
                serde_json::json!({"error": "upstream_pypi_json_parse_error", "message": err}),
            ),
        }
    } else if pypi_sub.starts_with("packages/") || pypi_sub.starts_with("files/") {
        // Case D: Direct package wheel/sdist download relative to upstream PyPI.
        let fname_lower = pypi_sub
            .rsplit('/')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        if let Some(c) = cutoff {
            if !verify_pypi_filename_allowed(gw, session, &fname_lower, c).await {
                gw.filtered_packages_total.fetch_add(1, Ordering::Relaxed);
                return json_response(
                    StatusCode::NOT_FOUND,
                    serde_json::json!({
                        "error": "artifact_after_knowledge_cutoff",
                        "filename": fname_lower
                    }),
                );
            }
        }
        let url = format!("{upstream_base}/{pypi_sub}");
        passthrough_get(&gw.http_client, &url, None).await
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}

pub(super) async fn verify_pypi_filename_allowed(
    gw: &Arc<TimeMachineGateway>,
    session: &Arc<SandboxL7Session>,
    fname_lower: &str,
    cutoff: &KnowledgeCutoff,
) -> bool {
    if session.approved_filenames.contains_key(fname_lower) {
        return true;
    }
    if session.rejected_filenames.contains_key(fname_lower) {
        return false;
    }
    let Some(pkg) = extract_pypi_pkg_from_filename(fname_lower) else {
        return false;
    };
    let upstream_base = gw.cfg.pypi_upstream_url.trim_end_matches('/');
    let ts_map = fetch_pypi_fallback_timestamps(&gw.http_client, upstream_base, &pkg).await;
    match ts_map.get(fname_lower) {
        Some(&ts) if cutoff.allows(ts) => {
            session
                .approved_filenames
                .insert(fname_lower.to_string(), ());
            true
        }
        _ => {
            session
                .rejected_filenames
                .insert(fname_lower.to_string(), ());
            false
        }
    }
}

async fn fetch_pypi_simple_upstream(
    client: &reqwest::Client,
    upstream_base: &str,
    pkg: &str,
    accept: Option<&str>,
) -> (StatusCode, String, String, Vec<u8>) {
    let mut candidates = vec![format!("{upstream_base}/simple/{pkg}/")];
    let norm = normalize_pep503_package_name(pkg);
    if !norm.is_empty() && norm != pkg {
        candidates.push(format!("{upstream_base}/simple/{norm}/"));
    }

    for url in candidates {
        let mut req_b = client.get(&url);
        if let Some(acc) = accept {
            req_b = req_b.header(ACCEPT, acc);
        }
        match req_b.send().await {
            Ok(resp) => {
                let st =
                    StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
                let ct = resp
                    .headers()
                    .get(CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("text/html")
                    .to_string();
                let bytes = resp.bytes().await.unwrap_or_default().to_vec();
                if st == StatusCode::NOT_FOUND {
                    continue;
                }
                return (st, ct, url, bytes);
            }
            Err(e) => {
                return (
                    StatusCode::BAD_GATEWAY,
                    "application/json".to_string(),
                    url,
                    serde_json::to_vec(&serde_json::json!({
                        "error": "upstream_pypi_unreachable",
                        "message": e.to_string()
                    }))
                    .unwrap_or_default(),
                );
            }
        }
    }

    (
        StatusCode::NOT_FOUND,
        "application/json".to_string(),
        format!("{upstream_base}/simple/{pkg}/"),
        br#"{"error":"not_found"}"#.to_vec(),
    )
}

fn pep691_has_missing_upload_time(body: &[u8]) -> bool {
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(body) else {
        return false;
    };
    let Some(files) = v.get("files").and_then(serde_json::Value::as_array) else {
        return false;
    };
    files.iter().any(|f| {
        f.get("upload-time")
            .and_then(serde_json::Value::as_str)
            .is_none()
            && f.get("upload_time")
                .and_then(serde_json::Value::as_str)
                .is_none()
    })
}

async fn fetch_pypi_fallback_timestamps(
    client: &reqwest::Client,
    upstream_base: &str,
    pkg: &str,
) -> BTreeMap<String, UtcTimestamp> {
    let norm = normalize_pep503_package_name(pkg);
    let target_pkg = if norm.is_empty() { pkg } else { norm.as_str() };

    let simple_url = format!("{upstream_base}/simple/{target_pkg}/");
    if let Ok(resp) = client
        .get(&simple_url)
        .header(ACCEPT, "application/vnd.pypi.simple.v1+json")
        .send()
        .await
    {
        if resp.status().is_success() {
            if let Ok(bytes) = resp.bytes().await {
                let map = extract_timestamps_from_pep691_json(&bytes);
                if !map.is_empty() {
                    return map;
                }
            }
        }
    }

    for candidate in [pkg, target_pkg] {
        let json_url = format!("{upstream_base}/pypi/{candidate}/json");
        if let Ok(resp) = client
            .get(&json_url)
            .header(ACCEPT, "application/json")
            .send()
            .await
        {
            if resp.status().is_success() {
                if let Ok(bytes) = resp.bytes().await {
                    let map = extract_timestamps_from_pypi_json(&bytes);
                    if !map.is_empty() {
                        return map;
                    }
                }
            }
        }
    }

    BTreeMap::new()
}

fn trim_ascii_start(mut b: &[u8]) -> &[u8] {
    while let Some((first, rest)) = b.split_first() {
        if first.is_ascii_whitespace() {
            b = rest;
        } else {
            break;
        }
    }
    b
}
