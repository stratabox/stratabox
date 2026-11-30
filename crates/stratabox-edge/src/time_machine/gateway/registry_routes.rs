//! `/l7/<token>/...` capability routes for npm packument filtering, approved artifact
//! downloads, and path-routed Git smart-HTTP enforcement.

use super::http_proxy::{
    blocked_repo_response, forward_http_request, json_response, parse_http_target_url,
    passthrough_get,
};
use super::pypi_routes::handle_pypi_route;
use super::{SandboxL7Session, TimeMachineGateway};
use crate::time_machine::git_guard::percent_decode_str;
use crate::time_machine::npm::{filter_npm_packument, NpmFilterOutcome};
use axum::extract::Request;
use axum::http::header::ACCEPT;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use std::sync::atomic::Ordering;
use std::sync::Arc;

pub(super) async fn handle_l7_capability_route(
    gw: &Arc<TimeMachineGateway>,
    session: &Arc<SandboxL7Session>,
    sub_rest: &str,
    req: Request,
) -> Response {
    let gw_base = gw.gateway_base_url(req.headers());
    let tok = session.token.as_str();

    if sub_rest == "pypi" || sub_rest.starts_with("pypi/") {
        let pypi_sub = sub_rest
            .strip_prefix("pypi")
            .unwrap_or("")
            .trim_start_matches('/');
        return handle_pypi_route(gw, session, pypi_sub, &gw_base, tok, req).await;
    }

    if let Some(art_rest) = sub_rest.strip_prefix("pypi-artifact/") {
        return handle_approved_artifact_download(gw, session, art_rest).await;
    }

    if sub_rest == "npm" || sub_rest.starts_with("npm/") {
        let npm_sub = sub_rest
            .strip_prefix("npm")
            .unwrap_or("")
            .trim_start_matches('/');
        return handle_npm_route(gw, session, npm_sub, &gw_base, tok, req).await;
    }

    if let Some(tb_rest) = sub_rest.strip_prefix("npm-tarball/") {
        return handle_approved_artifact_download(gw, session, tb_rest).await;
    }

    if let Some(git_rest) = sub_rest.strip_prefix("git/") {
        return handle_l7_git_route(gw, session, git_rest, req).await;
    }

    json_response(
        StatusCode::NOT_FOUND,
        serde_json::json!({
            "error": "not_found",
            "message": format!("unknown L7 gateway route '/l7/<token>/{sub_rest}'")
        }),
    )
}

pub(super) async fn handle_npm_route(
    gw: &Arc<TimeMachineGateway>,
    session: &Arc<SandboxL7Session>,
    npm_sub: &str,
    gw_base: &str,
    token: &str,
    _req: Request,
) -> Response {
    let upstream_base = gw.cfg.npm_upstream_url.trim_end_matches('/');
    let tarball_prefix = format!("{gw_base}/l7/{token}/npm-tarball");
    let cutoff = session.policy.knowledge_cutoff.as_ref();

    let clean_sub = npm_sub.trim_matches('/');
    if clean_sub.is_empty() {
        return passthrough_get(&gw.http_client, upstream_base, None).await;
    }

    // Direct tarball download (`{pkg}/-/{tarball}.tgz` or `@scope/{pkg}/-/{tarball}.tgz`).
    if let Some((pkg_part, tb_tail)) = clean_sub.split_once("/-/") {
        let decoded_pkg = percent_decode_str(pkg_part);
        let tb_fname = tb_tail
            .rsplit('/')
            .next()
            .unwrap_or(tb_tail)
            .to_ascii_lowercase();

        if cutoff.is_some() {
            if session.rejected_filenames.contains_key(&tb_fname) {
                gw.filtered_packages_total.fetch_add(1, Ordering::Relaxed);
                return StatusCode::NOT_FOUND.into_response();
            }
            if !session.approved_filenames.contains_key(&tb_fname) {
                let _ = fetch_and_filter_npm_packument(
                    gw,
                    session,
                    upstream_base,
                    &decoded_pkg,
                    &tarball_prefix,
                )
                .await;
                if !session.approved_filenames.contains_key(&tb_fname) {
                    gw.filtered_packages_total.fetch_add(1, Ordering::Relaxed);
                    return StatusCode::NOT_FOUND.into_response();
                }
            }
        }

        let url = format!("{upstream_base}/{decoded_pkg}/-/{tb_tail}");
        return passthrough_get(&gw.http_client, &url, None).await;
    }

    // Parse `{pkg}` vs `{pkg}/{version_or_tag}` (supporting scoped `@scope/pkg` and `@scope%2fpkg`).
    let decoded = percent_decode_str(clean_sub);
    let parts: Vec<&str> = decoded.split('/').filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        return StatusCode::NOT_FOUND.into_response();
    }

    let (pkg_name, requested_ver): (String, Option<&str>) = if parts[0].starts_with('@') {
        if parts.len() < 2 {
            return StatusCode::NOT_FOUND.into_response();
        }
        let scoped = format!("{}/{}", parts[0], parts[1]);
        let ver = parts.get(2).copied();
        (scoped, ver)
    } else {
        let unscoped = parts[0].to_string();
        let ver = parts.get(1).copied();
        (unscoped, ver)
    };

    match fetch_and_filter_npm_packument(gw, session, upstream_base, &pkg_name, &tarball_prefix)
        .await
    {
        Ok(Some(packument)) => {
            if let Some(ver_or_tag) = requested_ver {
                let resolved_ver = packument
                    .get("dist-tags")
                    .and_then(|d| d.get(ver_or_tag))
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or(ver_or_tag);
                let Some(ver_obj) = packument
                    .get("versions")
                    .and_then(|vs| vs.get(resolved_ver))
                else {
                    return json_response(
                        StatusCode::NOT_FOUND,
                        serde_json::json!({
                            "error": "version_not_found_or_after_cutoff",
                            "package": pkg_name,
                            "version": ver_or_tag
                        }),
                    );
                };
                json_response(StatusCode::OK, ver_obj.clone())
            } else {
                json_response(StatusCode::OK, packument)
            }
        }
        Ok(None) => json_response(
            StatusCode::NOT_FOUND,
            serde_json::json!({
                "error": "package_not_found_or_after_cutoff",
                "package": pkg_name
            }),
        ),
        Err((status, msg)) => json_response(
            status,
            serde_json::json!({"error": "npm_upstream_error", "message": msg}),
        ),
    }
}

async fn fetch_and_filter_npm_packument(
    gw: &Arc<TimeMachineGateway>,
    session: &Arc<SandboxL7Session>,
    upstream_base: &str,
    pkg_name: &str,
    tarball_prefix: &str,
) -> Result<Option<serde_json::Value>, (StatusCode, String)> {
    let mut urls = Vec::new();
    if pkg_name.starts_with('@') {
        let encoded_scoped = pkg_name.replacen('/', "%2f", 1);
        urls.push(format!("{upstream_base}/{encoded_scoped}"));
        urls.push(format!("{upstream_base}/{pkg_name}"));
    } else {
        urls.push(format!("{upstream_base}/{pkg_name}"));
    }

    let mut fetched: Option<(String, Vec<u8>)> = None;
    for u in urls {
        // Force `Accept: application/json` so upstream never returns abbreviated corgi metadata
        // omitting `"time"` when `knowledge_cutoff` is enforced.
        match gw
            .http_client
            .get(&u)
            .header(ACCEPT, "application/json")
            .send()
            .await
        {
            Ok(resp) => {
                if resp.status() == reqwest::StatusCode::NOT_FOUND {
                    continue;
                }
                if !resp.status().is_success() {
                    let st = StatusCode::from_u16(resp.status().as_u16())
                        .unwrap_or(StatusCode::BAD_GATEWAY);
                    return Err((st, format!("upstream npm returned {}", resp.status())));
                }
                let bytes = resp.bytes().await.unwrap_or_default().to_vec();
                fetched = Some((u, bytes));
                break;
            }
            Err(e) => return Err((StatusCode::BAD_GATEWAY, e.to_string())),
        }
    }

    let Some((upstream_url, body_bytes)) = fetched else {
        return Ok(None);
    };

    let cutoff = session.policy.knowledge_cutoff.as_ref();
    let outcome = filter_npm_packument(&body_bytes, cutoff, &upstream_url, tarball_prefix)
        .map_err(|e| (StatusCode::BAD_GATEWAY, e))?;

    let filtered_n = match &outcome {
        NpmFilterOutcome::Allowed { filtered_count, .. } => *filtered_count,
        NpmFilterOutcome::AllFilteredOut { filtered_count, .. } => *filtered_count,
    };
    if filtered_n > 0 {
        gw.filtered_packages_total
            .fetch_add(filtered_n, Ordering::Relaxed);
    }
    session.record_npm_outcome(&outcome);

    match outcome {
        NpmFilterOutcome::Allowed { packument, .. } => Ok(Some(packument)),
        NpmFilterOutcome::AllFilteredOut { .. } => Ok(None),
    }
}

async fn handle_approved_artifact_download(
    gw: &Arc<TimeMachineGateway>,
    session: &Arc<SandboxL7Session>,
    rest: &str,
) -> Response {
    let key = rest.split('/').next().unwrap_or(rest);
    let Some(target_url) = session
        .approved_artifacts
        .get(key)
        .map(|e| e.value().clone())
    else {
        return json_response(
            StatusCode::NOT_FOUND,
            serde_json::json!({
                "error": "unapproved_or_expired_artifact",
                "message": "artifact URL was not approved under this sandbox's knowledge_cutoff"
            }),
        );
    };
    passthrough_get(&gw.http_client, &target_url, None).await
}

async fn handle_l7_git_route(
    gw: &Arc<TimeMachineGateway>,
    session: &Arc<SandboxL7Session>,
    git_rest: &str,
    req: Request,
) -> Response {
    let query = req.uri().query().map(str::to_string);
    let target_url = if git_rest.starts_with("http://") || git_rest.starts_with("https://") {
        match &query {
            Some(q) => format!("{git_rest}?{q}"),
            None => git_rest.to_string(),
        }
    } else {
        match &query {
            Some(q) => format!("https://{git_rest}?{q}"),
            None => format!("https://{git_rest}"),
        }
    };

    let Some((scheme, host, port, path, parsed_query)) = parse_http_target_url(&target_url) else {
        return json_response(
            StatusCode::BAD_REQUEST,
            serde_json::json!({"error": "invalid_git_target_url"}),
        );
    };

    if let Some(reason) = gw.is_disallowed_ssrf_target(&host, port) {
        return json_response(
            StatusCode::FORBIDDEN,
            serde_json::json!({"error": "ssrf_blocked", "message": reason}),
        );
    }

    if let Some(decision) =
        session
            .policy
            .blocked_repos
            .check_http_request(Some(&host), &path, parsed_query.as_deref())
    {
        gw.blocked_repo_requests_total
            .fetch_add(1, Ordering::Relaxed);
        return blocked_repo_response(&decision);
    }

    forward_http_request(
        gw,
        &scheme,
        &host,
        port,
        &path,
        parsed_query.as_deref(),
        req,
    )
    .await
}
