//! Bounded-timeout (`250ms`) live cluster resource ID completion (`sandboxes`, `layers`, `snapshots`)
//! with silent empty fallback and `/v1/...` -> `/v1/edge/...` 404 route auto-fallback.

use super::CompletionCandidate;
use crate::ops_cli::args::DEFAULT_CLI_ENDPOINT;
use crate::ops_cli::render::LayerListItem;
use serde::Deserialize;
use std::time::Duration;
use stratabox_control::DEFAULT_ROOT_TOKEN;
use stratabox_proto::error::ApiError;
use stratabox_proto::models::{
    LayerKind, ListSandboxesResponse, ListSnapshotsResponse, SandboxState,
};
use stratabox_proto::routes;

const DYNAMIC_COMPLETE_TIMEOUT: Duration = Duration::from_millis(250);

/// Extract `--endpoint` and `--token` from partial CLI tokens, falling back to environment
/// variables (`STRATABOX_ENDPOINT` / `STRATABOX_TOKEN`) and built-in defaults.
pub(crate) fn resolve_completion_auth(
    prior_words: &[String],
    env_endpoint: Option<&str>,
    env_token: Option<&str>,
) -> (String, String) {
    let mut endpoint: Option<String> = None;
    let mut token: Option<String> = None;

    let mut i = 0usize;
    while i < prior_words.len() {
        let w = prior_words[i].as_str();
        if w == "--" {
            break;
        }
        if let Some(val) = w.strip_prefix("--endpoint=") {
            if !val.trim().is_empty() {
                endpoint = Some(val.trim().to_string());
            }
        } else if w == "--endpoint" {
            if let Some(next) = prior_words.get(i + 1) {
                if !next.trim().is_empty() {
                    endpoint = Some(next.trim().to_string());
                }
                i += 2;
                continue;
            }
        } else if let Some(val) = w.strip_prefix("--token=") {
            if !val.trim().is_empty() {
                token = Some(val.trim().to_string());
            }
        } else if w == "--token" {
            if let Some(next) = prior_words.get(i + 1) {
                if !next.trim().is_empty() {
                    token = Some(next.trim().to_string());
                }
                i += 2;
                continue;
            }
        }
        i += 1;
    }

    let resolved_endpoint = endpoint
        .or_else(|| {
            env_endpoint
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        })
        .unwrap_or_else(|| DEFAULT_CLI_ENDPOINT.to_string());

    let resolved_token = token
        .or_else(|| {
            env_token
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        })
        .unwrap_or_else(|| DEFAULT_ROOT_TOKEN.to_string());

    (resolved_endpoint, resolved_token)
}

#[derive(Debug, Default, Deserialize)]
struct LayerListWire {
    #[serde(default)]
    layers: Vec<LayerListItem>,
}

fn format_sandbox_state_label(state: SandboxState) -> &'static str {
    match state {
        SandboxState::Creating => "CREATING",
        SandboxState::Running => "RUNNING",
        SandboxState::Paused => "PAUSED",
        SandboxState::Stopping => "STOPPING",
        SandboxState::Stopped => "STOPPED",
        SandboxState::Failed => "FAILED",
    }
}

fn format_layer_kind_label(kind: LayerKind) -> &'static str {
    match kind {
        LayerKind::Base => "base",
        LayerKind::Workspace => "workspace",
        LayerKind::Toolkit => "toolkit",
    }
}

fn run_bounded_dynamic_fetch<F, Fut>(fut_fn: F) -> Vec<CompletionCandidate>
where
    F: FnOnce(reqwest::Client) -> Fut,
    Fut: std::future::Future<Output = Option<Vec<CompletionCandidate>>>,
{
    let Ok(client) = reqwest::Client::builder()
        .no_proxy()
        .connect_timeout(Duration::from_millis(200))
        .timeout(DYNAMIC_COMPLETE_TIMEOUT)
        .build()
    else {
        return Vec::new();
    };

    let Ok(rt) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return Vec::new();
    };

    rt.block_on(async move {
        tokio::time::timeout(DYNAMIC_COMPLETE_TIMEOUT, fut_fn(client))
            .await
            .ok()
            .flatten()
            .unwrap_or_default()
    })
}

async fn get_json_with_edge_fallback<T: serde::de::DeserializeOwned>(
    client: &reqwest::Client,
    endpoint: &str,
    token: &str,
    public_path: &str,
    query: &[(&str, &str)],
) -> Option<T> {
    let trimmed = endpoint.trim().trim_end_matches('/');
    let (base, edge_only) = if let Some(b) = trimmed.strip_suffix("/v1/edge") {
        (b.trim_end_matches('/'), true)
    } else if let Some(b) = trimmed.strip_suffix("/v1") {
        (b.trim_end_matches('/'), false)
    } else {
        (trimmed, false)
    };

    if !edge_only {
        let control_url = format!("{base}{public_path}");
        let resp = client
            .get(&control_url)
            .bearer_auth(token)
            .query(query)
            .send()
            .await
            .ok()?;
        let status = resp.status();
        let bytes = resp.bytes().await.ok()?;
        if status.is_success() {
            return serde_json::from_slice(&bytes).ok();
        }
        if status != reqwest::StatusCode::NOT_FOUND
            || serde_json::from_slice::<ApiError>(&bytes).is_ok()
        {
            return None;
        }
    }

    let edge_url = routes::to_edge_url(base, public_path);
    let edge_resp = client
        .get(&edge_url)
        .bearer_auth(token)
        .query(query)
        .send()
        .await
        .ok()?;
    if !edge_resp.status().is_success() {
        return None;
    }
    let edge_bytes = edge_resp.bytes().await.ok()?;
    serde_json::from_slice(&edge_bytes).ok()
}

pub(super) fn fetch_sandbox_candidates(
    endpoint: &str,
    token: &str,
    cur: &str,
) -> Vec<CompletionCandidate> {
    run_bounded_dynamic_fetch(|client| async move {
        let parsed: ListSandboxesResponse =
            get_json_with_edge_fallback(&client, endpoint, token, routes::SANDBOXES, &[]).await?;
        let mut out = Vec::new();
        for sbx in parsed.sandboxes {
            if sbx.state.is_terminal() {
                continue;
            }
            let id = sbx.sandbox_id.to_string();
            if id.starts_with(cur) {
                let desc = format!(
                    "{}/{}",
                    sbx.backend.as_str(),
                    format_sandbox_state_label(sbx.state)
                );
                out.push(CompletionCandidate::new(id, desc));
            }
        }
        Some(out)
    })
}

pub(super) fn fetch_layer_candidates(
    endpoint: &str,
    token: &str,
    filter_kind: Option<LayerKind>,
    cur: &str,
) -> Vec<CompletionCandidate> {
    run_bounded_dynamic_fetch(|client| async move {
        let mut query: Vec<(&str, &str)> = Vec::new();
        if let Some(k) = filter_kind {
            query.push(("kind", format_layer_kind_label(k)));
        }
        let parsed: LayerListWire =
            get_json_with_edge_fallback(&client, endpoint, token, routes::LAYERS, &query).await?;
        let mut out = Vec::new();
        for layer in parsed.layers {
            if let Some(expected) = filter_kind {
                if layer.kind != expected {
                    continue;
                }
            }
            if layer.layer_id.starts_with(cur) {
                out.push(CompletionCandidate::new(
                    layer.layer_id,
                    format_layer_kind_label(layer.kind),
                ));
            }
        }
        Some(out)
    })
}

pub(super) fn fetch_snapshot_candidates(
    endpoint: &str,
    token: &str,
    cur: &str,
) -> Vec<CompletionCandidate> {
    run_bounded_dynamic_fetch(|client| async move {
        let parsed: ListSnapshotsResponse =
            get_json_with_edge_fallback(&client, endpoint, token, routes::SNAPSHOTS, &[]).await?;
        let mut out = Vec::new();
        for snap in parsed.snapshots {
            if snap.snapshot_id.starts_with(cur) {
                let desc = format!("{}/{}", snap.backend.as_str(), snap.snapshot_kind.as_str());
                out.push(CompletionCandidate::new(snap.snapshot_id, desc));
            }
        }
        Some(out)
    })
}
