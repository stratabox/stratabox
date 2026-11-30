//! Remote HTTP Control-Plane client commands (`fleet`, `layer ls/rm`, `ps`, `exec`, `rm`).

use super::args::join_exec_command;
use super::render::{
    print_sandboxes_table, render_fleet_dashboard, render_layers_table, FleetDashboardPayload,
    LayerListItem,
};
use crate::layer_cli::LayerKindArg;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Write as _;
use std::time::Duration;
use stratabox_proto::models::{
    BatchStopSandboxesResponse, DeleteLayerResponse, ExecRequest, ExecResponse, LayerKind,
    ListSandboxesResponse, StopSandboxResponse,
};
use stratabox_proto::now_epoch_ms;
use stratabox_proto::routes::{
    encode_layer_id_for_edge_path, LAYERS as ROUTE_LAYERS, SANDBOXES as ROUTE_SANDBOXES,
    WATCHER_FLEET as ROUTE_WATCHER_FLEET,
};

fn build_cli_http_client(timeout_secs: u64) -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(timeout_secs.max(10)))
        .build()
        .context("failed building HTTP client for stratabox CLI")
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct LayerListResponseWire {
    #[serde(default)]
    layers: Vec<LayerListItem>,
}

/// Percent-encode a layer ID for `/v1/layers/{*id}`, preserving path slashes and colons.
pub fn encode_layer_id_path(layer_id: &str) -> String {
    encode_layer_id_for_edge_path(layer_id)
}

pub(crate) async fn run_layer_ls_command(
    endpoint: String,
    token: String,
    kind: Option<LayerKindArg>,
    prefix: Option<String>,
    json_out: bool,
) -> Result<()> {
    let client = build_cli_http_client(60)?;
    let base = endpoint.trim_end_matches('/');
    let url = format!("{base}{ROUTE_LAYERS}");

    let mut query: Vec<(&str, String)> = Vec::new();
    if let Some(k) = kind {
        let kind_str = match LayerKind::from(k) {
            LayerKind::Base => "base",
            LayerKind::Workspace => "workspace",
            LayerKind::Toolkit => "toolkit",
        };
        query.push(("kind", kind_str.to_string()));
    }
    if let Some(pfx) = prefix.filter(|s| !s.trim().is_empty()) {
        query.push(("prefix", pfx));
    }

    let resp = client
        .get(&url)
        .bearer_auth(&token)
        .query(&query)
        .send()
        .await
        .with_context(|| format!("GET {url} failed"))?;
    let status = resp.status();
    let bytes = resp.bytes().await.context("failed reading response body")?;
    if !status.is_success() {
        let body = String::from_utf8_lossy(&bytes);
        bail!(
            "GET {url} returned HTTP {}: {}",
            status.as_u16(),
            body.trim()
        );
    }

    if json_out {
        let val: serde_json::Value =
            serde_json::from_slice(&bytes).context("invalid /v1/layers JSON")?;
        println!("{}", serde_json::to_string_pretty(&val)?);
        return Ok(());
    }

    let parsed: LayerListResponseWire =
        serde_json::from_slice(&bytes).context("invalid ListLayersResponse JSON")?;
    print!("{}", render_layers_table(&parsed.layers, now_epoch_ms()));
    Ok(())
}

pub(crate) async fn run_layer_rm_command(
    force: bool,
    endpoint: String,
    token: String,
    json_out: bool,
    layer_ids: Vec<String>,
) -> Result<()> {
    let client = build_cli_http_client(60)?;
    let base = endpoint.trim_end_matches('/');
    let mut errors: Vec<String> = Vec::new();
    let mut results: Vec<DeleteLayerResponse> = Vec::new();

    for raw_id in layer_ids {
        let layer_id = raw_id.trim();
        if layer_id.is_empty() {
            continue;
        }
        let encoded = encode_layer_id_path(layer_id);
        let url = format!("{base}{ROUTE_LAYERS}/{encoded}");
        let resp = client
            .delete(&url)
            .bearer_auth(&token)
            .send()
            .await
            .with_context(|| format!("DELETE {url} failed"))?;
        let status = resp.status();
        let bytes = resp.bytes().await.context("failed reading response body")?;
        if status.is_success() {
            if let Ok(parsed) = serde_json::from_slice::<DeleteLayerResponse>(&bytes) {
                if !json_out {
                    println!("{}", parsed.layer_id);
                }
                results.push(parsed);
            } else if !json_out {
                println!("{layer_id}");
            }
        } else if status == reqwest::StatusCode::NOT_FOUND && force {
            continue;
        } else {
            let body = String::from_utf8_lossy(&bytes);
            let msg = format!("{layer_id}: HTTP {} {}", status.as_u16(), body.trim());
            eprintln!("failed to remove layer {msg}");
            errors.push(msg);
        }
    }

    if json_out {
        if results.len() == 1 {
            println!("{}", serde_json::to_string_pretty(&results[0])?);
        } else {
            println!("{}", serde_json::to_string_pretty(&results)?);
        }
    }

    if !errors.is_empty() {
        bail!("failed removing {} layer(s)", errors.len());
    }
    Ok(())
}

pub(crate) async fn run_fleet_command(
    endpoint: String,
    token: String,
    json_out: bool,
) -> Result<()> {
    let client = build_cli_http_client(30)?;
    let base = endpoint.trim_end_matches('/');
    let url = format!("{base}{ROUTE_WATCHER_FLEET}");

    let resp = client
        .get(&url)
        .bearer_auth(&token)
        .send()
        .await
        .with_context(|| format!("GET {url} failed"))?;
    let status = resp.status();
    let bytes = resp.bytes().await.context("failed reading response body")?;
    if !status.is_success() {
        let body = String::from_utf8_lossy(&bytes);
        bail!(
            "GET {url} returned HTTP {}: {}",
            status.as_u16(),
            body.trim()
        );
    }

    if json_out {
        let val: serde_json::Value =
            serde_json::from_slice(&bytes).context("invalid /v1/watcher/fleet JSON")?;
        println!("{}", serde_json::to_string_pretty(&val)?);
        return Ok(());
    }

    let fleet: FleetDashboardPayload =
        serde_json::from_slice(&bytes).context("invalid FleetSnapshot JSON")?;
    print!("{}", render_fleet_dashboard(&fleet));
    Ok(())
}

fn parse_env_pairs(raw: &[String]) -> Result<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    for item in raw {
        let (k, v) = item
            .split_once('=')
            .with_context(|| format!("invalid --env '{item}'; expected KEY=VALUE"))?;
        if k.trim().is_empty() {
            bail!("environment variable name in --env '{item}' must not be empty");
        }
        map.insert(k.to_string(), v.to_string());
    }
    Ok(map)
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_exec_command(
    sandbox_id: String,
    cwd: Option<String>,
    user: Option<String>,
    timeout_secs: u64,
    session_id: String,
    env_vars: Vec<String>,
    endpoint: String,
    token: String,
    json_out: bool,
    cmd: Vec<String>,
) -> Result<i32> {
    let env = parse_env_pairs(&env_vars)?;
    let cmd_str = join_exec_command(&cmd);
    let timeout_ms = timeout_secs.max(1).saturating_mul(1000);
    let http_timeout_secs = timeout_secs.saturating_add(15).max(60);

    let req = ExecRequest {
        session_id,
        cmd: cmd_str,
        cwd,
        env,
        user,
        timeout_ms,
        ..ExecRequest::default()
    };

    let client = build_cli_http_client(http_timeout_secs)?;
    let base = endpoint.trim_end_matches('/');
    let url = format!("{base}{ROUTE_SANDBOXES}/{sandbox_id}/exec");

    let resp = client
        .post(&url)
        .bearer_auth(&token)
        .json(&req)
        .send()
        .await
        .with_context(|| format!("POST {url} failed"))?;
    let status = resp.status();
    let bytes = resp.bytes().await.context("failed reading response body")?;
    if !status.is_success() {
        let body = String::from_utf8_lossy(&bytes);
        bail!(
            "POST {url} returned HTTP {}: {}",
            status.as_u16(),
            body.trim()
        );
    }

    let parsed: ExecResponse =
        serde_json::from_slice(&bytes).context("invalid ExecResponse JSON")?;

    if json_out {
        println!("{}", serde_json::to_string_pretty(&parsed)?);
    } else {
        if !parsed.stdout.is_empty() {
            let mut stdout = std::io::stdout().lock();
            let _ = stdout.write_all(parsed.stdout.as_bytes());
            let _ = stdout.flush();
        }
        if !parsed.stderr.is_empty() {
            let mut stderr = std::io::stderr().lock();
            let _ = stderr.write_all(parsed.stderr.as_bytes());
            let _ = stderr.flush();
        }
    }

    Ok(parsed.exit_code)
}

pub(crate) async fn run_ps_command(
    endpoint: String,
    token: String,
    project_id: Option<String>,
    state: Option<String>,
    backend: Option<String>,
    all: bool,
    json_out: bool,
) -> Result<()> {
    let client = build_cli_http_client(60)?;
    let base = endpoint.trim_end_matches('/');
    let url = format!("{base}{ROUTE_SANDBOXES}");

    let mut query: Vec<(&str, String)> = Vec::new();
    if let Some(pid) = project_id.filter(|s| !s.trim().is_empty()) {
        query.push(("project_id", pid));
    }
    if let Some(st) = state.filter(|s| !s.trim().is_empty()) {
        query.push(("state", st));
    }
    if let Some(bk) = backend.filter(|s| !s.trim().is_empty()) {
        query.push(("backend", bk));
    }
    if all {
        query.push(("include_stopped", "true".to_string()));
    }

    let resp = client
        .get(&url)
        .bearer_auth(&token)
        .query(&query)
        .send()
        .await
        .with_context(|| format!("GET {url} failed"))?;

    let status = resp.status();
    let bytes = resp.bytes().await.context("failed reading response body")?;
    if !status.is_success() {
        let body = String::from_utf8_lossy(&bytes);
        bail!(
            "GET {url} returned HTTP {}: {}",
            status.as_u16(),
            body.trim()
        );
    }

    let parsed: ListSandboxesResponse =
        serde_json::from_slice(&bytes).context("invalid ListSandboxesResponse JSON")?;

    if json_out {
        println!("{}", serde_json::to_string_pretty(&parsed)?);
        return Ok(());
    }

    print_sandboxes_table(&parsed.sandboxes, now_epoch_ms());
    Ok(())
}

pub(crate) async fn run_rm_command(
    force: bool,
    project_id: Option<String>,
    json_out: bool,
    endpoint: String,
    token: String,
    sandbox_ids: Vec<String>,
) -> Result<()> {
    let project_id = project_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    if project_id.is_none() && sandbox_ids.is_empty() {
        bail!("specify at least one SANDBOX_ID or --project-id <pid>");
    }

    let client = build_cli_http_client(60)?;
    let base = endpoint.trim_end_matches('/');
    let mut errors: Vec<String> = Vec::new();
    let mut stopped_json: Vec<StopSandboxResponse> = Vec::new();

    if let Some(pid) = project_id {
        let url = format!("{base}{ROUTE_SANDBOXES}");
        let resp = client
            .delete(&url)
            .bearer_auth(&token)
            .query(&[("project_id", pid.as_str())])
            .send()
            .await
            .with_context(|| format!("DELETE {url}?project_id={pid} failed"))?;

        let status = resp.status();
        let bytes = resp.bytes().await.context("failed reading response body")?;
        if !status.is_success() {
            let body = String::from_utf8_lossy(&bytes);
            bail!(
                "DELETE {url}?project_id={pid} returned HTTP {}: {}",
                status.as_u16(),
                body.trim()
            );
        }
        let batch: BatchStopSandboxesResponse =
            serde_json::from_slice(&bytes).context("invalid BatchStopSandboxesResponse JSON")?;
        if json_out && sandbox_ids.is_empty() {
            println!("{}", serde_json::to_string_pretty(&batch)?);
            return Ok(());
        }
        for id in &batch.stopped_ids {
            if !json_out {
                println!("{id}");
            }
        }
        for (id, reason) in &batch.failed {
            eprintln!("failed to stop {id}: {reason}");
            if !force {
                errors.push(format!("{id}: {reason}"));
            }
        }
    }

    for id in sandbox_ids {
        let url = format!("{base}{ROUTE_SANDBOXES}/{id}");
        let resp = client
            .delete(&url)
            .bearer_auth(&token)
            .send()
            .await
            .with_context(|| format!("DELETE {url} failed"))?;
        let status = resp.status();
        let bytes = resp.bytes().await.unwrap_or_default();
        if status.is_success() {
            if let Ok(parsed) = serde_json::from_slice::<StopSandboxResponse>(&bytes) {
                if !json_out {
                    println!("{}", parsed.sandbox_id);
                }
                stopped_json.push(parsed);
            } else if !json_out {
                println!("{id}");
            }
        } else if status == reqwest::StatusCode::NOT_FOUND && force {
            continue;
        } else {
            let body = String::from_utf8_lossy(&bytes);
            let msg = format!("{id}: HTTP {} {}", status.as_u16(), body.trim());
            eprintln!("failed to stop {msg}");
            errors.push(msg);
        }
    }

    if json_out {
        if stopped_json.len() == 1 {
            println!("{}", serde_json::to_string_pretty(&stopped_json[0])?);
        } else {
            println!("{}", serde_json::to_string_pretty(&stopped_json)?);
        }
    }

    if !errors.is_empty() {
        bail!("failed removing {} sandbox(es)", errors.len());
    }
    Ok(())
}
