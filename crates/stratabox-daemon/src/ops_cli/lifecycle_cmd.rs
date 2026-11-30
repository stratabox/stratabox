//! CLI subcommands for sandbox lifecycle (`inspect`, `pause`, `resume`, `fork`).

use super::args::DEFAULT_CLI_ENDPOINT;
use super::render::print_sandboxes_table;
use super::sandbox_cmd::{parse_env_pairs, RestoreModeArg};
pub use super::snapshot_cmd::{SnapshotKindArg, SnapshotSubcommand};
pub(crate) use super::snapshot_cmd::run_snapshot_command;

use anyhow::{bail, Context, Result};
use clap::Args;
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::time::Duration;
use stratabox_control::DEFAULT_ROOT_TOKEN;
use stratabox_proto::models::{
    ForkSandboxRequest, ForkSandboxResponse, PauseResponse, ResumeResponse, SandboxInfo,
    SnapshotRestoreMode,
};
use stratabox_proto::now_epoch_ms;

#[derive(Debug, Clone, Args)]
pub struct InspectArgs {
    /// Sandbox IDs to inspect (`stratabox-<edge_id>-<code>-<uid>`).
    #[arg(required = true)]
    pub sandbox_ids: Vec<String>,
    /// Output raw JSON (`SandboxInfo` or array when multiple IDs are given).
    #[arg(long, default_value_t = false)]
    pub json: bool,
    /// Control-plane or standalone Edge endpoint URL.
    #[arg(long, env = "STRATABOX_ENDPOINT", default_value = DEFAULT_CLI_ENDPOINT)]
    pub endpoint: String,
    /// IAM bearer token.
    #[arg(long, env = "STRATABOX_TOKEN", default_value = DEFAULT_ROOT_TOKEN)]
    pub token: String,
}

#[derive(Debug, Clone, Args)]
pub struct PauseArgs {
    /// Sandbox IDs to pause (`POST /v1/sandboxes/{id}/pause`).
    #[arg(required = true)]
    pub sandbox_ids: Vec<String>,
    /// Output raw JSON response(s).
    #[arg(long, default_value_t = false)]
    pub json: bool,
    /// Control-plane or standalone Edge endpoint URL.
    #[arg(long, env = "STRATABOX_ENDPOINT", default_value = DEFAULT_CLI_ENDPOINT)]
    pub endpoint: String,
    /// IAM bearer token.
    #[arg(long, env = "STRATABOX_TOKEN", default_value = DEFAULT_ROOT_TOKEN)]
    pub token: String,
}

#[derive(Debug, Clone, Args)]
pub struct ResumeArgs {
    /// Sandbox IDs to resume (`POST /v1/sandboxes/{id}/resume`).
    #[arg(required = true)]
    pub sandbox_ids: Vec<String>,
    /// Output raw JSON response(s).
    #[arg(long, default_value_t = false)]
    pub json: bool,
    /// Control-plane or standalone Edge endpoint URL.
    #[arg(long, env = "STRATABOX_ENDPOINT", default_value = DEFAULT_CLI_ENDPOINT)]
    pub endpoint: String,
    /// IAM bearer token.
    #[arg(long, env = "STRATABOX_TOKEN", default_value = DEFAULT_ROOT_TOKEN)]
    pub token: String,
}

#[derive(Debug, Clone, Args)]
pub struct ForkArgs {
    /// Parent sandbox ID to fork (`POST /v1/sandboxes/{id}/fork`).
    pub sandbox_id: String,
    /// Number of independent child sandboxes to fork (`1..=64`).
    #[arg(short = 'n', long, default_value_t = 1)]
    pub count: usize,
    /// Snapshot restore strategy (`auto`, `file`, or `uffd`).
    #[arg(long, value_enum, default_value_t = RestoreModeArg::Auto)]
    pub restore_mode: RestoreModeArg,
    /// Optional running idle TTL override in seconds for forked children.
    #[arg(long)]
    pub ttl: Option<u64>,
    /// Optional idle auto-pause override in seconds for forked children (`0` disables).
    #[arg(long)]
    pub idle_auto_pause_secs: Option<u64>,
    /// Metadata labels (`--label KEY=VAL`).
    #[arg(long = "label", value_name = "KEY=VAL")]
    pub labels: Vec<String>,
    /// Output raw `ForkSandboxResponse` JSON.
    #[arg(long, default_value_t = false)]
    pub json: bool,
    /// Control-plane or standalone Edge endpoint URL.
    #[arg(long, env = "STRATABOX_ENDPOINT", default_value = DEFAULT_CLI_ENDPOINT)]
    pub endpoint: String,
    /// IAM bearer token.
    #[arg(long, env = "STRATABOX_TOKEN", default_value = DEFAULT_ROOT_TOKEN)]
    pub token: String,
}

pub(super) fn build_http_client(timeout_secs: u64) -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(timeout_secs.max(15)))
        .build()
        .context("failed building HTTP client")
}

pub(super) async fn request_with_edge_fallback<Resp: DeserializeOwned>(
    client: &reqwest::Client,
    method: reqwest::Method,
    endpoint: &str,
    token: &str,
    public_path: &str,
    json_body: Option<&serde_json::Value>,
) -> Result<(u16, Resp)> {
    let base = endpoint.trim_end_matches('/');
    let primary_url = format!("{base}{public_path}");
    let method_ref = &method;
    let send_once = |url: String| async move {
        let mut req = client.request(method_ref.clone(), &url).bearer_auth(token);
        if let Some(body) = json_body {
            req = req.json(body);
        }
        let resp = req
            .send()
            .await
            .with_context(|| format!("{method_ref} {url} failed"))?;
        let status = resp.status();
        let is_json = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.to_ascii_lowercase().contains("application/json"));
        let bytes = resp.bytes().await.context("failed reading HTTP response")?;
        Ok::<_, anyhow::Error>((url, status, is_json, bytes))
    };

    let (mut url, mut status, is_json, mut bytes) = send_once(primary_url).await?;
    if status == reqwest::StatusCode::NOT_FOUND && !is_json && bytes.is_empty() {
        if let Some(rest) = public_path.strip_prefix("/v1/") {
            let edge_url = format!("{base}/v1/edge/{rest}");
            let fallback = send_once(edge_url).await?;
            url = fallback.0;
            status = fallback.1;
            bytes = fallback.3;
        }
    }

    if !status.is_success() {
        let body = String::from_utf8_lossy(&bytes);
        bail!(
            "{} {url} returned HTTP {}: {}",
            method,
            status.as_u16(),
            body.trim()
        );
    }

    let decoded = serde_json::from_slice::<Resp>(&bytes)
        .with_context(|| format!("invalid JSON response from {url}"))?;
    Ok((status.as_u16(), decoded))
}

pub(super) fn print_one_or_many_json<T: Serialize>(items: &[T]) -> Result<()> {
    if items.len() == 1 {
        println!("{}", serde_json::to_string_pretty(&items[0])?);
    } else {
        println!("{}", serde_json::to_string_pretty(items)?);
    }
    Ok(())
}

pub(crate) async fn run_inspect_command(args: InspectArgs) -> Result<()> {
    let client = build_http_client(30)?;
    let mut infos = Vec::with_capacity(args.sandbox_ids.len());
    for raw_id in &args.sandbox_ids {
        let id = raw_id.trim();
        let (_, info): (_, SandboxInfo) = request_with_edge_fallback(
            &client,
            reqwest::Method::GET,
            &args.endpoint,
            &args.token,
            &format!("/v1/sandboxes/{id}"),
            None,
        )
        .await?;
        infos.push(info);
    }
    if args.json {
        print_one_or_many_json(&infos)?;
    } else {
        print_sandboxes_table(&infos, now_epoch_ms());
    }
    Ok(())
}

pub(crate) async fn run_pause_command(args: PauseArgs) -> Result<()> {
    let client = build_http_client(60)?;
    let empty = serde_json::json!({});
    let mut out = Vec::with_capacity(args.sandbox_ids.len());
    for raw_id in &args.sandbox_ids {
        let id = raw_id.trim();
        let (_, resp): (_, PauseResponse) = request_with_edge_fallback(
            &client,
            reqwest::Method::POST,
            &args.endpoint,
            &args.token,
            &format!("/v1/sandboxes/{id}/pause"),
            Some(&empty),
        )
        .await?;
        if !args.json {
            println!("{}", resp.sandbox_id);
        }
        out.push(resp);
    }
    if args.json {
        print_one_or_many_json(&out)?;
    }
    Ok(())
}

pub(crate) async fn run_resume_command(args: ResumeArgs) -> Result<()> {
    let client = build_http_client(60)?;
    let empty = serde_json::json!({});
    let mut out = Vec::with_capacity(args.sandbox_ids.len());
    for raw_id in &args.sandbox_ids {
        let id = raw_id.trim();
        let (_, resp): (_, ResumeResponse) = request_with_edge_fallback(
            &client,
            reqwest::Method::POST,
            &args.endpoint,
            &args.token,
            &format!("/v1/sandboxes/{id}/resume"),
            Some(&empty),
        )
        .await?;
        if !args.json {
            println!("{}", resp.sandbox_id);
        }
        out.push(resp);
    }
    if args.json {
        print_one_or_many_json(&out)?;
    }
    Ok(())
}

pub(crate) async fn run_fork_command(args: ForkArgs) -> Result<()> {
    let labels = parse_env_pairs(&args.labels)?;
    let req = ForkSandboxRequest {
        count: args.count,
        restore_mode: SnapshotRestoreMode::from(args.restore_mode),
        ttl_secs: args.ttl,
        auto_pause_idle_secs: args.idle_auto_pause_secs,
        labels,
    };
    let body = serde_json::to_value(&req)?;
    let client = build_http_client(120)?;
    let id = args.sandbox_id.trim();
    let (_, resp): (_, ForkSandboxResponse) = request_with_edge_fallback(
        &client,
        reqwest::Method::POST,
        &args.endpoint,
        &args.token,
        &format!("/v1/sandboxes/{id}/fork"),
        Some(&body),
    )
    .await?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&resp)?);
    } else {
        for sbx in &resp.sandboxes {
            println!("{}", sbx.sandbox_id);
        }
    }
    Ok(())
}
