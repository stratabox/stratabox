//! CLI subcommands for VM snapshot management (`snapshot create|ls|inspect|rm|clone`).

use super::args::DEFAULT_CLI_ENDPOINT;
use super::lifecycle_cmd::{
    build_http_client, print_one_or_many_json, request_with_edge_fallback,
};
use super::sandbox_cmd::{parse_env_pairs, QosArg, RestoreModeArg};
use anyhow::{bail, Result};
use clap::{Subcommand, ValueEnum};
use stratabox_control::DEFAULT_ROOT_TOKEN;
use stratabox_proto::id::validate_and_encode_snapshot_id;
use stratabox_proto::models::{
    CloneSnapshotRequest, CreateSnapshotRequest, CreateSnapshotResponse, DeleteSnapshotResponse,
    ListSnapshotsResponse, QoSClass, SandboxInfo, SnapshotInfo, SnapshotKind, SnapshotRestoreMode,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum SnapshotKindArg {
    /// Full independent VM memory and device state snapshot (default)
    #[default]
    #[value(name = "full")]
    Full,
    /// Incremental dirty-page diff snapshot against previous parent snapshot
    #[value(name = "diff")]
    Diff,
}

impl From<SnapshotKindArg> for SnapshotKind {
    fn from(v: SnapshotKindArg) -> Self {
        match v {
            SnapshotKindArg::Full => Self::Full,
            SnapshotKindArg::Diff => Self::Diff,
        }
    }
}

#[derive(Debug, Clone, Subcommand)]
pub enum SnapshotSubcommand {
    /// Capture a reusable VM/sandbox snapshot template (`POST /v1/sandboxes/{id}/snapshots`).
    Create {
        /// Source sandbox ID.
        sandbox_id: String,
        /// Optional explicit snapshot template ID.
        #[arg(long)]
        snapshot_id: Option<String>,
        /// Snapshot kind (`full` or `diff`).
        #[arg(long, value_enum, default_value_t = SnapshotKindArg::Full)]
        kind: SnapshotKindArg,
        /// Keep the source sandbox running after capturing the snapshot.
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        keep_running: bool,
        /// Metadata labels (`--label KEY=VAL`).
        #[arg(long = "label", value_name = "KEY=VAL")]
        labels: Vec<String>,
        /// Output raw `CreateSnapshotResponse` JSON.
        #[arg(long, default_value_t = false)]
        json: bool,
        /// Control-plane or standalone Edge endpoint URL.
        #[arg(long, env = "STRATABOX_ENDPOINT", default_value = DEFAULT_CLI_ENDPOINT)]
        endpoint: String,
        /// IAM bearer token.
        #[arg(long, env = "STRATABOX_TOKEN", default_value = DEFAULT_ROOT_TOKEN)]
        token: String,
    },
    /// List stored VM snapshot templates (`GET /v1/snapshots`).
    #[command(visible_alias = "list")]
    Ls {
        /// Output raw `ListSnapshotsResponse` JSON.
        #[arg(long, default_value_t = false)]
        json: bool,
        /// Control-plane or standalone Edge endpoint URL.
        #[arg(long, env = "STRATABOX_ENDPOINT", default_value = DEFAULT_CLI_ENDPOINT)]
        endpoint: String,
        /// IAM bearer token.
        #[arg(long, env = "STRATABOX_TOKEN", default_value = DEFAULT_ROOT_TOKEN)]
        token: String,
    },
    /// Inspect metadata for a stored snapshot template (`GET /v1/snapshots/{id}`).
    Inspect {
        /// Snapshot ID to inspect.
        snapshot_id: String,
        /// Output raw `SnapshotInfo` JSON.
        #[arg(long, default_value_t = false)]
        json: bool,
        /// Control-plane or standalone Edge endpoint URL.
        #[arg(long, env = "STRATABOX_ENDPOINT", default_value = DEFAULT_CLI_ENDPOINT)]
        endpoint: String,
        /// IAM bearer token.
        #[arg(long, env = "STRATABOX_TOKEN", default_value = DEFAULT_ROOT_TOKEN)]
        token: String,
    },
    /// Delete one or more stored snapshot templates (`DELETE /v1/snapshots/{id}`).
    #[command(visible_alias = "delete")]
    Rm {
        /// Ignore `404 Not Found` errors.
        #[arg(short = 'f', long, default_value_t = false)]
        force: bool,
        /// Output raw JSON response(s).
        #[arg(long, default_value_t = false)]
        json: bool,
        /// Control-plane or standalone Edge endpoint URL.
        #[arg(long, env = "STRATABOX_ENDPOINT", default_value = DEFAULT_CLI_ENDPOINT)]
        endpoint: String,
        /// IAM bearer token.
        #[arg(long, env = "STRATABOX_TOKEN", default_value = DEFAULT_ROOT_TOKEN)]
        token: String,
        /// Snapshot IDs to remove.
        #[arg(required = true)]
        snapshot_ids: Vec<String>,
    },
    /// Clone a new live sandbox from a stored snapshot template (`POST /v1/snapshots/{id}/clone`).
    Clone {
        /// Source snapshot ID.
        snapshot_id: String,
        /// Snapshot restore strategy (`auto`, `file`, or `uffd`).
        #[arg(long, value_enum, default_value_t = RestoreModeArg::Auto)]
        restore_mode: RestoreModeArg,
        /// Optional target IAM project ID.
        #[arg(long)]
        project_id: Option<String>,
        /// Optional task ID tag.
        #[arg(long)]
        task_id: Option<String>,
        /// Optional CPU QoS class (`be` or `ls`).
        #[arg(long, value_enum)]
        qos: Option<QosArg>,
        /// Optional running idle TTL in seconds.
        #[arg(long)]
        ttl: Option<u64>,
        /// Optional idle auto-pause threshold in seconds (`0` disables).
        #[arg(long)]
        idle_auto_pause_secs: Option<u64>,
        /// Output raw `SandboxInfo` JSON.
        #[arg(long, default_value_t = false)]
        json: bool,
        /// Control-plane or standalone Edge endpoint URL.
        #[arg(long, env = "STRATABOX_ENDPOINT", default_value = DEFAULT_CLI_ENDPOINT)]
        endpoint: String,
        /// IAM bearer token.
        #[arg(long, env = "STRATABOX_TOKEN", default_value = DEFAULT_ROOT_TOKEN)]
        token: String,
    },
}

pub(crate) async fn run_snapshot_command(subcommand: SnapshotSubcommand) -> Result<()> {
    let client = build_http_client(120)?;
    match subcommand {
        SnapshotSubcommand::Create {
            sandbox_id,
            snapshot_id,
            kind,
            keep_running,
            labels,
            json,
            endpoint,
            token,
        } => {
            let req = CreateSnapshotRequest {
                snapshot_id,
                snapshot_kind: SnapshotKind::from(kind),
                keep_running,
                labels: parse_env_pairs(&labels)?,
            };
            let body = serde_json::to_value(&req)?;
            let id = sandbox_id.trim();
            let (_, resp): (_, CreateSnapshotResponse) = request_with_edge_fallback(
                &client,
                reqwest::Method::POST,
                &endpoint,
                &token,
                &format!("/v1/sandboxes/{id}/snapshots"),
                Some(&body),
            )
            .await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else {
                println!("{}", resp.snapshot.snapshot_id);
            }
        }
        SnapshotSubcommand::Ls {
            json,
            endpoint,
            token,
        } => {
            let (_, resp): (_, ListSnapshotsResponse) = request_with_edge_fallback(
                &client,
                reqwest::Method::GET,
                &endpoint,
                &token,
                "/v1/snapshots",
                None,
            )
            .await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else {
                println!(
                    "{:<28} {:<10} {:<8} {:<16} SOURCE_SANDBOX",
                    "SNAPSHOT_ID", "BACKEND", "KIND", "EDGE"
                );
                for s in &resp.snapshots {
                    println!(
                        "{:<28} {:<10} {:<8} {:<16} {}",
                        s.snapshot_id, s.backend, s.snapshot_kind, s.edge_id, s.source_sandbox_id
                    );
                }
            }
        }
        SnapshotSubcommand::Inspect {
            snapshot_id,
            json: _,
            endpoint,
            token,
        } => {
            let (_, encoded) = validate_and_encode_snapshot_id(&snapshot_id)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            let (_, info): (_, SnapshotInfo) = request_with_edge_fallback(
                &client,
                reqwest::Method::GET,
                &endpoint,
                &token,
                &format!("/v1/snapshots/{encoded}"),
                None,
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&info)?);
        }
        SnapshotSubcommand::Rm {
            force,
            json,
            endpoint,
            token,
            snapshot_ids,
        } => {
            let mut results = Vec::new();
            let mut errors = Vec::new();
            for raw_id in snapshot_ids {
                let (_, encoded) = match validate_and_encode_snapshot_id(&raw_id) {
                    Ok(p) => p,
                    Err(e) => {
                        errors.push(e.to_string());
                        continue;
                    }
                };
                match request_with_edge_fallback::<DeleteSnapshotResponse>(
                    &client,
                    reqwest::Method::DELETE,
                    &endpoint,
                    &token,
                    &format!("/v1/snapshots/{encoded}"),
                    None,
                )
                .await
                {
                    Ok((_, del)) => {
                        if !json {
                            println!("{}", del.snapshot_id);
                        }
                        results.push(del);
                    }
                    Err(err) if force && err.to_string().contains("HTTP 404") => continue,
                    Err(err) => {
                        eprintln!("failed to remove snapshot {raw_id}: {err}");
                        errors.push(err.to_string());
                    }
                }
            }
            if json {
                print_one_or_many_json(&results)?;
            }
            if !errors.is_empty() {
                bail!("failed removing {} snapshot(s)", errors.len());
            }
        }
        SnapshotSubcommand::Clone {
            snapshot_id,
            restore_mode,
            project_id,
            task_id,
            qos,
            ttl,
            idle_auto_pause_secs,
            json,
            endpoint,
            token,
        } => {
            let (_, encoded) = validate_and_encode_snapshot_id(&snapshot_id)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            let req = CloneSnapshotRequest {
                restore_mode: SnapshotRestoreMode::from(restore_mode),
                project_id,
                task_id,
                qos_class: qos.map(QoSClass::from),
                ttl_running_stop: ttl,
                idle_auto_pause_ms: idle_auto_pause_secs.map(|s| s.saturating_mul(1000)),
                ..CloneSnapshotRequest::default()
            };
            let body = serde_json::to_value(&req)?;
            let (_, info): (_, SandboxInfo) = request_with_edge_fallback(
                &client,
                reqwest::Method::POST,
                &endpoint,
                &token,
                &format!("/v1/snapshots/{encoded}/clone"),
                Some(&body),
            )
            .await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&info)?);
            } else {
                println!("{}", info.sandbox_id);
            }
        }
    }
    Ok(())
}
