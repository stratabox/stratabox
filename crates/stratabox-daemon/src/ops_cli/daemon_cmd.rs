//! Daemon & benchmark lifecycle runners (`cluster`, `control`, `edge`, `bench`) and mountns isolation.

use super::args::FirecrackerCliArgs;
use crate::bootstrap::cleanup_process_bootstrap_cache;
use crate::cluster::{ClusterConfig, ClusterEdgeSpec, RunningCluster};
use crate::fs_atomic::write_json_atomic;
use crate::node::{
    bind_reusable_tcp_listener, parse_service_rule_spec, EdgeNodeConfig, RunningEdgeNode,
};
use crate::{run_benchmark_suite, BenchConfig};
use anyhow::{Context, Result};
use nix::mount::{mount, MsFlags};
use nix::sched::{unshare, CloneFlags};
use serde_json::json;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;
use stratabox_control::{
    ApiServerConfig, ControlPlane, ControlPlaneConfig, IamConfig, PlacementConfig, WatcherConfig,
};
use stratabox_proto::models::BackendKind;

/// Isolate daemon commands in their own mount namespace (`CLONE_NEWNS` + `MS_SLAVE | MS_REC` on `/`)
/// before Tokio spawns worker threads (`unshare(CLONE_NEWNS)` fails with `EINVAL` once multi-threaded).
pub(crate) fn enter_private_mount_namespace() -> Result<()> {
    unshare(CloneFlags::CLONE_NEWNS)
        .context("unshare(CLONE_NEWNS) failed before Tokio runtime startup")?;
    mount(
        None::<&str>,
        "/",
        None::<&str>,
        MsFlags::MS_SLAVE | MsFlags::MS_REC,
        None::<&str>,
    )
    .context("mount(/, MS_SLAVE | MS_REC) failed after unshare(CLONE_NEWNS)")?;
    Ok(())
}

async fn wait_for_shutdown_signal() {
    use tokio::signal::unix::{signal, SignalKind};
    let mut sigterm = signal(SignalKind::terminate()).expect("install SIGTERM handler");
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = sigterm.recv() => {}
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_cluster_command(
    listen: SocketAddr,
    edges: usize,
    include_tight_edge: bool,
    root_token: String,
    poll_interval_ms: u64,
    work_dir: Option<PathBuf>,
    service_rules: Vec<String>,
    agent_bin: Option<PathBuf>,
    firecracker: FirecrackerCliArgs,
    ready_file: Option<PathBuf>,
) -> Result<i32> {
    let mut parsed_rules = Vec::with_capacity(service_rules.len());
    for r in &service_rules {
        parsed_rules.push(parse_service_rule_spec(r)?);
    }
    let (fc_jailer, fc_snapshots) = firecracker.into_configs()?;

    let mut cfg = ClusterConfig::multi_edge_ephemeral(edges, include_tight_edge);
    cfg.listen_addr = listen;
    cfg.root_token = root_token;
    cfg.watcher_poll_interval = Duration::from_millis(poll_interval_ms.max(20));
    cfg.service_rules = parsed_rules;
    cfg.agent_binary_path = agent_bin;
    cfg.firecracker_jailer = fc_jailer;
    cfg.firecracker_snapshots = fc_snapshots;
    if let Some(wd) = work_dir {
        cfg.work_dir = wd;
        cfg.clean_work_dir_on_drop = false;
    }
    if include_tight_edge && !cfg.edges.iter().any(|e| e.edge_id == "edge-tight") {
        cfg.edges
            .push(ClusterEdgeSpec::tight("edge-tight", 1, 2048));
    }

    let mut cluster = RunningCluster::start(cfg).await?;
    let manifest = cluster.manifest();
    if let Some(rf) = &ready_file {
        write_json_atomic(rf, &manifest)?;
    }
    tracing::info!(
        endpoint = %cluster.endpoint(),
        edges = cluster.edges().len(),
        "StrataBox local cluster running; press Ctrl+C or send SIGTERM to stop"
    );

    wait_for_shutdown_signal().await;
    cluster.shutdown().await;
    cleanup_process_bootstrap_cache();
    Ok(0)
}

pub(crate) async fn run_control_command(
    listen: SocketAddr,
    seed_edges: Vec<String>,
    root_token: String,
    poll_interval_ms: u64,
    placement_k: usize,
    ready_file: Option<PathBuf>,
) -> Result<i32> {
    let listener = bind_reusable_tcp_listener(listen)?;
    let bound = listener.local_addr()?;
    let endpoint = format!("http://{bound}");

    let cp = ControlPlane::new(ControlPlaneConfig {
        iam: IamConfig {
            root_token,
            ..IamConfig::default()
        },
        watcher: WatcherConfig {
            seed_endpoints: seed_edges,
            seed_edges: Vec::new(),
            poll_interval: Duration::from_millis(poll_interval_ms.max(20)),
            heartbeat_timeout: Duration::from_secs(3)
                .max(Duration::from_millis(poll_interval_ms).saturating_mul(3)),
        },
        placement: PlacementConfig {
            k: placement_k.max(1),
            ..PlacementConfig::default()
        },
        apiserver: ApiServerConfig::default(),
    });

    let _ = cp.watcher.poll_once().await;
    let poller = cp.start_watcher_poller();
    let srv_cp = cp.clone();
    let srv_task = tokio::spawn(async move { srv_cp.serve(listener).await });

    if let Some(rf) = &ready_file {
        write_json_atomic(
            rf,
            &json!({
                "endpoint": endpoint,
                "listen_addr": bound.to_string(),
            }),
        )?;
    }
    tracing::info!(endpoint = %endpoint, "StrataBox stateless ControlPlane listening");

    wait_for_shutdown_signal().await;
    poller.stop();
    srv_task.abort();
    let _ = srv_task.await;
    Ok(0)
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_edge_command(
    edge_id: String,
    listen: SocketAddr,
    public_endpoint: Option<String>,
    work_dir: Option<PathBuf>,
    shared_3fs_dir: Option<PathBuf>,
    base_erofs: Option<PathBuf>,
    is_cloud: bool,
    max_sandboxes: u32,
    memory_mb: u64,
    cpu_cores: u32,
    pids_max: u32,
    hardware_tags: Vec<String>,
    service_rules: Vec<String>,
    agent_bin: Option<PathBuf>,
    firecracker: FirecrackerCliArgs,
    ready_file: Option<PathBuf>,
) -> Result<i32> {
    let mut parsed_rules = Vec::with_capacity(service_rules.len());
    for r in &service_rules {
        parsed_rules.push(parse_service_rule_spec(r)?);
    }
    let (fc_jailer, fc_snapshots) = firecracker.into_configs()?;

    let mut cfg = EdgeNodeConfig::new_ephemeral(&edge_id);
    cfg.listen_addr = listen;
    cfg.public_endpoint = public_endpoint;
    if let Some(wd) = work_dir {
        cfg.work_dir = wd;
        cfg.clean_work_dir_on_drop = false;
    }
    cfg.shared_3fs_dir = shared_3fs_dir;
    cfg.base_erofs_path = base_erofs;
    cfg.is_cloud = is_cloud;
    cfg.supported_backends = BackendKind::ALL.to_vec();
    cfg.hardware_tags = hardware_tags;
    cfg.max_sandboxes = max_sandboxes;
    cfg.memory_capacity_mb = memory_mb;
    cfg.cpu_cores_capacity = cpu_cores;
    cfg.default_pids_max = pids_max;
    cfg.service_rules = parsed_rules;
    cfg.agent_binary_path = agent_bin;
    cfg.firecracker_jailer = fc_jailer;
    cfg.firecracker_snapshots = fc_snapshots;

    let mut node = RunningEdgeNode::start(cfg).await?;
    if let Some(rf) = &ready_file {
        write_json_atomic(
            rf,
            &json!({
                "edge_id": node.edge_id(),
                "endpoint": node.endpoint(),
                "listen_addr": node.listen_addr().to_string(),
            }),
        )?;
    }
    tracing::info!(
        edge_id = %node.edge_id(),
        endpoint = %node.endpoint(),
        "StrataBox Edge daemon listening"
    );

    wait_for_shutdown_signal().await;
    node.shutdown().await;
    cleanup_process_bootstrap_cache();
    Ok(0)
}

pub(crate) async fn run_bench_command(
    output: PathBuf,
    json_out: Option<PathBuf>,
    work_dir: Option<PathBuf>,
    agent_bin: Option<PathBuf>,
) -> Result<i32> {
    let mut cfg = BenchConfig {
        report_markdown_path: output.clone(),
        json_out_path: json_out,
        agent_binary_path: agent_bin,
        ..BenchConfig::default()
    };
    if let Some(wd) = work_dir {
        cfg.work_base_dir = wd;
    }
    let report = run_benchmark_suite(cfg).await?;
    println!(
        "Benchmark suite completed in {:.2}s -> {}",
        report.total_suite_duration_secs,
        output.display()
    );
    Ok(0)
}
