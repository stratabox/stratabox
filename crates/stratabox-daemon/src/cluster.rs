//! Programmatic and CLI multi-edge StrataBox cluster runner (`stratabox-daemon cluster` and [`RunningCluster`]).
//!
//! Starts 1..N [`RunningEdgeNode`] instances alongside a stateless [`ControlPlane`] (`IAM`,
//! `Watcher`, `PlacementEngine`, `ApiServer`), imports shared EROFS layers across the cluster,
//! and supports mid-session stateless control-plane restart.

use crate::bootstrap::{
    ensure_default_base_erofs, load_startup_oci_manifests, locate_agent_binary,
};
use crate::fs_atomic::default_writable_work_base_dir;
use crate::layer_cli::import_layer_source;
use crate::node::{bind_reusable_tcp_listener, EdgeNodeConfig, RunningEdgeNode};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;
use stratabox_control::{
    ApiServerConfig, ControlPlane, ControlPlaneConfig, IamConfig, PlacementConfig, WatcherConfig,
    WatcherPollerHandle, DEFAULT_ROOT_TOKEN,
};
use stratabox_proto::elf::is_static_elf_binary;
use stratabox_proto::iam::ProjectQuotas;
use stratabox_proto::models::{BackendKind, LayerKind, RegisterEdgeRequest};
use stratabox_sandbox::{EndpointRule, FirecrackerJailerConfig, FirecrackerSnapshotConfig};
use stratabox_storage::fs_util::remove_any_entry;
use stratabox_storage::LayerRecord;
use tokio::task::JoinHandle;
use uuid::Uuid;

/// Per-edge specification inside a [`ClusterConfig`].
#[derive(Debug, Clone)]
pub struct ClusterEdgeSpec {
    pub edge_id: String,
    pub is_cloud: bool,
    pub supported_backends: Vec<BackendKind>,
    pub hardware_tags: Vec<String>,
    pub max_sandboxes: u32,
    pub memory_capacity_mb: u64,
    pub cpu_cores_capacity: u32,
    pub default_pids_max: u32,
}

impl ClusterEdgeSpec {
    pub fn standard(edge_id: impl Into<String>) -> Self {
        Self {
            edge_id: edge_id.into(),
            is_cloud: false,
            supported_backends: BackendKind::ALL.to_vec(),
            hardware_tags: Vec::new(),
            max_sandboxes: 64,
            memory_capacity_mb: 64 * 1024,
            cpu_cores_capacity: 16,
            default_pids_max: 256,
        }
    }

    /// Low-capacity edge specification (`max_sandboxes = 1`) for testing `503 RESOURCE_EXHAUSTED`
    /// node-local admission rejection & `ApiServer` transparent placement retry.
    pub fn tight(edge_id: impl Into<String>, max_sandboxes: u32, memory_capacity_mb: u64) -> Self {
        Self {
            edge_id: edge_id.into(),
            is_cloud: false,
            supported_backends: BackendKind::ALL.to_vec(),
            hardware_tags: vec!["cpu".into(), "kvm".into(), "tight-only".into()],
            max_sandboxes,
            memory_capacity_mb,
            cpu_cores_capacity: 4,
            default_pids_max: 256,
        }
    }
}

/// Configuration for launching a full local StrataBox cluster (`ControlPlane` + $N$ real `Edge`s).
#[derive(Debug, Clone)]
pub struct ClusterConfig {
    pub listen_addr: SocketAddr,
    pub root_token: String,
    pub root_quotas: ProjectQuotas,
    pub work_dir: PathBuf,
    pub clean_work_dir_on_drop: bool,
    pub watcher_poll_interval: Duration,
    pub placement_k: usize,
    pub edges: Vec<ClusterEdgeSpec>,
    pub service_rules: Vec<(String, EndpointRule)>,
    pub agent_binary_path: Option<PathBuf>,
    pub firecracker_jailer: FirecrackerJailerConfig,
    pub firecracker_snapshots: FirecrackerSnapshotConfig,
}

impl ClusterConfig {
    /// Default multi-edge topology (`edge-01`, `edge-02`, and optional `edge-tight`).
    pub fn multi_edge_ephemeral(num_standard_edges: usize, include_tight_edge: bool) -> Self {
        let mut edges = Vec::new();
        for idx in 1..=num_standard_edges.max(1) {
            edges.push(ClusterEdgeSpec::standard(format!("edge-{idx:02}")));
        }
        if include_tight_edge {
            edges.push(ClusterEdgeSpec::tight("edge-tight", 1, 2048));
        }
        let work_dir = default_writable_work_base_dir().join(format!(
            "stratabox-cluster-{}",
            &Uuid::new_v4().simple().to_string()[..12]
        ));
        Self {
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            root_token: DEFAULT_ROOT_TOKEN.to_string(),
            root_quotas: ProjectQuotas::unlimited(),
            work_dir,
            clean_work_dir_on_drop: true,
            watcher_poll_interval: Duration::from_millis(500),
            placement_k: 2,
            edges,
            service_rules: Vec::new(),
            agent_binary_path: None,
            firecracker_jailer: FirecrackerJailerConfig::default(),
            firecracker_snapshots: FirecrackerSnapshotConfig::default(),
        }
    }
}

/// Ready-file JSON schema written when `--ready-file <path>` is passed to `stratabox-daemon`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterReadyManifest {
    pub endpoint: String,
    pub listen_addr: String,
    pub root_token: String,
    pub shared_3fs_dir: PathBuf,
    pub base_erofs_path: PathBuf,
    pub edges: Vec<EdgeEndpointEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EdgeEndpointEntry {
    pub edge_id: String,
    pub endpoint: String,
    pub max_sandboxes: u32,
    pub memory_capacity_mb: u64,
}

/// Live local StrataBox cluster managing `ControlPlane` + $N$ `RunningEdgeNode`s with deterministic teardown.
pub struct RunningCluster {
    listen_addr: SocketAddr,
    endpoint: String,
    root_token: String,
    root_quotas: ProjectQuotas,
    watcher_poll_interval: Duration,
    placement_k: usize,
    work_dir: PathBuf,
    shared_3fs_dir: PathBuf,
    base_erofs_path: PathBuf,
    clean_work_dir_on_drop: bool,
    stopped: bool,
    control: Option<ControlPlane>,
    watcher_poller: Option<WatcherPollerHandle>,
    api_server_task: Option<JoinHandle<std::io::Result<()>>>,
    edges: Vec<RunningEdgeNode>,
}

impl RunningCluster {
    pub async fn start(config: ClusterConfig) -> Result<Self> {
        let work_dir_prep = config.work_dir.clone();
        let agent_override = config.agent_binary_path.clone();
        let (shared_3fs_dir, agent_bin, base_erofs_path) =
            tokio::task::spawn_blocking(move || -> Result<(PathBuf, PathBuf, PathBuf)> {
                fs::create_dir_all(&work_dir_prep).with_context(|| {
                    format!(
                        "failed creating cluster work_dir {}",
                        work_dir_prep.display()
                    )
                })?;
                let shared_3fs_dir = work_dir_prep.join("shared_3fs");
                fs::create_dir_all(&shared_3fs_dir)?;

                let agent_bin = locate_agent_binary(agent_override.as_deref())?;
                tracing::info!(
                    agent_bin = %agent_bin.display(),
                    is_static = is_static_elf_binary(&agent_bin),
                    "resolved stratabox-agent binary for local cluster"
                );
                let base_erofs_path = shared_3fs_dir.join("base-default.erofs");
                ensure_default_base_erofs(&base_erofs_path, &agent_bin)?;
                Ok((shared_3fs_dir, agent_bin, base_erofs_path))
            })
            .await
            .context("cluster bootstrap task panicked")??;

        let mut running_edges = Vec::with_capacity(config.edges.len());
        for spec in &config.edges {
            let node_work_dir = config.work_dir.join("edges").join(&spec.edge_id);
            let mut node_cfg = EdgeNodeConfig::new_ephemeral(&spec.edge_id);
            node_cfg.work_dir = node_work_dir;
            node_cfg.clean_work_dir_on_drop = config.clean_work_dir_on_drop;
            node_cfg.shared_3fs_dir = Some(shared_3fs_dir.clone());
            node_cfg.bootstrap_default_base = true;
            node_cfg.base_erofs_path = Some(base_erofs_path.clone());
            node_cfg.is_cloud = spec.is_cloud;
            node_cfg.supported_backends = spec.supported_backends.clone();
            node_cfg.hardware_tags = spec.hardware_tags.clone();
            node_cfg.max_sandboxes = spec.max_sandboxes;
            node_cfg.memory_capacity_mb = spec.memory_capacity_mb;
            node_cfg.cpu_cores_capacity = spec.cpu_cores_capacity;
            node_cfg.default_pids_max = spec.default_pids_max;
            node_cfg.service_rules = config.service_rules.clone();
            node_cfg.agent_binary_path = Some(agent_bin.clone());
            node_cfg.firecracker_jailer = config.firecracker_jailer.clone();
            node_cfg.firecracker_snapshots = config.firecracker_snapshots.clone();

            let started = RunningEdgeNode::start(node_cfg).await?;
            running_edges.push(started);
        }

        let cluster_layers_dir = config.work_dir.join("layers");
        for edge in &running_edges {
            let _ = load_startup_oci_manifests(
                edge.shared_storage(),
                &[config.work_dir.as_path(), cluster_layers_dir.as_path()],
            );
        }

        let listener = bind_reusable_tcp_listener(config.listen_addr)?;
        let bound_addr = listener.local_addr()?;
        let endpoint = format!("http://{bound_addr}");

        let seed_edges: Vec<RegisterEdgeRequest> = running_edges
            .iter()
            .map(|e| RegisterEdgeRequest {
                edge_id: e.edge_id().to_string(),
                endpoint: e.endpoint().to_string(),
                is_cloud: e.daemon().config().is_cloud,
            })
            .collect();

        let cp = ControlPlane::new(ControlPlaneConfig {
            iam: IamConfig {
                root_token: config.root_token.clone(),
                root_quotas: config.root_quotas.clone(),
                db_path: Some(IamConfig::resolve_db_path_for_state_dir(&config.work_dir)),
                ..IamConfig::default()
            },
            watcher: WatcherConfig {
                seed_endpoints: Vec::new(),
                seed_edges,
                poll_interval: config.watcher_poll_interval,
                heartbeat_timeout: Duration::from_secs(3),
            },
            placement: PlacementConfig {
                k: config.placement_k,
                ..PlacementConfig::default()
            },
            apiserver: ApiServerConfig::default(),
        });

        let _ = cp.watcher.poll_once().await;
        let poller = cp.start_watcher_poller();
        let cp_for_srv = cp.clone();
        let api_task = tokio::spawn(async move { cp_for_srv.serve(listener).await });

        Ok(Self {
            listen_addr: bound_addr,
            endpoint,
            root_token: config.root_token,
            root_quotas: config.root_quotas,
            watcher_poll_interval: config.watcher_poll_interval,
            placement_k: config.placement_k,
            work_dir: config.work_dir,
            shared_3fs_dir,
            base_erofs_path,
            clean_work_dir_on_drop: config.clean_work_dir_on_drop,
            stopped: false,
            control: Some(cp),
            watcher_poller: Some(poller),
            api_server_task: Some(api_task),
            edges: running_edges,
        })
    }

    pub fn listen_addr(&self) -> SocketAddr {
        self.listen_addr
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    pub fn root_token(&self) -> &str {
        &self.root_token
    }

    pub fn shared_3fs_dir(&self) -> &Path {
        &self.shared_3fs_dir
    }

    pub fn base_erofs_path(&self) -> &Path {
        &self.base_erofs_path
    }

    pub fn edges(&self) -> &[RunningEdgeNode] {
        &self.edges
    }

    pub fn edge(&self, edge_id: &str) -> Option<&RunningEdgeNode> {
        self.edges.iter().find(|e| e.edge_id() == edge_id)
    }

    pub fn control_plane(&self) -> &ControlPlane {
        self.control.as_ref().expect("ControlPlane is active")
    }

    pub fn manifest(&self) -> ClusterReadyManifest {
        ClusterReadyManifest {
            endpoint: self.endpoint.clone(),
            listen_addr: self.listen_addr.to_string(),
            root_token: self.root_token.clone(),
            shared_3fs_dir: self.shared_3fs_dir.clone(),
            base_erofs_path: self.base_erofs_path.clone(),
            edges: self
                .edges
                .iter()
                .map(|e| EdgeEndpointEntry {
                    edge_id: e.edge_id().to_string(),
                    endpoint: e.endpoint().to_string(),
                    max_sandboxes: e.daemon().config().max_sandboxes,
                    memory_capacity_mb: e.daemon().config().memory_capacity_mb,
                })
                .collect(),
        }
    }

    /// Import a local directory as an immutable composable EROFS layer (`Workspace`, `Toolkit`, or `Base`)
    /// and publish it to `shared_3fs_dir` so every `Edge` in the cluster can mount it immediately.
    pub fn import_directory_layer(
        &self,
        layer_id: &str,
        kind: LayerKind,
        source_dir: &Path,
    ) -> Result<LayerRecord> {
        let import_tmp = self.work_dir.join("layer-importer");
        import_layer_source(
            &import_tmp,
            Some(&self.shared_3fs_dir),
            layer_id,
            kind,
            source_dir,
        )
    }

    /// Stop and replace the entire `ControlPlane` (`ApiServer`, `Watcher`, `PlacementEngine`, `IAM`)
    /// mid-session while all `Edge` nodes and live sandboxes remain running.
    ///
    /// The replacement `Watcher` receives only raw `http://127.0.0.1:<port>` URLs (`seed_endpoints`)
    /// and rediscovers `{edge_id -> endpoint}` and live sandbox counts by polling `/v1/edge/heartbeat`,
    /// while `ApiServer` routes existing sandboxes via `stratabox-<edge_id>-...` ID decoding.
    pub async fn restart_control_plane(&mut self) -> Result<()> {
        if let Some(poller) = self.watcher_poller.take() {
            poller.stop();
        }
        if let Some(task) = self.api_server_task.take() {
            task.abort();
            let _ = task.await;
        }
        self.control.take();

        let raw_seed_endpoints: Vec<String> = self
            .edges
            .iter()
            .map(|e| e.endpoint().to_string())
            .collect();

        let listener = bind_reusable_tcp_listener(self.listen_addr)?;
        let fresh_cp = ControlPlane::new(ControlPlaneConfig {
            iam: IamConfig {
                root_token: self.root_token.clone(),
                root_quotas: self.root_quotas.clone(),
                db_path: Some(IamConfig::resolve_db_path_for_state_dir(&self.work_dir)),
                ..IamConfig::default()
            },
            watcher: WatcherConfig {
                seed_endpoints: raw_seed_endpoints,
                seed_edges: Vec::new(),
                poll_interval: self.watcher_poll_interval,
                heartbeat_timeout: Duration::from_secs(3),
            },
            placement: PlacementConfig {
                k: self.placement_k,
                ..PlacementConfig::default()
            },
            apiserver: ApiServerConfig::default(),
        });

        let poller = fresh_cp.start_watcher_poller();
        let cp_for_srv = fresh_cp.clone();
        let api_task = tokio::spawn(async move { cp_for_srv.serve(listener).await });

        self.control = Some(fresh_cp);
        self.watcher_poller = Some(poller);
        self.api_server_task = Some(api_task);
        Ok(())
    }

    /// Deterministically stop the control plane and all edge nodes, cleaning up every sandbox,
    /// cgroup, mount, veth, and VM.
    pub async fn shutdown(&mut self) {
        if self.stopped {
            return;
        }
        self.stopped = true;
        if let Some(poller) = self.watcher_poller.take() {
            poller.stop();
        }
        if let Some(task) = self.api_server_task.take() {
            task.abort();
            let _ = task.await;
        }
        self.control.take();

        for edge in &mut self.edges {
            edge.shutdown().await;
        }
        self.edges.clear();

        if self.clean_work_dir_on_drop {
            let _ = remove_any_entry(&self.work_dir);
        }
    }

    /// Synchronously stop the control plane and all edge nodes (sandboxes, VMs, FnCall pools,
    /// cgroups, and EROFS/FUSE/OverlayFS mounts) without requiring `.await`.
    pub fn shutdown_blocking_cleanup(&mut self) {
        self.teardown_resources_sync();
    }

    fn teardown_resources_sync(&mut self) {
        if self.stopped {
            return;
        }
        self.stopped = true;
        if let Some(poller) = self.watcher_poller.take() {
            poller.stop();
        }
        if let Some(task) = self.api_server_task.take() {
            task.abort();
        }
        self.control.take();

        for edge in &mut self.edges {
            edge.shutdown_blocking_cleanup();
        }
        self.edges.clear();

        if self.clean_work_dir_on_drop {
            let _ = remove_any_entry(&self.work_dir);
        }
    }
}

impl Drop for RunningCluster {
    fn drop(&mut self) {
        self.teardown_resources_sync();
    }
}
