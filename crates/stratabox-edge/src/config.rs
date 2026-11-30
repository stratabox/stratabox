//! Node-local `EdgeConfig` settings and watermark threshold configuration.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;
use stratabox_proto::{BackendKind, RemoteSnapshotS3Config};

pub const DEFAULT_TERMINAL_RECORD_RETENTION_SECS: u64 = 900;
pub const DEFAULT_MAX_TERMINAL_RECORDS: usize = 2048;
pub const DEFAULT_MIN_HOST_MEM_AVAILABLE_MB: u64 = 256;
pub const DEFAULT_MIN_HOST_DISK_AVAILABLE_MB: u64 = 512;
pub const DEFAULT_MIN_HOST_INODE_FREE_PCT: f64 = 5.0;
pub const DEFAULT_MAX_HOST_CPU_UTILIZATION: f64 = 0.98;
pub const DEFAULT_MIN_HOST_SWAP_FREE_PCT: f64 = 0.0;
pub const DEFAULT_MAX_CONCURRENT_SNAPSHOTS: usize = 4;
pub const DEFAULT_SNAPSHOT_IO_TIMEOUT_MS: u64 = 120_000;
pub const DEFAULT_PYPI_UPSTREAM_URL: &str = "https://pypi.org";
pub const DEFAULT_NPM_UPSTREAM_URL: &str = "https://registry.npmjs.org";

fn default_terminal_record_retention_secs() -> u64 {
    DEFAULT_TERMINAL_RECORD_RETENTION_SECS
}
fn default_max_terminal_records() -> usize {
    DEFAULT_MAX_TERMINAL_RECORDS
}
fn default_min_host_mem_available_mb() -> u64 {
    DEFAULT_MIN_HOST_MEM_AVAILABLE_MB
}
fn default_min_host_disk_available_mb() -> u64 {
    DEFAULT_MIN_HOST_DISK_AVAILABLE_MB
}
fn default_min_host_inode_free_pct() -> f64 {
    DEFAULT_MIN_HOST_INODE_FREE_PCT
}
fn default_max_host_cpu_utilization() -> f64 {
    DEFAULT_MAX_HOST_CPU_UTILIZATION
}
fn default_min_host_swap_free_pct() -> f64 {
    DEFAULT_MIN_HOST_SWAP_FREE_PCT
}
fn default_max_concurrent_snapshots() -> usize {
    DEFAULT_MAX_CONCURRENT_SNAPSHOTS
}
fn default_snapshot_io_timeout_ms() -> u64 {
    DEFAULT_SNAPSHOT_IO_TIMEOUT_MS
}
fn default_pypi_upstream_url() -> String {
    DEFAULT_PYPI_UPSTREAM_URL.to_string()
}
fn default_npm_upstream_url() -> String {
    DEFAULT_NPM_UPSTREAM_URL.to_string()
}
fn default_l7_gateway_bind_addr() -> SocketAddr {
    SocketAddr::from(([0, 0, 0, 0], 0))
}

/// Host resource admission watermark thresholds.
///
/// Setting a threshold to `0` (or `>= 1.0` for `max_host_cpu_utilization`) disables that check.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct HostWatermarkThresholds {
    pub min_host_mem_available_mb: u64,
    pub min_host_disk_available_mb: u64,
    pub min_host_inode_free_pct: f64,
    pub max_host_cpu_utilization: f64,
    pub min_host_swap_free_pct: f64,
}

impl Default for HostWatermarkThresholds {
    fn default() -> Self {
        Self {
            min_host_mem_available_mb: DEFAULT_MIN_HOST_MEM_AVAILABLE_MB,
            min_host_disk_available_mb: DEFAULT_MIN_HOST_DISK_AVAILABLE_MB,
            min_host_inode_free_pct: DEFAULT_MIN_HOST_INODE_FREE_PCT,
            max_host_cpu_utilization: DEFAULT_MAX_HOST_CPU_UTILIZATION,
            min_host_swap_free_pct: DEFAULT_MIN_HOST_SWAP_FREE_PCT,
        }
    }
}

impl HostWatermarkThresholds {
    /// Disable all host resource circuit-breaker checks.
    pub const fn disabled() -> Self {
        Self {
            min_host_mem_available_mb: 0,
            min_host_disk_available_mb: 0,
            min_host_inode_free_pct: 0.0,
            max_host_cpu_utilization: 0.0,
            min_host_swap_free_pct: 0.0,
        }
    }
}

/// Node-local configuration for an `EdgeDaemon` instance.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EdgeConfig {
    /// Globally unique node identifier embedded into every `SandboxId` (`stratabox-<edge_id>-...`).
    pub edge_id: String,
    /// Local TCP socket address where the Axum `/v1/edge/*` server listens.
    pub listen_addr: SocketAddr,
    /// Reachable base URL advertised to `Watcher` & `ApiServer` in `EdgeHeartbeatSnapshot`.
    pub public_endpoint: String,
    /// `true` if this node runs in an elastic cloud-bursting pool; `false` for on-prem.
    pub is_cloud: bool,
    /// Backends enabled on this node (intersected with `runtime.supported_backends()`).
    pub supported_backends: Vec<BackendKind>,
    /// Hardware capability tags advertised by this node (e.g. `["cpu", "kvm"]`).
    /// When empty, `EdgeDaemon::new` inherits `runtime.hardware_tags()`.
    pub hardware_tags: Vec<String>,
    /// Hard node-local concurrency ceiling across live sandboxes and in-flight `FnCall`s.
    pub max_sandboxes: u32,
    /// Hard node-local memory admission budget in MiB.
    pub memory_capacity_mb: u64,
    /// Physical/logical CPU core capacity reported in `EdgeHeartbeatSnapshot`.
    pub cpu_cores_capacity: u32,
    /// Period between background TTL reaper sweeps (`Duration::ZERO` disables background loop).
    pub ttl_check_interval: Duration,
    /// Period between background `Aether` health-check sweeps (`Duration::ZERO` disables loop).
    pub health_check_interval: Duration,
    /// Host-private directory holding per-sandbox control sockets (never mounted into sandboxes).
    pub runtime_base_dir: PathBuf,
    /// Retention window (in seconds) for `Stopped`/`Failed` terminal records before eviction.
    #[serde(default = "default_terminal_record_retention_secs")]
    pub terminal_record_retention_secs: u64,
    /// Maximum number of `Stopped`/`Failed` terminal records retained in memory.
    #[serde(default = "default_max_terminal_records")]
    pub max_terminal_records: usize,
    /// Reject new admissions with `503 RESOURCE_EXHAUSTED` if host `MemAvailable` drops below this MiB floor (`0` disables).
    #[serde(default = "default_min_host_mem_available_mb")]
    pub min_host_mem_available_mb: u64,
    /// Reject new admissions with `503 RESOURCE_EXHAUSTED` if host disk free space drops below this MiB floor (`0` disables).
    #[serde(default = "default_min_host_disk_available_mb")]
    pub min_host_disk_available_mb: u64,
    /// Reject new admissions with `503 RESOURCE_EXHAUSTED` if host free inode percentage drops below this threshold (`<= 0.0` disables).
    #[serde(default = "default_min_host_inode_free_pct")]
    pub min_host_inode_free_pct: f64,
    /// Reject new admissions with `503 RESOURCE_EXHAUSTED` if host CPU utilization exceeds this ratio in `(0.0, 1.0)` (`<= 0.0` or `>= 1.0` disables).
    #[serde(default = "default_max_host_cpu_utilization")]
    pub max_host_cpu_utilization: f64,
    /// Reject new admissions with `503 RESOURCE_EXHAUSTED` if host free swap percentage drops below this threshold when swap is configured (`<= 0.0` disables).
    #[serde(default = "default_min_host_swap_free_pct")]
    pub min_host_swap_free_pct: f64,
    /// Maximum concurrent heavy snapshot disk I/O operations (`pause`, `create_snapshot`,
    /// `fork`, and background cold-snapshot materialization). Default `4`.
    #[serde(default = "default_max_concurrent_snapshots")]
    pub max_concurrent_snapshots: usize,
    /// Timeout in milliseconds waiting for a snapshot heavy-I/O semaphore permit (`default = 120_000`).
    #[serde(default = "default_snapshot_io_timeout_ms")]
    pub snapshot_io_timeout_ms: u64,
    /// Optional shared directory for cross-node 256 KiB chunked snapshot push and pull.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared_snapshot_dir: Option<PathBuf>,
    /// Optional S3 / HTTP Range endpoint configuration for cross-node 256 KiB chunked snapshots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_s3: Option<RemoteSnapshotS3Config>,
    /// When `true`, `EdgeDaemon` shutdown / `Drop` preserves live stateful sandboxes, mounts,
    /// cgroups, and network links on the host (`containerd-shim` hot-upgrade mode).
    #[serde(default)]
    pub preserve_sandboxes_on_shutdown: bool,
    /// When `true`, `EdgeDaemon` automatically scans `{runtime_base_dir}/sandboxes/*/state.json`
    /// on server startup to re-attach live sandboxes and GC dead orphans.
    #[serde(default)]
    pub recover_on_startup: bool,
    /// Upstream PyPI base URL consulted by the L7 Time-Machine gateway (`default = "https://pypi.org"`).
    #[serde(default = "default_pypi_upstream_url")]
    pub pypi_upstream_url: String,
    /// Upstream npm registry base URL consulted by the L7 Time-Machine gateway (`default = "https://registry.npmjs.org"`).
    #[serde(default = "default_npm_upstream_url")]
    pub npm_upstream_url: String,
    /// Local TCP bind address for the shared L7 Time-Machine HTTP/CONNECT gateway (`default = 0.0.0.0:0`).
    #[serde(default = "default_l7_gateway_bind_addr")]
    pub l7_gateway_bind_addr: SocketAddr,
    /// Optional explicit host/IP advertised inside sandbox `PIP_INDEX_URL` / `HTTP_PROXY` env vars.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub l7_gateway_advertise_host: Option<String>,
    /// Optional host -> upstream base URL overrides for air-gapped clusters and offline Git/HTTP tests.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub l7_upstream_overrides: BTreeMap<String, String>,
}

impl Default for EdgeConfig {
    fn default() -> Self {
        Self {
            edge_id: "edge-01".to_string(),
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 19001)),
            public_endpoint: "http://127.0.0.1:19001".to_string(),
            is_cloud: false,
            supported_backends: BackendKind::ALL.to_vec(),
            hardware_tags: Vec::new(),
            max_sandboxes: 64,
            memory_capacity_mb: 64 * 1024,
            cpu_cores_capacity: 16,
            ttl_check_interval: Duration::from_millis(250),
            health_check_interval: Duration::from_millis(1000),
            runtime_base_dir: std::env::temp_dir().join("stratabox-edge-runtime"),
            terminal_record_retention_secs: DEFAULT_TERMINAL_RECORD_RETENTION_SECS,
            max_terminal_records: DEFAULT_MAX_TERMINAL_RECORDS,
            min_host_mem_available_mb: DEFAULT_MIN_HOST_MEM_AVAILABLE_MB,
            min_host_disk_available_mb: DEFAULT_MIN_HOST_DISK_AVAILABLE_MB,
            min_host_inode_free_pct: DEFAULT_MIN_HOST_INODE_FREE_PCT,
            max_host_cpu_utilization: DEFAULT_MAX_HOST_CPU_UTILIZATION,
            min_host_swap_free_pct: DEFAULT_MIN_HOST_SWAP_FREE_PCT,
            max_concurrent_snapshots: DEFAULT_MAX_CONCURRENT_SNAPSHOTS,
            snapshot_io_timeout_ms: DEFAULT_SNAPSHOT_IO_TIMEOUT_MS,
            shared_snapshot_dir: None,
            snapshot_s3: None,
            preserve_sandboxes_on_shutdown: false,
            recover_on_startup: false,
            pypi_upstream_url: DEFAULT_PYPI_UPSTREAM_URL.to_string(),
            npm_upstream_url: DEFAULT_NPM_UPSTREAM_URL.to_string(),
            l7_gateway_bind_addr: default_l7_gateway_bind_addr(),
            l7_gateway_advertise_host: None,
            l7_upstream_overrides: BTreeMap::new(),
        }
    }
}

impl EdgeConfig {
    pub fn new(edge_id: impl Into<String>) -> Self {
        Self {
            edge_id: edge_id.into(),
            ..Self::default()
        }
    }

    pub fn host_watermark_thresholds(&self) -> HostWatermarkThresholds {
        HostWatermarkThresholds {
            min_host_mem_available_mb: self.min_host_mem_available_mb,
            min_host_disk_available_mb: self.min_host_disk_available_mb,
            min_host_inode_free_pct: self.min_host_inode_free_pct,
            max_host_cpu_utilization: self.max_host_cpu_utilization,
            min_host_swap_free_pct: self.min_host_swap_free_pct,
        }
    }
}
