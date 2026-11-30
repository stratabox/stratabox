//! Configuration, TCP listener binding, and host disk probes for [`super::RunningEdgeNode`].

use crate::fs_atomic::default_writable_work_base_dir;
use anyhow::{bail, Context, Result};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use stratabox_edge::DiskStatFn;
use stratabox_proto::models::BackendKind;
use stratabox_sandbox::{
    default_firecracker_kernel_path, default_qemu_binary_path, parse_allowlist_entry, EndpointRule,
    FirecrackerJailerConfig, FirecrackerSnapshotConfig, DEFAULT_FIRECRACKER_BIN, DEFAULT_PIDS_MAX,
};
use stratabox_storage::fs_util::{disk_usage_stats, safe_layer_slug};
use tokio::net::{TcpListener, TcpSocket};
use uuid::Uuid;

/// Build a [`DiskStatFn`] backed by `statvfs(2)` (`disk_usage_stats`) for host disk and inode
/// watermark telemetry on Edge nodes.
pub fn host_disk_stat_fn() -> DiskStatFn {
    Arc::new(|path: &Path| {
        let mut cursor = Some(path);
        while let Some(dir) = cursor {
            if let Ok(stats) = disk_usage_stats(dir) {
                return Some((stats.available_mb, stats.total_mb, stats.inode_free_pct));
            }
            cursor = dir.parent();
        }
        None
    })
}

/// Parse a CLI `--service-rule <name>=<cidr_or_ip>:<port>` specification into `(service, EndpointRule)`.
pub fn parse_service_rule_spec(raw: &str) -> Result<(String, EndpointRule)> {
    let (name, target) = raw.split_once('=').with_context(|| {
        format!("invalid --service-rule '{raw}'; expected '<service>=<ip_or_cidr>:<port>'")
    })?;
    let svc = name.trim().to_ascii_lowercase();
    if svc.is_empty() {
        bail!("service name in --service-rule '{raw}' must not be empty");
    }
    let rule = parse_allowlist_entry(target.trim())
        .map_err(|e| anyhow::anyhow!("invalid endpoint in --service-rule '{raw}': {e}"))?;
    Ok((svc, rule))
}

/// Bind a TCPv4/TCPv6 listener with `SO_REUSEADDR` enabled so rapid control/edge restarts on a
/// fixed `127.0.0.1:<port>` do not fail with `EADDRINUSE` during `TIME_WAIT`.
pub fn bind_reusable_tcp_listener(addr: SocketAddr) -> Result<TcpListener> {
    let socket = match addr {
        SocketAddr::V4(_) => TcpSocket::new_v4()?,
        SocketAddr::V6(_) => TcpSocket::new_v6()?,
    };
    socket.set_reuseaddr(true)?;
    socket
        .bind(addr)
        .with_context(|| format!("failed binding TCP listener on {addr}"))?;
    socket
        .listen(1024)
        .with_context(|| format!("failed listening on {addr}"))
}

/// Configuration for starting a node-local `Edge` instance.
#[derive(Debug, Clone)]
pub struct EdgeNodeConfig {
    pub edge_id: String,
    pub listen_addr: SocketAddr,
    pub public_endpoint: Option<String>,
    /// Node working directory on `ext4` (holds `storage/` and `runtime/`).
    pub work_dir: PathBuf,
    pub clean_work_dir_on_drop: bool,
    pub shared_3fs_dir: Option<PathBuf>,
    pub bootstrap_default_base: bool,
    pub base_erofs_path: Option<PathBuf>,
    pub is_cloud: bool,
    pub supported_backends: Vec<BackendKind>,
    pub hardware_tags: Vec<String>,
    pub max_sandboxes: u32,
    pub memory_capacity_mb: u64,
    pub cpu_cores_capacity: u32,
    pub default_pids_max: u32,
    pub enable_container_veth: bool,
    pub fncall_pool_size: usize,
    pub warm_python_workers: usize,
    pub service_rules: Vec<(String, EndpointRule)>,
    pub agent_binary_path: Option<PathBuf>,
    pub firecracker_binary_path: PathBuf,
    pub firecracker_kernel_path: PathBuf,
    pub firecracker_jailer: FirecrackerJailerConfig,
    pub firecracker_snapshots: FirecrackerSnapshotConfig,
    pub qemu_binary_path: PathBuf,
    pub vm_kernel_path: PathBuf,
    pub ttl_check_interval: Duration,
    pub health_check_interval: Duration,
}

impl EdgeNodeConfig {
    pub fn new_ephemeral(edge_id: impl Into<String>) -> Self {
        let edge_id = edge_id.into();
        let slug = safe_layer_slug(&edge_id);
        let work_dir = default_writable_work_base_dir().join(format!(
            "stratabox-node-{slug}-{}",
            &Uuid::new_v4().simple().to_string()[..12]
        ));
        Self {
            edge_id,
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            public_endpoint: None,
            work_dir,
            clean_work_dir_on_drop: true,
            shared_3fs_dir: None,
            bootstrap_default_base: true,
            base_erofs_path: None,
            is_cloud: false,
            supported_backends: BackendKind::ALL.to_vec(),
            hardware_tags: Vec::new(),
            max_sandboxes: 64,
            memory_capacity_mb: 64 * 1024,
            cpu_cores_capacity: 16,
            default_pids_max: DEFAULT_PIDS_MAX,
            enable_container_veth: true,
            fncall_pool_size: 4,
            warm_python_workers: 2,
            service_rules: Vec::new(),
            agent_binary_path: None,
            firecracker_binary_path: PathBuf::from(DEFAULT_FIRECRACKER_BIN),
            firecracker_kernel_path: default_firecracker_kernel_path(),
            firecracker_jailer: FirecrackerJailerConfig::default(),
            firecracker_snapshots: FirecrackerSnapshotConfig::default(),
            qemu_binary_path: default_qemu_binary_path(),
            vm_kernel_path: default_host_vm_kernel(),
            ttl_check_interval: Duration::from_millis(250),
            health_check_interval: Duration::from_millis(1000),
        }
    }
}

fn default_host_vm_kernel() -> PathBuf {
    if let Ok(env_kernel) = std::env::var("STRATABOX_VM_KERNEL") {
        let trimmed = env_kernel.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            if p.is_file() {
                return p;
            }
        }
    }
    if let Ok(raw_rel) = fs::read_to_string("/proc/sys/kernel/osrelease") {
        let rel = raw_rel.trim();
        if !rel.is_empty() {
            for cand in [format!("/boot/vmlinuz-{rel}"), format!("/boot/Image-{rel}")] {
                let dynamic = PathBuf::from(cand);
                if dynamic.is_file() {
                    return dynamic;
                }
            }
        }
    }
    for cand in [
        "/boot/vmlinuz",
        "/boot/vmlinuz-7.0.0-43-generic",
        "/boot/Image",
        "/var/lib/stratabox/vm/vmlinuz",
        "/var/tmp/osworld-vmm-cache/vmlinuz",
    ] {
        let p = PathBuf::from(cand);
        if p.is_file() {
            return p;
        }
    }
    PathBuf::from("/boot/vmlinuz")
}
