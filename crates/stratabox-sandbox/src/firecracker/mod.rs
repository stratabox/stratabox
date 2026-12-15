//! Firecracker MicroVM backend (`BackendKind::MicroVm`).

mod api;
mod snapshot;
mod spawn;
#[cfg(test)]
mod tests;

pub use api::{
    connect_firecracker_aether, connect_firecracker_vsock_uds,
    connect_firecracker_vsock_uds_with_timeout, DEFAULT_FC_VSOCK_CONNECT_TIMEOUT,
};
pub(crate) use snapshot::{
    clone_firecracker_from_remote_chunks_with_telemetry,
    clone_firecracker_from_snapshot_with_telemetry, snapshot_disk_to_template,
};
pub use snapshot::{
    clone_firecracker_from_remote_chunks, clone_firecracker_from_snapshot,
    manifest_to_snapshot_info,
};
pub use spawn::{build_firecracker_initramfs, spawn_firecracker_microvm};

use crate::cgroup::CgroupLeaf;
use crate::common::owner_lock::DirOwnerLock;
use crate::jailer::{FirecrackerJailerConfig, JailedSandboxRoot};
use crate::network::{render_nftables_ruleset, SandboxTapLink, ServiceEndpointRegistry};
use crate::uffd::{DiffSnapshotChain, UffdMetricsSnapshot, UffdServer, UffdTelemetryAggregator};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use stratabox_proto::error::ApiResult;
use stratabox_proto::id::SandboxId;
use stratabox_proto::models::QoSClass;
use tokio::process::Child;

/// Default Firecracker VMM binary path installed on the host (`v1.18.0`).
pub const DEFAULT_FIRECRACKER_BIN: &str = "/usr/local/bin/firecracker";

/// Default uncompressed ELF `vmlinux` (`7.0.0-43-generic`) prepared for Firecracker.
pub const DEFAULT_FIRECRACKER_KERNEL: &str = "var/firecracker/vmlinux";

/// Guest CID used inside each Firecracker microVM (scoped per `vsock.sock` multiplexer).
pub const FIRECRACKER_GUEST_CID: u32 = 3;

/// Default maximum number of incremental `Diff` memory layers stacked on a `Full` base
/// before automatically taking a fresh `Full` snapshot.
pub const DEFAULT_MAX_DIFF_CHAIN_DEPTH: usize = 8;

/// Configuration for Firecracker incremental `Diff` snapshots, UFFD lazy demand-paged restore,
/// and cross-sandbox reusable snapshot templates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirecrackerSnapshotConfig {
    /// Enable dirty-page tracking (`track_dirty_pages: true`) and incremental `Diff` snapshots.
    pub enable_diff_snapshots: bool,
    /// Enable lazy demand-paged memory restore via `UffdServer` (`mem_backend.backend_type = "Uffd"`).
    pub enable_uffd_restore: bool,
    /// Maximum number of incremental `Diff` layers stacked atop a `Full` base before rolling over
    /// to a fresh `Full` snapshot (default `8`).
    pub max_diff_chain_depth: usize,
    /// Optional host directory where cross-sandbox snapshot templates are stored.
    /// When `None`, `LinuxSandboxRuntime` uses an isolated runtime-scoped temp directory.
    pub snapshot_store_dir: Option<PathBuf>,
}

impl Default for FirecrackerSnapshotConfig {
    fn default() -> Self {
        Self {
            enable_diff_snapshots: true,
            enable_uffd_restore: true,
            max_diff_chain_depth: DEFAULT_MAX_DIFF_CHAIN_DEPTH,
            snapshot_store_dir: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct StagedBackingFile {
    pub(crate) jail_rel: String,
    pub(crate) host_path: PathBuf,
}

pub(crate) struct RunningFc {
    pub(crate) child: Option<Child>,
    pub(crate) pid: u32,
    // Declare `uffd_server` before `jail_root` so default struct drop order shuts down the
    // UFFD server thread and unlinks `uffd.sock` before tearing down the jail directory.
    pub(crate) uffd_server: Option<UffdServer>,
    pub(crate) jail_root: Option<JailedSandboxRoot>,
    pub(crate) restore_mode: Option<String>,
}

impl RunningFc {
    pub(crate) async fn shutdown_cleanly(mut self) {
        if let Some(ref mut child) = self.child {
            let _ = child.kill().await;
            let _ = child.wait().await;
        } else if self.pid > 0 {
            unsafe {
                let _ = libc::kill(self.pid as libc::pid_t, libc::SIGKILL);
            }
            for _ in 0..25 {
                if !crate::container::process_is_alive(self.pid) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        }
        let uffd_opt = self.uffd_server.take();
        let jail_opt = self.jail_root.take();
        if uffd_opt.is_some() || jail_opt.is_some() {
            let _ = tokio::task::spawn_blocking(move || {
                if let Some(mut srv) = uffd_opt {
                    srv.shutdown();
                }
                if let Some(jail) = jail_opt {
                    jail.cleanup();
                }
            })
            .await;
        }
    }

    pub(crate) fn shutdown_blocking(mut self) {
        if let Some(ref mut child) = self.child {
            let _ = child.start_kill();
        }
        if self.pid > 0 {
            unsafe {
                let _ = libc::kill(self.pid as libc::pid_t, libc::SIGKILL);
            }
        }
        for _ in 0..25 {
            if let Some(ref mut child) = self.child {
                if matches!(child.try_wait(), Ok(Some(_))) {
                    break;
                }
            } else if !crate::container::process_is_alive(self.pid) {
                break;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        if let Some(mut srv) = self.uffd_server.take() {
            srv.shutdown();
        }
        if let Some(jail) = self.jail_root.take() {
            jail.cleanup();
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ActiveSnapshot {
    /// Monotonic epoch incremented every time a fresh `Full` snapshot resets the chain.
    pub(crate) full_epoch: u64,
    pub(crate) snap_path: PathBuf,
    pub(crate) chain: DiffSnapshotChain,
    pub(crate) last_kind: String,
    pub(crate) mem_size_bytes: u64,
    pub(crate) last_dirty_bytes: u64,
    pub(crate) merged_file_cache: Option<PathBuf>,
}

impl ActiveSnapshot {
    pub(crate) fn remove_local_files(&self) {
        let _ = fs::remove_file(&self.snap_path);
        let _ = fs::remove_file(&self.chain.base_mem);
        for diff in &self.chain.diff_mems {
            let _ = fs::remove_file(diff);
        }
        if let Some(ref merged) = self.merged_file_cache {
            let _ = fs::remove_file(merged);
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct SavedTemplateAnchor {
    pub(crate) template_id: String,
    pub(crate) base_mem_file: PathBuf,
    pub(crate) diff_mem_files: Vec<PathBuf>,
    pub(crate) full_epoch: u64,
    pub(crate) source_diff_count: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PauseCaptureMode {
    Auto,
    ForceFull,
}

/// Live state of a `BackendKind::MicroVm` sandbox backed by Firecracker (jailed or unjailed).
pub struct FirecrackerInstance {
    pub sandbox_id: SandboxId,
    pub(crate) project_id: Option<String>,
    pub vsock_port: u32,
    pub memory_limit_mb: u64,
    pub vcpus: u32,
    pub(crate) sock_dir: PathBuf,
    /// Dynamic host path to the active generation's Firecracker `--api-sock`.
    pub(crate) api_sock_path: RwLock<PathBuf>,
    /// Dynamic host path to the active generation's Firecracker `vsock.sock`.
    pub(crate) vsock_uds_path: RwLock<PathBuf>,
    pub(crate) host_runtime_dir: PathBuf,
    pub(crate) initrd_path: Option<PathBuf>,
    pub(crate) config_json_path: Option<PathBuf>,
    pub(crate) cgroup_leaf: CgroupLeaf,
    pub(crate) qos_class: QoSClass,
    pub(crate) tap: Option<SandboxTapLink>,
    pub(crate) dns_servers: Vec<String>,
    pub(crate) use_jailer: bool,
    pub(crate) jailer_cfg: FirecrackerJailerConfig,
    pub(crate) snapshot_cfg: FirecrackerSnapshotConfig,
    pub(crate) pmem_backings: Vec<StagedBackingFile>,
    pub(crate) pmem_layer_blobs: Vec<Option<PathBuf>>,
    pub(crate) ro_drive_backings: Vec<StagedBackingFile>,
    pub(crate) rw_disk_host_path: Option<PathBuf>,
    pub(crate) owns_rw_disk: bool,
    pub(crate) docker_disk_host_path: Option<PathBuf>,
    pub(crate) owns_docker_disk: bool,
    pub(crate) jail_gen: AtomicU64,
    pub(crate) snap_seq: AtomicU64,
    pub(crate) full_epoch_seq: AtomicU64,
    /// Outer lifecycle mutex serializing `pause`, `resume`, `create_snapshot_template`, and `stop`
    /// so multi-step snapshot export/restore transitions are strictly atomic.
    pub(crate) lifecycle_lock: tokio::sync::Mutex<()>,
    pub(crate) cleaned_up: AtomicBool,
    pub(crate) snapshot: tokio::sync::Mutex<Option<ActiveSnapshot>>,
    pub(crate) template_anchor: tokio::sync::Mutex<Option<SavedTemplateAnchor>>,
    pub(crate) running: tokio::sync::Mutex<Option<RunningFc>>,
    pub(crate) uffd_telemetry: RwLock<Option<Arc<UffdTelemetryAggregator>>>,
    /// Exclusive `flock(2)` lease on `<sock_dir>/.owner.lock` in non-jailer mode.
    /// Kept last so `Drop::drop` removes `sock_dir` before releasing the lock.
    pub(crate) _sock_dir_lock: Option<DirOwnerLock>,
}

impl FirecrackerInstance {
    pub(crate) fn set_uffd_telemetry(&self, aggregator: Arc<UffdTelemetryAggregator>) {
        *self.uffd_telemetry.write() = Some(aggregator);
    }

    /// Current host path to the active generation's Firecracker `vsock.sock` multiplexer.
    pub fn current_vsock_uds_path(&self) -> PathBuf {
        self.vsock_uds_path.read().clone()
    }

    /// Current host path to the active generation's Firecracker `--api-sock`.
    pub fn current_api_sock_path(&self) -> PathBuf {
        self.api_sock_path.read().clone()
    }

    /// Whether this MicroVM instance is configured to launch inside Firecracker `jailer`.
    pub fn is_jailed(&self) -> bool {
        self.use_jailer
    }

    /// Live host PID of the currently running Firecracker VMM process (`None` when paused/stopped).
    pub async fn current_pid(&self) -> Option<u32> {
        self.running.lock().await.as_ref().map(|fc| fc.pid)
    }

    /// Host path to the active generation's Jailer `<root>` directory (`None` when unjailed or paused).
    pub async fn current_jail_root_dir(&self) -> Option<PathBuf> {
        self.running
            .lock()
            .await
            .as_ref()
            .and_then(|fc| fc.jail_root.as_ref().map(|j| j.root_dir().to_path_buf()))
    }

    /// Host path to the active generation's Jailer `<jail_dir>` (`None` when unjailed or paused).
    pub async fn current_jail_dir(&self) -> Option<PathBuf> {
        self.running
            .lock()
            .await
            .as_ref()
            .and_then(|fc| fc.jail_root.as_ref().map(|j| j.jail_dir().to_path_buf()))
    }

    /// Live UFFD demand-paging counters if this generation was restored via `UffdServer`.
    pub async fn current_uffd_metrics(&self) -> Option<UffdMetricsSnapshot> {
        self.running
            .lock()
            .await
            .as_ref()
            .and_then(|fc| fc.uffd_server.as_ref().map(UffdServer::metrics_snapshot))
    }

    /// Active memory restore mode (`"uffd"` / `"file"`) for the current generation.
    pub async fn current_restore_mode(&self) -> Option<String> {
        self.running
            .lock()
            .await
            .as_ref()
            .and_then(|fc| fc.restore_mode.clone())
    }

    /// Returns `true` if a live Firecracker child process is currently running (not merely paused).
    pub async fn is_running_process(&self) -> bool {
        let mut guard = self.running.lock().await;
        match guard.as_mut() {
            Some(fc) => match fc.child.as_mut() {
                Some(child) => matches!(child.try_wait(), Ok(None)),
                None => crate::container::process_is_alive(fc.pid),
            },
            None => false,
        }
    }

    pub async fn is_alive(&self) -> bool {
        if self.cleaned_up.load(Ordering::Acquire) {
            return false;
        }
        let mut guard = self.running.lock().await;
        match guard.as_mut() {
            Some(fc) => match fc.child.as_mut() {
                Some(child) => matches!(child.try_wait(), Ok(None)),
                None => crate::container::process_is_alive(fc.pid),
            },
            None => self.snapshot.lock().await.is_some(),
        }
    }

    /// Hot-update the host-side per-TAP `nftables` firewall for this MicroVM (works even while Paused).
    pub fn update_network_rules(
        &self,
        rules: &BTreeMap<String, bool>,
        custom_allowlist: &[String],
        registry: &ServiceEndpointRegistry,
    ) -> ApiResult<()> {
        if let Some(ref tap) = self.tap {
            tap.update_network_rules(rules, custom_allowlist, registry, &self.dns_servers)
        } else {
            let _ = render_nftables_ruleset(rules, custom_allowlist, registry)?;
            Ok(())
        }
    }

    pub async fn stop(&self) -> ApiResult<()> {
        let _lifecycle = self.lifecycle_lock.lock().await;
        if let Some(fc) = self.running.lock().await.take() {
            fc.shutdown_cleanly().await;
        }
        let snap_opt = self.snapshot.lock().await.take();
        if self.cleaned_up.swap(true, Ordering::AcqRel) {
            if let Some(snap) = snap_opt {
                let _ = tokio::task::spawn_blocking(move || snap.remove_local_files()).await;
            }
            return Ok(());
        }

        let tap = self.tap.clone();
        let cgroup_leaf = self.cgroup_leaf.clone();
        let sock_dir = self.sock_dir.clone();
        let initrd_path = self.initrd_path.clone();
        let config_json_path = self.config_json_path.clone();
        let rw_disk = self
            .owns_rw_disk
            .then(|| self.rw_disk_host_path.clone())
            .flatten();
        let docker_disk = self
            .owns_docker_disk
            .then(|| self.docker_disk_host_path.clone())
            .flatten();

        let _ = tokio::task::spawn_blocking(move || {
            cleanup_host_resources_raw(
                snap_opt,
                tap.as_ref(),
                &cgroup_leaf,
                &sock_dir,
                initrd_path.as_deref(),
                config_json_path.as_deref(),
                rw_disk.as_deref(),
                docker_disk.as_deref(),
            );
        })
        .await;
        Ok(())
    }

    pub fn stop_blocking_cleanup(&self) {
        if let Ok(mut g) = self.running.try_lock() {
            if let Some(fc) = g.take() {
                fc.shutdown_blocking();
            }
        }
        let snap_opt = self.snapshot.try_lock().ok().and_then(|mut g| g.take());
        self.cleanup_host_resources_once(snap_opt);
    }

    /// Disarm `Drop` cleanup so the live Firecracker VMM process, TAP device, cgroup, and
    /// paused snapshot files survive an `EdgeDaemon` hot upgrade.
    pub fn preserve_for_hot_upgrade(&self) {
        self.cleaned_up.store(true, Ordering::Release);
        if let Ok(mut g) = self.running.try_lock() {
            if let Some(fc) = g.take() {
                if let Some(ref jail) = fc.jail_root {
                    jail.disarm();
                }
                std::mem::forget(fc);
            }
        }
        if let Ok(mut s) = self.snapshot.try_lock() {
            let _ = s.take();
        }
    }

    fn cleanup_host_resources_once(&self, snap_opt: Option<ActiveSnapshot>) {
        if self.cleaned_up.swap(true, Ordering::AcqRel) {
            if let Some(snap) = snap_opt {
                snap.remove_local_files();
            }
            return;
        }
        cleanup_host_resources_raw(
            snap_opt,
            self.tap.as_ref(),
            &self.cgroup_leaf,
            &self.sock_dir,
            self.initrd_path.as_deref(),
            self.config_json_path.as_deref(),
            self.owns_rw_disk
                .then_some(self.rw_disk_host_path.as_deref())
                .flatten(),
            self.owns_docker_disk
                .then_some(self.docker_disk_host_path.as_deref())
                .flatten(),
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn cleanup_host_resources_raw(
    snap_opt: Option<ActiveSnapshot>,
    tap: Option<&SandboxTapLink>,
    cgroup_leaf: &CgroupLeaf,
    sock_dir: &Path,
    initrd_path: Option<&Path>,
    config_json_path: Option<&Path>,
    owned_rw_disk: Option<&Path>,
    owned_docker_disk: Option<&Path>,
) {
    if let Some(snap) = snap_opt {
        snap.remove_local_files();
    }
    if let Some(t) = tap {
        t.teardown();
    }
    let _ = cgroup_leaf.kill_and_remove(None);
    if sock_dir.exists() {
        let _ = fs::remove_dir_all(sock_dir);
    }
    if let Some(initrd) = initrd_path {
        let _ = fs::remove_file(initrd);
    }
    if let Some(cfg) = config_json_path {
        let _ = fs::remove_file(cfg);
    }
    if let Some(rw) = owned_rw_disk {
        let _ = fs::remove_file(rw);
    }
    if let Some(dk) = owned_docker_disk {
        let _ = fs::remove_file(dk);
    }
}

impl Drop for FirecrackerInstance {
    fn drop(&mut self) {
        if self.cleaned_up.load(Ordering::Acquire) {
            return;
        }
        if let Some(fc) = self.running.get_mut().take() {
            fc.shutdown_blocking();
        }
        let snap_opt = self.snapshot.get_mut().take();
        self.cleanup_host_resources_once(snap_opt);
    }
}
