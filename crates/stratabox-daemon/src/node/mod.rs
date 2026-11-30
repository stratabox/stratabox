//! Node-local `Edge` runner (`stratabox-daemon edge` and programmatic [`RunningEdgeNode`]).
//!
//! Wires [`LinuxStorageProvider`], [`Shared3fsStorageProvider`], and [`LinuxSandboxRuntime`]
//! into [`EdgeDaemon`] with deterministic teardown across processes, mounts, cgroups, and `veth`
//! interfaces.

mod config;
mod self_heal;
#[cfg(test)]
mod tests;

pub use config::{
    bind_reusable_tcp_listener, host_disk_stat_fn, parse_service_rule_spec, EdgeNodeConfig,
};
pub use self_heal::{
    heal_persistent_work_dir, heal_persistent_work_dir_with_checker, WorkDirHealReport,
    WorkDirOwnerLock, WORK_DIR_OWNER_LOCK_FILE,
};

use crate::bootstrap::{
    ensure_default_base_erofs, load_startup_oci_manifests, locate_agent_binary,
    register_default_base_layers,
};
use crate::storage_sync::Shared3fsStorageProvider;
use anyhow::{Context, Result};
use std::fs;
use std::mem::ManuallyDrop;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use stratabox_edge::{EdgeConfig, EdgeDaemon};
use stratabox_proto::elf::is_static_elf_binary;
use stratabox_proto::traits::{SandboxRuntime, StorageProvider};
use stratabox_sandbox::{LinuxSandboxRuntime, SandboxRuntimeConfig, ServiceEndpointRegistry};
use stratabox_storage::fs_util::{remove_any_entry, safe_layer_slug};
use stratabox_storage::{LinuxStorageProvider, StorageConfig};
use tokio::task::JoinHandle;
use uuid::Uuid;

/// Handle to a live `Edge` node serving `/v1/edge/*`.
///
/// Uses `ManuallyDrop` to enforce strict reverse teardown order: stop the HTTP server and
/// `EdgeDaemon` first, drop `LinuxSandboxRuntime` (reaping containers, VMs, and `veth` pairs),
/// remove the cgroup subtree, and finally drop `Shared3fsStorageProvider` (unmounting OverlayFS
/// and EROFS mounts).
pub struct RunningEdgeNode {
    edge_id: String,
    listen_addr: SocketAddr,
    endpoint: String,
    work_dir: PathBuf,
    cgroup_parent: PathBuf,
    clean_work_dir_on_drop: bool,
    stopped: bool,
    server_task: Option<JoinHandle<anyhow::Result<()>>>,
    daemon: ManuallyDrop<EdgeDaemon>,
    runtime: ManuallyDrop<Arc<LinuxSandboxRuntime>>,
    storage: ManuallyDrop<Arc<Shared3fsStorageProvider>>,
    work_dir_lock: Option<WorkDirOwnerLock>,
}

struct NodeStartupPrep {
    work_dir_lock: Option<WorkDirOwnerLock>,
    runtime_dir: PathBuf,
    shared_storage: Arc<Shared3fsStorageProvider>,
    cgroup_parent: PathBuf,
    rt_cfg: SandboxRuntimeConfig,
}

impl RunningEdgeNode {
    pub async fn start(config: EdgeNodeConfig) -> Result<Self> {
        let prep_cfg = config.clone();
        let prep = tokio::task::spawn_blocking(move || -> Result<NodeStartupPrep> {
            fs::create_dir_all(&prep_cfg.work_dir).with_context(|| {
                format!(
                    "failed creating edge work_dir {}",
                    prep_cfg.work_dir.display()
                )
            })?;

            // For persistent `--work-dir` nodes (`clean_work_dir_on_drop == false`), acquire an
            // exclusive `flock(2)` lease on `.edge.lock` and sweep stale crash residue before
            // mounting storage or serving traffic.
            let work_dir_lock = if !prep_cfg.clean_work_dir_on_drop {
                let (lock, _report) =
                    heal_persistent_work_dir(&prep_cfg.edge_id, &prep_cfg.work_dir);
                lock
            } else {
                None
            };

            let storage_root = prep_cfg.work_dir.join("storage");
            let runtime_dir = prep_cfg.work_dir.join("runtime");
            fs::create_dir_all(&storage_root)?;
            fs::create_dir_all(&runtime_dir)?;

            let agent_bin = locate_agent_binary(prep_cfg.agent_binary_path.as_deref())?;
            tracing::info!(
                edge_id = %prep_cfg.edge_id,
                agent_bin = %agent_bin.display(),
                is_static = is_static_elf_binary(&agent_bin),
                "resolved stratabox-agent binary for edge node"
            );

            let local_storage =
                LinuxStorageProvider::with_config(StorageConfig::new(&storage_root), None)
                    .map_err(|e| {
                        anyhow::anyhow!("init LinuxStorageProvider for {}: {e}", prep_cfg.edge_id)
                    })?;
            let shared_storage = Arc::new(Shared3fsStorageProvider::new(
                local_storage,
                prep_cfg.shared_3fs_dir.clone(),
            )?);

            if prep_cfg.bootstrap_default_base {
                let base_erofs = match &prep_cfg.base_erofs_path {
                    Some(p) => p.clone(),
                    None => prep_cfg.work_dir.join("base-default.erofs"),
                };
                ensure_default_base_erofs(&base_erofs, &agent_bin)?;
                register_default_base_layers(shared_storage.local(), &base_erofs)?;
            }

            let work_layers_dir = prep_cfg.work_dir.join("layers");
            let restored_oci = load_startup_oci_manifests(
                &shared_storage,
                &[prep_cfg.work_dir.as_path(), work_layers_dir.as_path()],
            );
            if !restored_oci.is_empty() {
                tracing::info!(
                    edge_id = %prep_cfg.edge_id,
                    count = restored_oci.len(),
                    layers = ?restored_oci,
                    "restored persisted OCI layer manifests on startup"
                );
            }

            let cgroup_parent = PathBuf::from(format!(
                "/sys/fs/cgroup/stratabox-{}-{}",
                safe_layer_slug(&prep_cfg.edge_id),
                &Uuid::new_v4().simple().to_string()[..8]
            ));

            let registry = ServiceEndpointRegistry::default();
            for (svc, rule) in &prep_cfg.service_rules {
                let mut merged = registry.get_service(svc).unwrap_or_default();
                if !merged.contains(rule) {
                    merged.push(rule.clone());
                }
                registry.register_service(svc, merged);
            }

            let mut fc_snapshots = prep_cfg.firecracker_snapshots.clone();
            if fc_snapshots.snapshot_store_dir.is_none() {
                fc_snapshots.snapshot_store_dir = Some(prep_cfg.work_dir.join("snapshots"));
            }

            let effective_jailer = prep_cfg
                .firecracker_jailer
                .should_use_jailer()
                .unwrap_or(false);
            tracing::info!(
                edge_id = %prep_cfg.edge_id,
                jailer_mode = %prep_cfg.firecracker_jailer.mode,
                jailer_enabled = effective_jailer,
                jailer_bin = %prep_cfg.firecracker_jailer.jailer_bin.display(),
                jailer_uid = prep_cfg.firecracker_jailer.uid,
                jailer_gid = prep_cfg.firecracker_jailer.gid,
                chroot_base = %prep_cfg.firecracker_jailer.chroot_base_dir.display(),
                diff_snapshots = fc_snapshots.enable_diff_snapshots,
                uffd_restore = fc_snapshots.enable_uffd_restore,
                max_diff_chain_depth = fc_snapshots.max_diff_chain_depth,
                snapshot_store_dir = ?fc_snapshots.snapshot_store_dir,
                "configured Firecracker jailer and snapshot settings for edge node"
            );

            let rt_cfg = SandboxRuntimeConfig {
                edge_id: prep_cfg.edge_id.clone(),
                agent_binary_path: Some(agent_bin.clone()),
                cgroup_parent: cgroup_parent.clone(),
                default_pids_max: prep_cfg.default_pids_max,
                shm_size_mb: 64,
                enable_container_veth: prep_cfg.enable_container_veth,
                service_registry: registry,
                fncall_pool_size: prep_cfg.fncall_pool_size.max(1),
                warm_python_workers: prep_cfg.warm_python_workers,
                firecracker_binary_path: prep_cfg.firecracker_binary_path.clone(),
                firecracker_kernel_path: prep_cfg.firecracker_kernel_path.clone(),
                firecracker_boot_args: None,
                firecracker_jailer: prep_cfg.firecracker_jailer.clone(),
                firecracker_snapshots: fc_snapshots,
                qemu_binary_path: prep_cfg.qemu_binary_path.clone(),
                vm_kernel_path: prep_cfg.vm_kernel_path.clone(),
                vm_boot_timeout_ms: 30_000,
            };

            Ok(NodeStartupPrep {
                work_dir_lock,
                runtime_dir,
                shared_storage,
                cgroup_parent,
                rt_cfg,
            })
        })
        .await
        .context("edge node startup task panicked")??;

        // Construct `LinuxSandboxRuntime` on the persistent Tokio runtime thread outside
        // `spawn_blocking` so `PR_SET_PDEATHSIG` never binds to a transient blocking pool thread.
        let runtime = match LinuxSandboxRuntime::new(prep.rt_cfg) {
            Ok(rt) => Arc::new(rt),
            Err(e) => {
                cleanup_cgroup_tree(&prep.cgroup_parent);
                prep.shared_storage.local().shutdown_blocking_cleanup();
                if config.clean_work_dir_on_drop {
                    let _ = remove_any_entry(&config.work_dir);
                }
                return Err(anyhow::anyhow!("init LinuxSandboxRuntime: {e}"));
            }
        };

        if config.warm_python_workers > 0 {
            let _ = runtime.prewarm_fncall_python().await;
        }

        let listener = bind_reusable_tcp_listener(config.listen_addr)?;
        let bound_addr = listener.local_addr()?;
        let endpoint = config
            .public_endpoint
            .clone()
            .unwrap_or_else(|| format!("http://{bound_addr}"));

        let edge_cfg = EdgeConfig {
            edge_id: config.edge_id.clone(),
            listen_addr: bound_addr,
            public_endpoint: endpoint.clone(),
            is_cloud: config.is_cloud,
            supported_backends: config.supported_backends,
            hardware_tags: config.hardware_tags,
            max_sandboxes: config.max_sandboxes,
            memory_capacity_mb: config.memory_capacity_mb,
            cpu_cores_capacity: config.cpu_cores_capacity,
            ttl_check_interval: config.ttl_check_interval,
            health_check_interval: config.health_check_interval,
            runtime_base_dir: prep.runtime_dir,
            ..EdgeConfig::default()
        };

        let storage_dyn: Arc<dyn StorageProvider> =
            Arc::clone(&prep.shared_storage) as Arc<dyn StorageProvider>;
        let runtime_dyn: Arc<dyn SandboxRuntime> = Arc::clone(&runtime) as Arc<dyn SandboxRuntime>;

        let daemon =
            EdgeDaemon::with_disk_stat_fn(edge_cfg, storage_dyn, runtime_dyn, host_disk_stat_fn());
        let daemon_for_srv = daemon.clone();
        let server_task =
            tokio::spawn(async move { daemon_for_srv.serve_with_listener(listener).await });

        Ok(Self {
            edge_id: config.edge_id,
            listen_addr: bound_addr,
            endpoint,
            work_dir: config.work_dir,
            cgroup_parent: prep.cgroup_parent,
            clean_work_dir_on_drop: config.clean_work_dir_on_drop,
            stopped: false,
            server_task: Some(server_task),
            daemon: ManuallyDrop::new(daemon),
            runtime: ManuallyDrop::new(runtime),
            storage: ManuallyDrop::new(prep.shared_storage),
            work_dir_lock: prep.work_dir_lock,
        })
    }

    pub fn edge_id(&self) -> &str {
        &self.edge_id
    }

    pub fn listen_addr(&self) -> SocketAddr {
        self.listen_addr
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    pub fn work_dir(&self) -> &Path {
        &self.work_dir
    }

    pub fn daemon(&self) -> &EdgeDaemon {
        &self.daemon
    }

    pub fn runtime(&self) -> &Arc<LinuxSandboxRuntime> {
        &self.runtime
    }

    pub fn storage(&self) -> &LinuxStorageProvider {
        self.storage.local()
    }

    pub fn shared_storage(&self) -> &Arc<Shared3fsStorageProvider> {
        &self.storage
    }

    /// Gracefully stop the HTTP server, terminate all live sandboxes on this node, unmount all
    /// EROFS/OverlayFS mounts, and remove the node's cgroup v2 subtree.
    pub async fn shutdown(&mut self) {
        if self.stopped {
            return;
        }
        self.daemon.shutdown();
        if let Some(handle) = self.server_task.take() {
            let _ = tokio::time::timeout(Duration::from_secs(3), handle).await;
        }
        self.teardown_resources_sync();
    }

    /// Synchronously tear down active sandboxes, VMs, FnCall slots, cgroups, and mounts without `.await`.
    pub fn shutdown_blocking_cleanup(&mut self) {
        self.teardown_resources_sync();
    }

    fn teardown_resources_sync(&mut self) {
        if self.stopped {
            return;
        }
        self.stopped = true;
        self.daemon.shutdown();
        if let Some(handle) = self.server_task.take() {
            handle.abort();
        }

        let preserve_sandboxes = self.daemon.is_preserving_sandboxes();
        self.daemon.shutdown_blocking_cleanup();
        self.runtime.shutdown_blocking_cleanup();
        if !preserve_sandboxes {
            cleanup_cgroup_tree(&self.cgroup_parent);
            self.storage.local().shutdown_blocking_cleanup();
        }

        // SAFETY: `stopped` guards that `teardown_resources_sync` runs at most once, so each
        // `ManuallyDrop` field is dropped exactly once in reverse dependency order.
        unsafe {
            ManuallyDrop::drop(&mut self.daemon);
            ManuallyDrop::drop(&mut self.runtime);
            ManuallyDrop::drop(&mut self.storage);
        }

        if !preserve_sandboxes {
            let cg_report = stratabox_storage::gc_orphan_stratabox_cgroups();
            let fn_report = stratabox_storage::gc_orphan_fncall_pool_dirs();
            let fc_report = stratabox_storage::gc_orphan_fc_dirs();
            if cg_report.removed > 0 || fn_report.removed > 0 || fc_report.removed > 0 {
                tracing::debug!(
                    edge_id = %self.edge_id,
                    removed_cgroups = cg_report.removed,
                    removed_fncall_pools = fn_report.removed,
                    removed_fc_workdirs = fc_report.removed,
                    skipped_populated = cg_report.skipped_populated,
                    skipped_active = cg_report.skipped_active,
                    "swept empty orphan stratabox cgroups, fncall pool dirs, and fc workdirs on edge shutdown"
                );
            }

            if self.clean_work_dir_on_drop {
                let _ = remove_any_entry(&self.work_dir);
            }
        }
        let _ = self.work_dir_lock.take();
    }
}

impl Drop for RunningEdgeNode {
    fn drop(&mut self) {
        self.teardown_resources_sync();
    }
}

fn cleanup_cgroup_tree(cgroup_parent: &Path) {
    if !cgroup_parent.exists() {
        return;
    }
    if let Ok(rd) = fs::read_dir(cgroup_parent) {
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_dir() {
                let _ = fs::write(p.join("cgroup.freeze"), "0");
                let _ = fs::write(p.join("cgroup.kill"), "1");
                for _ in 0..20 {
                    if fs::remove_dir(&p).is_ok() {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
        }
    }
    let _ = fs::remove_dir(cgroup_parent);
}
