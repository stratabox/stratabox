//! `LinuxSandboxRuntime` state management and backend helper methods.

mod reattach;
mod snapshots;
mod trait_impl;
#[cfg(test)]
mod uffd_telemetry_tests;

use self::reattach::{ReattachedContainer, ReattachedVm};

use crate::agent_bin::resolve_agent_binary_with_ctx;
use crate::cgroup::CgroupManager;
use crate::common::proc_fs::writable_persistent_temp_root;
use crate::container::ContainerInstance;
use crate::default_firecracker_kernel_path;
use crate::firecracker::{FirecrackerInstance, FirecrackerSnapshotConfig};
use crate::fncall::{
    probe_nvidia_gpu_inventory, CompilerCachePool, FnCallPool, GpuDeviceAllocator,
    GpuHardwareInventory,
};
use crate::jailer::FirecrackerJailerConfig;
use crate::network::{SandboxTapLink, SandboxVethLink, ServiceEndpointRegistry};
use crate::uffd::{RemoteSnapshotBackend, UffdMetricsSnapshot, UffdTelemetryAggregator};
use crate::vm::{parse_vm_image_allowlist_dirs_from_env, VmInstance};
use crate::SandboxRuntimeConfig;
use dashmap::DashMap;
use parking_lot::{Mutex, RwLock};
use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::id::SandboxId;
use stratabox_proto::models::SnapshotRestoreMode;
use stratabox_proto::traits::{
    MountedRootfs, ResumeMetrics, SandboxRuntime, SandboxSpawnSpec, UffdTelemetry,
};
use tokio::sync::Notify;
use uuid::Uuid;

pub(super) struct ManagedContainer {
    pub(super) instance: Arc<ContainerInstance>,
    pub(super) spec: SandboxSpawnSpec,
    pub(super) rootfs: MountedRootfs,
    pub(super) fork_overlay_mount: Option<PathBuf>,
    pub(super) fork_rootfs_dir: Option<PathBuf>,
    pub(super) last_snapshot_id: Mutex<Option<String>>,
    pub(super) restore_mode: Option<String>,
}

impl ManagedContainer {
    pub(super) fn stop_and_cleanup(&self) -> ApiResult<()> {
        let res = self.instance.stop();
        if let Some(ref mp) = self.fork_overlay_mount {
            if let Ok(c_mp) = CString::new(mp.as_os_str().as_bytes()) {
                unsafe {
                    let _ = libc::umount2(c_mp.as_ptr(), libc::MNT_DETACH);
                }
            }
        }
        if let Some(ref dir) = self.fork_rootfs_dir {
            let _ = std::fs::remove_dir_all(dir);
        }
        res
    }
}

pub(super) struct ManagedQemuVm {
    pub(super) instance: Arc<VmInstance>,
    pub(super) spec: SandboxSpawnSpec,
    pub(super) rootfs: MountedRootfs,
    pub(super) last_snapshot_id: Mutex<Option<String>>,
    pub(super) restore_mode: Option<String>,
}

#[derive(Clone)]
pub(super) enum ManagedSandbox {
    Container(Arc<ManagedContainer>),
    ReattachedContainer(Arc<ReattachedContainer>),
    Firecracker(Arc<FirecrackerInstance>),
    QemuVm(Arc<ManagedQemuVm>),
    ReattachedVm(Arc<ReattachedVm>),
}

/// Linux [`SandboxRuntime`] implementation across `FnCall`, `Container`, `MicroVm`,
/// and `FullVm` with RAII teardown (`Drop`) cleaning up cgroups, processes, and network links.
pub struct LinuxSandboxRuntime {
    pub(super) config: SandboxRuntimeConfig,
    pub(super) cgroup_mgr: CgroupManager,
    pub(super) gpu_allocator: Arc<GpuDeviceAllocator>,
    pub(super) fncall_pool: Arc<FnCallPool>,
    pub(super) snapshot_store_dir: PathBuf,
    pub(super) ephemeral_snapshot_store: bool,
    pub(super) remote_snapshot_store: RwLock<Option<Arc<RemoteSnapshotBackend>>>,
    pub(super) materializing_snapshots: Arc<DashMap<String, Arc<Notify>>>,
    pub(super) vm_image_allowlist_override: RwLock<Option<Vec<PathBuf>>>,
    pub(super) preserve_sandboxes_on_drop: AtomicBool,
    pub(super) uffd_telemetry: Arc<UffdTelemetryAggregator>,
    pub(super) sandboxes: DashMap<SandboxId, ManagedSandbox>,
}

impl LinuxSandboxRuntime {
    pub fn new(config: SandboxRuntimeConfig) -> ApiResult<Self> {
        let gpu_allocator = Arc::new(GpuDeviceAllocator::from_inventory(
            probe_nvidia_gpu_inventory(),
        ));
        Self::new_with_gpu_and_cache(config, gpu_allocator, None)
    }

    /// Construct a [`LinuxSandboxRuntime`] with a synthetic or custom [`GpuHardwareInventory`]
    /// shared across both `FnCallPool` and stateful `Container` sandboxes.
    pub fn new_with_gpu_inventory(
        config: SandboxRuntimeConfig,
        inventory: GpuHardwareInventory,
    ) -> ApiResult<Self> {
        Self::new_with_gpu_and_cache(
            config,
            Arc::new(GpuDeviceAllocator::from_inventory(inventory)),
            None,
        )
    }

    /// Construct a [`LinuxSandboxRuntime`] with an explicit [`GpuDeviceAllocator`] (including
    /// custom synthetic driver `.so` files or MIG capability nodes) and optional [`CompilerCachePool`].
    pub fn new_with_gpu_and_cache(
        config: SandboxRuntimeConfig,
        gpu_allocator: Arc<GpuDeviceAllocator>,
        compile_cache: Option<Arc<CompilerCachePool>>,
    ) -> ApiResult<Self> {
        let cgroup_mgr = CgroupManager::new(&config.cgroup_parent)?;
        let fncall_pool = match FnCallPool::with_shared_gpu_and_compile_cache(
            config.fncall_pool_size,
            config.warm_python_workers,
            config.edge_id.clone(),
            Some(cgroup_mgr.clone()),
            Some(config.default_pids_max),
            Some(Arc::clone(&gpu_allocator)),
            compile_cache,
        ) {
            Ok(pool) => Arc::new(pool),
            Err(e) => {
                let _ = cgroup_mgr.cleanup_parent_if_empty();
                return Err(e);
            }
        };
        let (snapshot_store_dir, ephemeral_snapshot_store) =
            match &config.firecracker_snapshots.snapshot_store_dir {
                Some(dir) => (dir.clone(), false),
                None => (
                    writable_persistent_temp_root().join(format!(
                        "stratabox-snapshots-{}",
                        &Uuid::new_v4().simple().to_string()[..12]
                    )),
                    true,
                ),
            };

        let remote_backend = match RemoteSnapshotBackend::from_config_or_env(None, None) {
            Ok(opt) => opt.map(Arc::new),
            Err(e) => {
                let _ = cgroup_mgr.cleanup_parent_if_empty();
                return Err(e);
            }
        };

        Ok(Self {
            config,
            cgroup_mgr,
            gpu_allocator,
            fncall_pool,
            snapshot_store_dir,
            ephemeral_snapshot_store,
            remote_snapshot_store: RwLock::new(remote_backend),
            materializing_snapshots: Arc::new(DashMap::new()),
            vm_image_allowlist_override: RwLock::new(None),
            preserve_sandboxes_on_drop: AtomicBool::new(false),
            uffd_telemetry: Arc::new(UffdTelemetryAggregator::new()),
            sandboxes: DashMap::new(),
        })
    }

    /// Configure whether dropping this runtime preserves live stateful sandboxes on the host
    /// (`containerd-shim` hot-upgrade mode) while still tearing down `FnCall` warm pool workers.
    pub fn set_preserve_sandboxes_on_drop(&self, preserve: bool) {
        self.preserve_sandboxes_on_drop
            .store(preserve, Ordering::Release);
    }

    pub fn preserve_sandboxes_on_drop(&self) -> bool {
        self.preserve_sandboxes_on_drop.load(Ordering::Acquire)
    }

    /// Override or attach a [`RemoteSnapshotBackend`] (`SharedDir`, `S3`, or `PeerHttp`) at runtime.
    pub fn set_remote_snapshot_store(&self, store: Option<Arc<RemoteSnapshotBackend>>) {
        *self.remote_snapshot_store.write() = store;
    }

    pub fn remote_snapshot_store(&self) -> Option<Arc<RemoteSnapshotBackend>> {
        self.remote_snapshot_store.read().clone()
    }

    /// Wait until any in-flight background local snapshot materialization for `snapshot_id` completes.
    pub async fn wait_background_materialization(&self, snapshot_id: &str) {
        loop {
            let Some(notify) = self
                .materializing_snapshots
                .get(snapshot_id)
                .map(|n| Arc::clone(n.value()))
            else {
                return;
            };
            let notified = notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if !self.materializing_snapshots.contains_key(snapshot_id) {
                return;
            }
            notified.await;
        }
    }

    pub fn set_vm_image_allowlist_dirs(&self, dirs: Vec<PathBuf>) {
        *self.vm_image_allowlist_override.write() = Some(dirs);
    }

    pub(super) fn effective_vm_image_allowlist_dirs(&self) -> Vec<PathBuf> {
        if let Some(ref dirs) = *self.vm_image_allowlist_override.read() {
            return dirs.clone();
        }
        parse_vm_image_allowlist_dirs_from_env()
    }

    pub fn with_defaults() -> ApiResult<Self> {
        Self::new(SandboxRuntimeConfig::default())
    }

    pub fn service_registry(&self) -> &ServiceEndpointRegistry {
        &self.config.service_registry
    }

    pub fn fncall_pool(&self) -> &Arc<FnCallPool> {
        &self.fncall_pool
    }

    pub fn gpu_allocator(&self) -> &Arc<GpuDeviceAllocator> {
        &self.gpu_allocator
    }

    pub fn compile_cache(&self) -> &Arc<CompilerCachePool> {
        self.fncall_pool.compile_cache()
    }

    pub fn cgroup_manager(&self) -> &CgroupManager {
        &self.cgroup_mgr
    }

    pub fn firecracker_jailer_config(&self) -> &FirecrackerJailerConfig {
        &self.config.firecracker_jailer
    }

    pub fn firecracker_snapshot_config(&self) -> &FirecrackerSnapshotConfig {
        &self.config.firecracker_snapshots
    }

    pub fn snapshot_store_dir(&self) -> &Path {
        &self.snapshot_store_dir
    }

    /// Sample node-wide UFFD active session gauge and monotonic cumulative demand-paging counters.
    pub fn uffd_telemetry(&self) -> UffdTelemetry {
        self.uffd_telemetry.snapshot()
    }

    /// Shared node-wide [`UffdTelemetryAggregator`] collecting live and retired [`crate::uffd::UffdServer`] sessions.
    pub fn uffd_telemetry_aggregator(&self) -> &Arc<UffdTelemetryAggregator> {
        &self.uffd_telemetry
    }

    pub async fn firecracker_pid(&self, sandbox_id: &SandboxId) -> Option<u32> {
        let fc = self
            .sandboxes
            .get(sandbox_id)
            .and_then(|e| match e.value() {
                ManagedSandbox::Firecracker(fc) => Some(Arc::clone(fc)),
                _ => None,
            })?;
        fc.current_pid().await
    }

    pub async fn firecracker_jail_root_dir(&self, sandbox_id: &SandboxId) -> Option<PathBuf> {
        let fc = self
            .sandboxes
            .get(sandbox_id)
            .and_then(|e| match e.value() {
                ManagedSandbox::Firecracker(fc) => Some(Arc::clone(fc)),
                _ => None,
            })?;
        fc.current_jail_root_dir().await
    }

    pub async fn firecracker_jail_dir(&self, sandbox_id: &SandboxId) -> Option<PathBuf> {
        let fc = self
            .sandboxes
            .get(sandbox_id)
            .and_then(|e| match e.value() {
                ManagedSandbox::Firecracker(fc) => Some(Arc::clone(fc)),
                _ => None,
            })?;
        fc.current_jail_dir().await
    }

    pub async fn firecracker_uffd_metrics(
        &self,
        sandbox_id: &SandboxId,
    ) -> Option<UffdMetricsSnapshot> {
        let fc = self
            .sandboxes
            .get(sandbox_id)
            .and_then(|e| match e.value() {
                ManagedSandbox::Firecracker(fc) => Some(Arc::clone(fc)),
                _ => None,
            })?;
        fc.current_uffd_metrics().await
    }

    pub async fn resume_with_mode(
        &self,
        sandbox_id: &SandboxId,
        restore_mode: SnapshotRestoreMode,
    ) -> ApiResult<ResumeMetrics> {
        let entry = self
            .sandboxes
            .get(sandbox_id)
            .map(|e| e.value().clone())
            .ok_or_else(|| ApiError::not_found(format!("sandbox {sandbox_id} not found")))?;

        match entry {
            ManagedSandbox::Firecracker(fc) => {
                let metrics = fc
                    .resume_with_mode(&self.config.firecracker_binary_path, restore_mode)
                    .await?;
                Self::refresh_fc_runtime_meta(&fc);
                Ok(metrics)
            }
            _ => self.resume(sandbox_id).await,
        }
    }

    pub async fn prewarm_fncall_python(&self) -> ApiResult<usize> {
        self.fncall_pool
            .prewarm_python(self.config.warm_python_workers)
            .await
    }

    pub fn container_veth_link(&self, sandbox_id: &SandboxId) -> Option<SandboxVethLink> {
        self.sandboxes
            .get(sandbox_id)
            .and_then(|entry| match entry.value() {
                ManagedSandbox::Container(c) => c.instance.veth.clone(),
                ManagedSandbox::ReattachedContainer(rc) => rc.veth.clone(),
                ManagedSandbox::Firecracker(_)
                | ManagedSandbox::QemuVm(_)
                | ManagedSandbox::ReattachedVm(_) => None,
            })
    }

    pub fn vm_tap_link(&self, sandbox_id: &SandboxId) -> Option<SandboxTapLink> {
        self.sandboxes
            .get(sandbox_id)
            .and_then(|entry| match entry.value() {
                ManagedSandbox::Firecracker(fc) => fc.tap.clone(),
                ManagedSandbox::QemuVm(vm) => vm.instance.tap.clone(),
                ManagedSandbox::ReattachedVm(rv) => rv.tap.clone(),
                ManagedSandbox::Container(_) | ManagedSandbox::ReattachedContainer(_) => None,
            })
    }

    pub fn shutdown_blocking_cleanup(&self) {
        let preserve = self.preserve_sandboxes_on_drop.load(Ordering::Acquire);
        let keys: Vec<SandboxId> = self.sandboxes.iter().map(|e| e.key().clone()).collect();
        for id in keys {
            if let Some((_, entry)) = self.sandboxes.remove(&id) {
                if preserve {
                    match entry {
                        ManagedSandbox::Container(c) => {
                            std::mem::forget(c);
                        }
                        ManagedSandbox::ReattachedContainer(rc) => {
                            std::mem::forget(rc);
                        }
                        ManagedSandbox::Firecracker(fc) => {
                            fc.preserve_for_hot_upgrade();
                        }
                        ManagedSandbox::QemuVm(v) => {
                            v.instance.preserve_for_hot_upgrade();
                        }
                        ManagedSandbox::ReattachedVm(rv) => {
                            std::mem::forget(rv);
                        }
                    }
                } else {
                    match entry {
                        ManagedSandbox::Container(c) => {
                            let _ = c.stop_and_cleanup();
                        }
                        ManagedSandbox::ReattachedContainer(rc) => {
                            let _ = rc.stop_and_cleanup();
                        }
                        ManagedSandbox::Firecracker(fc) => {
                            fc.stop_blocking_cleanup();
                        }
                        ManagedSandbox::QemuVm(v) => {
                            v.instance.stop_blocking_cleanup();
                        }
                        ManagedSandbox::ReattachedVm(rv) => {
                            let _ = rv.stop_and_cleanup();
                        }
                    }
                }
            }
        }
        self.fncall_pool.shutdown();
        let _ = self.cgroup_mgr.cleanup_parent_if_empty();
        if !preserve && self.ephemeral_snapshot_store && self.snapshot_store_dir.exists() {
            let _ = std::fs::remove_dir_all(&self.snapshot_store_dir);
        }
    }

    pub(super) fn firecracker_supported(&self) -> bool {
        Path::new("/dev/kvm").exists()
            && self.config.firecracker_binary_path.is_file()
            && self.effective_firecracker_kernel().is_file()
    }

    pub(super) fn effective_firecracker_kernel(&self) -> PathBuf {
        if self.config.firecracker_kernel_path.is_file() {
            return self.config.firecracker_kernel_path.clone();
        }
        let default_fc = default_firecracker_kernel_path();
        if default_fc.is_file() {
            return default_fc;
        }
        self.config.vm_kernel_path.clone()
    }

    pub(super) fn qemu_supported(&self) -> bool {
        Path::new("/dev/kvm").exists()
            && self.config.qemu_binary_path.is_file()
            && self.config.vm_kernel_path.is_file()
    }

    pub(super) fn resolve_agent_binary(&self) -> ApiResult<PathBuf> {
        let env_agent_bin = std::env::var_os("STRATABOX_AGENT_BIN").map(PathBuf::from);
        let cargo_target_dir = std::env::var_os("CARGO_TARGET_DIR").map(PathBuf::from);
        let current_exe = std::env::current_exe().ok();
        let cwd = std::env::current_dir().ok();
        let manifest_dir = Some(PathBuf::from(env!("CARGO_MANIFEST_DIR")));

        resolve_agent_binary_with_ctx(
            self.config.agent_binary_path.as_deref(),
            env_agent_bin.as_deref(),
            cargo_target_dir.as_deref(),
            current_exe.as_deref(),
            cwd.as_deref(),
            manifest_dir.as_deref(),
            true,
        )
    }
}

impl Drop for LinuxSandboxRuntime {
    fn drop(&mut self) {
        self.shutdown_blocking_cleanup();
    }
}
