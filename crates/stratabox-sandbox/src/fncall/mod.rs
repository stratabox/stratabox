//! Stateless `FnCall` container pool backend.
//!
//! Executes short-lived code snippets and GPU kernels inside pre-warmed Linux container slots:
//! - Each slot runs in isolated namespaces (`CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWIPC |
//!   CLONE_NEWUTS | CLONE_NEWNET | CLONE_NEWCGROUP`) with `MS_REC | MS_PRIVATE`,
//!   `pivot_root(".", ".")`, read-only system mounts, credential-free synthetic `/etc`,
//!   per-slot `/workspace` and `/tmp`, masked `/proc` and `/sys` paths, cgroup v2 `memory.max`
//!   and `pids.max`, `CgroupEbpfFirewall`, Landlock ABI v8, AppArmor, capability drops,
//!   `PR_SET_NO_NEW_PRIVS`, and Seccomp-BPF.
//! - Each slot optionally hosts a persistent Python 3 worker communicating over private pipes
//!   (FDs 3 and 4) for low-latency `warm_hit` dispatch inside the container.
//! - Discovers host NVIDIA GPUs and MIG slices (`/proc/driver/nvidia/gpus`, `/dev/nvidia*`,
//!   `/dev/nvidia-caps/*`, `nvidia-smi -L`) and coordinates UUID leases.

pub mod compile_cache;
mod env;
mod gpu;
mod runner;
mod slot;
mod spawner;
#[cfg(test)]
mod tests;
mod warm_python;

pub use compile_cache::{
    build_sccache_env_vars, compute_compile_cache_key, default_host_sccache_binary,
    discover_rust_toolchain_sysroot, install_compiler_wrapper_shims,
    parse_cacheable_compile_command, resolve_host_compiler_binary, CompilerCacheConfig,
    CompilerCachePool, CompilerCacheStats, DirectCompileResult, ParsedCompileCommand,
    DEFAULT_COMPILE_CACHE_MAX_BYTES, IN_SLOT_CCACHE_BIN_DIR, IN_SLOT_COMPILE_CACHE_DIR,
};
pub use env::{
    clamp_fncall_pids_max, is_blocked_fncall_tenant_env_key, sanitize_fncall_tenant_env,
};
pub(crate) use env::{collect_workspace_output_files, render_fncall_env_wrapper};
pub use gpu::{
    discover_nvidia_driver_files_in_dirs, parse_nvidia_smi_list_output, probe_nvidia_driver_files,
    probe_nvidia_gpu_inventory, DiscoveredMigSlice, DiscoveredNvidiaDriverFiles,
    DiscoveredNvidiaGpu, GpuAllocationLease, GpuDeviceAllocator, GpuHardwareInventory,
};

use crate::cgroup::CgroupManager;
use crate::common::owner_lock::DirOwnerLock;
use crate::seccomp::AppArmorProfileLease;
use env::prepare_etc_templates;
use parking_lot::Mutex;
use slot::ContainerWorkerSlot;
use spawner::{SlotSpawnMode, SlotSpawner, SpawnerWorkerConfig};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::traits::FnCallPoolTelemetry;
use tokio::sync::Notify;
use uuid::Uuid;

pub const DEFAULT_FNCALL_SLOT_PIDS_MAX: u32 = 128;

/// Pre-warmed containerized `FnCall` execution pool managing isolated persistent container
/// worker slots, in-container warm Python 3 processes, and NVIDIA GPU/MIG device leases.
pub struct FnCallPool {
    pool_size: usize,
    slot_pids_max: u32,
    base_dir: PathBuf,
    cgroup_mgr: CgroupManager,
    owns_cgroup_parent: bool,
    spawner: SlotSpawner,
    slots: Mutex<Vec<ContainerWorkerSlot>>,
    missing_slots: Mutex<Vec<usize>>,
    in_flight_slots: AtomicUsize,
    shutting_down: AtomicBool,
    slot_notify: Notify,
    gpu_allocator: Arc<GpuDeviceAllocator>,
    compile_cache: Arc<CompilerCachePool>,
    edge_id: String,
    total_invocations: AtomicU64,
    warm_hits: AtomicU64,
    compile_cache_hits: AtomicU64,
    compile_cache_misses: AtomicU64,
    // Declared last so `Drop::drop` runs `shutdown()` and removes `base_dir` before releasing
    // the `.owner.lock` flock.
    _pool_dir_lock: DirOwnerLock,
}

impl FnCallPool {
    pub fn new(
        pool_size: usize,
        warm_python_workers: usize,
        edge_id: impl Into<String>,
    ) -> ApiResult<Self> {
        Self::with_cgroup_parent(pool_size, warm_python_workers, edge_id, None)
    }

    pub fn with_cgroup_parent(
        pool_size: usize,
        warm_python_workers: usize,
        edge_id: impl Into<String>,
        shared_cgroup_mgr: Option<CgroupManager>,
    ) -> ApiResult<Self> {
        Self::with_cgroup_parent_and_pids_max(
            pool_size,
            warm_python_workers,
            edge_id,
            shared_cgroup_mgr,
            None,
        )
    }

    /// Construct an `FnCallPool` with a per-slot `pids.max` ceiling clamped to
    /// `<= DEFAULT_FNCALL_SLOT_PIDS_MAX` and `<= node_pids_max`.
    pub fn with_cgroup_parent_and_pids_max(
        pool_size: usize,
        warm_python_workers: usize,
        edge_id: impl Into<String>,
        shared_cgroup_mgr: Option<CgroupManager>,
        node_pids_max: Option<u32>,
    ) -> ApiResult<Self> {
        Self::with_shared_gpu_and_compile_cache(
            pool_size,
            warm_python_workers,
            edge_id,
            shared_cgroup_mgr,
            node_pids_max,
            None,
            None,
        )
    }

    /// Construct an `FnCallPool` sharing an explicit node-level [`GpuDeviceAllocator`] and/or
    /// [`CompilerCachePool`].
    pub fn with_shared_gpu_and_compile_cache(
        pool_size: usize,
        _warm_python_workers: usize,
        edge_id: impl Into<String>,
        shared_cgroup_mgr: Option<CgroupManager>,
        node_pids_max: Option<u32>,
        shared_gpu_allocator: Option<Arc<GpuDeviceAllocator>>,
        shared_compile_cache: Option<Arc<CompilerCachePool>>,
    ) -> ApiResult<Self> {
        let pool_size = pool_size.max(1);
        let slot_pids_max = node_pids_max
            .map(|n| DEFAULT_FNCALL_SLOT_PIDS_MAX.min(n.max(4)))
            .unwrap_or(DEFAULT_FNCALL_SLOT_PIDS_MAX);
        let pool_uid = Uuid::new_v4().simple().to_string();
        let base_dir = std::env::temp_dir().join(format!("stratabox-fncall-pool-{pool_uid}"));
        fs::create_dir_all(&base_dir).map_err(|e| {
            ApiError::internal(format!(
                "failed creating FnCall warm pool dir {}: {e}",
                base_dir.display()
            ))
        })?;
        let pool_dir_lock = match DirOwnerLock::acquire_in(&base_dir, "FnCall pool") {
            Ok(lock) => lock,
            Err(e) => {
                let _ = fs::remove_dir_all(&base_dir);
                return Err(e);
            }
        };
        let etc_template_dir = base_dir.join("etc-template");
        if let Err(e) = prepare_etc_templates(&etc_template_dir) {
            let _ = fs::remove_dir_all(&base_dir);
            return Err(e);
        }

        let compile_cache = match shared_compile_cache {
            Some(c) => c,
            None => {
                let cache_dir = std::env::var("STRATABOX_CCACHE_DIR")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
                    .map(PathBuf::from)
                    .unwrap_or_else(|| base_dir.join("compile-cache"));
                match CompilerCachePool::new(CompilerCacheConfig::new(cache_dir)) {
                    Ok(c) => Arc::new(c),
                    Err(e) => {
                        let _ = fs::remove_dir_all(&base_dir);
                        return Err(e);
                    }
                }
            }
        };
        let ccache_wrappers_dir = base_dir.join("ccache-wrappers");
        if let Err(e) = install_compiler_wrapper_shims(&ccache_wrappers_dir) {
            let _ = fs::remove_dir_all(&base_dir);
            return Err(e);
        }

        let (cgroup_mgr, owns_cgroup_parent) = match shared_cgroup_mgr {
            Some(mgr) => (mgr, false),
            None => {
                let own_parent = PathBuf::from(format!(
                    "/sys/fs/cgroup/stratabox-fncall-{}",
                    &pool_uid[..12]
                ));
                match CgroupManager::new(own_parent) {
                    Ok(mgr) => (mgr, true),
                    Err(e) => {
                        let _ = fs::remove_dir_all(&base_dir);
                        return Err(e);
                    }
                }
            }
        };

        let apparmor_lease = AppArmorProfileLease::acquire();
        let gpu_allocator = match shared_gpu_allocator {
            Some(alloc) => alloc,
            None => Arc::new(GpuDeviceAllocator::from_inventory(
                probe_nvidia_gpu_inventory(),
            )),
        };

        let spawner = match SlotSpawner::start(SpawnerWorkerConfig {
            pool_uid_short: pool_uid[..8].to_string(),
            base_dir: base_dir.clone(),
            slot_pids_max,
            ccache_dir: compile_cache.cache_dir().to_path_buf(),
            ccache_wrappers_dir,
            sccache_binary: compile_cache.sccache_binary().map(PathBuf::from),
            mode: SlotSpawnMode::Container {
                etc_template_dir,
                cgroup_mgr: cgroup_mgr.clone(),
                gpu_dev_nodes: gpu_allocator.inventory().device_nodes.clone(),
                apparmor_lease,
            },
        }) {
            Ok(s) => s,
            Err(e) => {
                if owns_cgroup_parent {
                    let _ = cgroup_mgr.cleanup_parent_if_empty();
                }
                let _ = fs::remove_dir_all(&base_dir);
                return Err(e);
            }
        };

        let mut slots = Vec::with_capacity(pool_size);
        for i in 0..pool_size {
            match spawner.spawn_slot_blocking(i) {
                Ok(slot) => slots.push(slot),
                Err(e) => {
                    spawner.shutdown_and_join();
                    for mut s in slots {
                        s.teardown();
                    }
                    if owns_cgroup_parent {
                        let _ = cgroup_mgr.cleanup_parent_if_empty();
                    }
                    let _ = fs::remove_dir_all(&base_dir);
                    return Err(e);
                }
            }
        }

        Ok(Self {
            pool_size,
            slot_pids_max,
            base_dir,
            cgroup_mgr,
            owns_cgroup_parent,
            spawner,
            slots: Mutex::new(slots),
            missing_slots: Mutex::new(Vec::new()),
            in_flight_slots: AtomicUsize::new(0),
            shutting_down: AtomicBool::new(false),
            slot_notify: Notify::new(),
            gpu_allocator,
            compile_cache,
            edge_id: edge_id.into(),
            total_invocations: AtomicU64::new(0),
            warm_hits: AtomicU64::new(0),
            compile_cache_hits: AtomicU64::new(0),
            compile_cache_misses: AtomicU64::new(0),
            _pool_dir_lock: pool_dir_lock,
        })
    }

    #[cfg(test)]
    pub(crate) fn new_unprivileged_for_test(
        pool_size: usize,
        edge_id: impl Into<String>,
        fail_from_slot_idx: Option<usize>,
    ) -> ApiResult<Self> {
        Self::new_unprivileged_with_probe_for_test(pool_size, edge_id, fail_from_slot_idx, None)
    }

    #[cfg(test)]
    pub(crate) fn new_unprivileged_with_probe_for_test(
        pool_size: usize,
        edge_id: impl Into<String>,
        fail_from_slot_idx: Option<usize>,
        probe: Option<&(AtomicU64, AtomicU64)>,
    ) -> ApiResult<Self> {
        Self::new_unprivileged_with_cache_for_test(
            pool_size,
            edge_id,
            fail_from_slot_idx,
            probe,
            None,
        )
    }

    #[cfg(test)]
    pub(crate) fn new_unprivileged_with_cache_for_test(
        pool_size: usize,
        edge_id: impl Into<String>,
        fail_from_slot_idx: Option<usize>,
        probe: Option<&(AtomicU64, AtomicU64)>,
        shared_compile_cache: Option<Arc<CompilerCachePool>>,
    ) -> ApiResult<Self> {
        let pool_size = pool_size.max(1);
        let slot_pids_max = DEFAULT_FNCALL_SLOT_PIDS_MAX;
        let pool_uid = Uuid::new_v4().simple().to_string();
        let base_dir = std::env::temp_dir().join(format!("stratabox-fncall-pool-{pool_uid}"));
        fs::create_dir_all(&base_dir).map_err(|e| ApiError::internal(e.to_string()))?;
        let pool_dir_lock = match DirOwnerLock::acquire_in(&base_dir, "FnCall test pool") {
            Ok(lock) => lock,
            Err(e) => {
                let _ = fs::remove_dir_all(&base_dir);
                return Err(e);
            }
        };
        let compile_cache = match shared_compile_cache {
            Some(c) => c,
            None => match CompilerCachePool::new(CompilerCacheConfig::new(
                base_dir.join("compile-cache"),
            )) {
                Ok(c) => Arc::new(c),
                Err(e) => {
                    let _ = fs::remove_dir_all(&base_dir);
                    return Err(e);
                }
            },
        };
        let ccache_wrappers_dir = base_dir.join("ccache-wrappers");
        if let Err(e) = install_compiler_wrapper_shims(&ccache_wrappers_dir) {
            let _ = fs::remove_dir_all(&base_dir);
            return Err(e);
        }
        let cgroup_mgr = CgroupManager::new_noop_for_test(base_dir.join("noop-cgroup"));
        let gpu_allocator = Arc::new(GpuDeviceAllocator::from_inventory(GpuHardwareInventory {
            hardware_present: false,
            gpus: Vec::new(),
            mig_instances: Vec::new(),
            device_nodes: Vec::new(),
        }));

        let spawner = match SlotSpawner::start(SpawnerWorkerConfig {
            pool_uid_short: pool_uid[..8].to_string(),
            base_dir: base_dir.clone(),
            slot_pids_max,
            ccache_dir: compile_cache.cache_dir().to_path_buf(),
            ccache_wrappers_dir,
            sccache_binary: compile_cache.sccache_binary().map(PathBuf::from),
            mode: SlotSpawnMode::UnprivilegedTest { fail_from_slot_idx },
        }) {
            Ok(s) => s,
            Err(e) => {
                let _ = fs::remove_dir_all(&base_dir);
                return Err(e);
            }
        };
        if let Some((tid_out, _)) = probe {
            tid_out.store(
                spawner.spawner_tid.load(Ordering::Acquire),
                Ordering::Release,
            );
        }

        let mut slots = Vec::with_capacity(pool_size);
        for i in 0..pool_size {
            match spawner.spawn_slot_blocking(i) {
                Ok(slot) => {
                    if i == 0 {
                        if let Some((_, pid0_out)) = probe {
                            pid0_out.store(slot.host_pid as u64, Ordering::Release);
                        }
                    }
                    slots.push(slot);
                }
                Err(e) => {
                    spawner.shutdown_and_join();
                    for mut s in slots {
                        s.teardown();
                    }
                    let _ = fs::remove_dir_all(&base_dir);
                    return Err(e);
                }
            }
        }

        Ok(Self {
            pool_size,
            slot_pids_max,
            base_dir,
            cgroup_mgr,
            owns_cgroup_parent: false,
            spawner,
            slots: Mutex::new(slots),
            missing_slots: Mutex::new(Vec::new()),
            in_flight_slots: AtomicUsize::new(0),
            shutting_down: AtomicBool::new(false),
            slot_notify: Notify::new(),
            gpu_allocator,
            compile_cache,
            edge_id: edge_id.into(),
            total_invocations: AtomicU64::new(0),
            warm_hits: AtomicU64::new(0),
            compile_cache_hits: AtomicU64::new(0),
            compile_cache_misses: AtomicU64::new(0),
            _pool_dir_lock: pool_dir_lock,
        })
    }

    /// Kernel `TID` of the pool-owned `"sbx-fncall-spawner-*"` OS thread.
    pub fn spawner_tid(&self) -> u64 {
        self.spawner.spawner_tid.load(Ordering::Acquire)
    }

    /// Snapshot of currently idle worker slot host PIDs.
    pub fn idle_slot_pids(&self) -> Vec<u32> {
        self.slots.lock().iter().map(|s| s.host_pid).collect()
    }

    /// Configured per-slot cgroup v2 `pids.max` ceiling enforced by this `FnCallPool`.
    pub fn slot_pids_max(&self) -> u32 {
        self.slot_pids_max
    }

    /// Live and cumulative warm-pool telemetry for `EdgeHeartbeatSnapshot` and fleet status.
    pub fn telemetry(&self) -> FnCallPoolTelemetry {
        FnCallPoolTelemetry {
            warm_pool_slots: self.pool_size as u64,
            warm_hits: self.warm_hits.load(Ordering::Relaxed),
            total_invocations: self.total_invocations.load(Ordering::Relaxed),
            compile_cache_hits: self.compile_cache_hits.load(Ordering::Relaxed),
            compile_cache_misses: self.compile_cache_misses.load(Ordering::Relaxed),
        }
    }

    /// Discovered host NVIDIA GPU and MIG hardware inventory.
    pub fn gpu_inventory(&self) -> &GpuHardwareInventory {
        self.gpu_allocator.inventory()
    }

    /// Shared node GPU and MIG device allocator.
    pub fn gpu_allocator(&self) -> &Arc<GpuDeviceAllocator> {
        &self.gpu_allocator
    }

    /// Shared node compilation cache pool (`CompilerCachePool`).
    pub fn compile_cache(&self) -> &Arc<CompilerCachePool> {
        &self.compile_cache
    }

    pub fn shutdown(&self) {
        self.shutting_down.store(true, Ordering::Release);
        // Stop and join `"sbx-fncall-spawner-*"` first so no background spawn races cgroup or
        // `base_dir` removal and `PR_SET_PDEATHSIG(SIGKILL)` terminates slot PID-1s immediately.
        self.spawner.shutdown_and_join();
        {
            let mut guard = self.slots.lock();
            for mut slot in guard.drain(..) {
                slot.teardown();
            }
        }
        self.missing_slots.lock().clear();
        self.slot_notify.notify_waiters();
        if self.owns_cgroup_parent {
            let _ = self.cgroup_mgr.cleanup_parent_if_empty();
        }
        let _ = fs::remove_dir_all(&self.base_dir);
    }
}

impl Drop for FnCallPool {
    fn drop(&mut self) {
        self.shutdown();
    }
}
