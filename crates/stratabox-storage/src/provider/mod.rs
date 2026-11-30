//! `LinuxStorageProvider` and `LayerCatalog` implementation of `StorageProvider`.
//!
//! Responsibilities:
//! 1. Composable immutable layers (`Base`, `Workspace`, `Toolkit`) backed by file-backed EROFS,
//!    FUSE on-demand multi-device EROFS (`--blobdev`), or read-only directory trees, sharing a
//!    single read-only EROFS mountpoint per `(slug, sha256)` across co-located sandboxes.
//! 2. Dynamic `overlayfs` composition (`prepare_rootfs`) ordered as
//!    `toolkit_K:...:toolkit_1:workspace_N:...:workspace_1:base_top:...:base_bottom`, with either
//!    local `ext4` (`ScratchBackend::LocalExt4`) or RAM `tmpfs` (`ScratchBackend::Tmpfs`) scratch,
//!    plus RAII `LayerPinGuard` active reference counting protecting mounted L2 chunks.
//! 3. Centralized OCI-to-EROFS remote cache conversion (`S3RangeBackend` / `LocalDirBackend`).
//! 4. CoW `/dev/loopN` block devices and incremental block snapshots for `MicroVm` and `FullVm`.
//! 5. Reverse-topological mount/loop/FUSE teardown in `ProviderInner::drop`.

mod archive_ops;
mod catalog;
mod config;
mod diff;
mod mounts;
#[cfg(test)]
mod tests;
mod trait_impl;
mod vm_cow;

pub use config::{LayerBacking, LayerRecord, ScratchBackend, StorageConfig, VmBlockLayerRecord};

use crate::backing::{
    ChunkedBackingStore, L2ChunkEvictor, LayerPinGuard, LocalDirBackend, S3BackendConfig,
};
use crate::cow_block::CowBlockDevice;
use crate::erofs::{
    gc_stale_mounts_and_loops, init_private_mounts_root, init_private_mounts_root_or_defer,
    unmount_clean,
};
use crate::fs_util::{is_on_tmpfs, remove_any_entry, writable_fallback_base_dir};
use crate::fuse_dev::FuseServer;
use crate::orphan_gc::{
    create_and_lock_fallback_ext4_dir, gc_orphan_fallback_ext4_dirs,
    gc_orphan_fallback_ext4_dirs_in, gc_orphan_fc_dirs, gc_orphan_fc_dirs_in,
    gc_orphan_fncall_pool_dirs, gc_orphan_fncall_pool_dirs_in, gc_orphan_stratabox_cgroups,
    gc_orphan_stratabox_cgroups_excluding, CgroupCleanupReport, FallbackOwnerLock,
    OrphanCleanupReport,
};
use crate::quota::{ActiveScratchQuota, ProjectIdPool, ScratchQuotaStatus};
use crate::stats::{DetailedStorageStats, StorageMetrics};
use dashmap::DashMap;
use parking_lot::Mutex;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::id::SandboxId;

#[derive(Debug, Clone)]
pub(super) struct ActiveLayerMount {
    pub(super) mount_dir: PathBuf,
    pub(super) pmem_file: Option<PathBuf>,
    pub(super) blob_file: Option<PathBuf>,
    pub(super) is_kernel_mount: bool,
}

pub(super) struct ActiveSandboxMount {
    pub(super) sandbox_root: PathBuf,
    pub(super) merged_dir: PathBuf,
    pub(super) lower_dirs: Vec<PathBuf>,
    pub(super) scratch_tmpfs_dir: Option<PathBuf>,
    pub(super) scratch_quota: Option<ActiveScratchQuota>,
    pub(super) cow_block_dev: Option<Arc<CowBlockDevice>>,
    pub(super) recovered_loop_dev: Option<PathBuf>,
    pub(super) layer_pins: Vec<LayerPinGuard>,
}

pub(super) struct ProviderInner {
    pub(super) config: StorageConfig,
    /// `ext4`-backed root for EROFS images, staging, and `MS_PRIVATE` `mounts_root`.
    pub(super) ext4_root: PathBuf,
    pub(super) owns_ext4_root: bool,
    pub(super) mounts_root: PathBuf,
    pub(super) mounts_root_isolated: AtomicBool,
    pub(super) mounts_init_lock: Mutex<()>,
    pub(super) images_dir: PathBuf,
    pub(super) staging_dir: PathBuf,
    pub(super) fallback_empty_lower: PathBuf,
    pub(super) catalog: DashMap<String, Arc<LayerRecord>>,
    pub(super) vm_block_catalog: DashMap<String, Arc<VmBlockLayerRecord>>,
    pub(super) oci_sources: DashMap<String, String>,
    pub(super) catalog_reg_locks: DashMap<String, Arc<Mutex<()>>>,
    pub(super) oci_convert_locks: DashMap<String, Arc<Mutex<()>>>,
    pub(super) layer_mount_locks: DashMap<String, Arc<Mutex<()>>>,
    pub(super) vm_template_locks: DashMap<u64, Arc<Mutex<()>>>,
    /// Keyed by `<safe_slug>-<sha256_12>` so co-located sandboxes share one EROFS mount while tag
    /// updates do not disturb already-mounted versions.
    pub(super) active_layer_mounts: DashMap<String, ActiveLayerMount>,
    pub(super) active_sandbox_mounts: DashMap<SandboxId, ActiveSandboxMount>,
    pub(super) projid_pool: Arc<ProjectIdPool>,
    pub(super) backing_store: Option<Arc<ChunkedBackingStore>>,
    /// Fallback node-local chunked block store used when `backing_store` was `None`.
    pub(super) local_block_store: Arc<ChunkedBackingStore>,
    /// Lazily-mounted FUSE server inside `mounts_root/fuse_cow` for local template CoW block devices.
    pub(super) provider_fuse: Mutex<Option<Arc<FuseServer>>>,
    pub(super) metrics: Arc<StorageMetrics>,
    pub(super) pack_seq: AtomicU64,
    pub(super) preserve_sandboxes_on_drop: AtomicBool,
    /// Exclusive `flock(2)` handle on `<ext4_root>/.owner.lock` when `owns_ext4_root == true`.
    /// Kept as the last field so it stays held throughout `Drop::drop` until `ext4_root` is removed.
    pub(super) _ext4_root_lock: Option<FallbackOwnerLock>,
}

/// RAII rollback guard for a newly created `/var/tmp/stratabox-storage-ext4-<uuid>` directory
/// during `LinuxStorageProvider::with_config`.
struct FallbackDirInitGuard {
    dir: PathBuf,
    lock: Option<FallbackOwnerLock>,
}

impl FallbackDirInitGuard {
    fn new(dir: PathBuf, lock: FallbackOwnerLock) -> Self {
        Self {
            dir,
            lock: Some(lock),
        }
    }

    fn disarm(mut self) -> FallbackOwnerLock {
        self.lock.take().expect("fallback dir lock present")
    }
}

impl Drop for FallbackDirInitGuard {
    fn drop(&mut self) {
        if self.lock.is_some() {
            let _ = remove_any_entry(&self.dir);
        }
    }
}

impl ProviderInner {
    pub(super) fn effective_block_store(&self) -> &Arc<ChunkedBackingStore> {
        self.backing_store
            .as_ref()
            .unwrap_or(&self.local_block_store)
    }

    pub(super) fn ensure_mounts_root_isolated(&self) -> ApiResult<()> {
        if self.mounts_root_isolated.load(Ordering::Acquire) {
            return Ok(());
        }
        let _guard = self.mounts_init_lock.lock();
        if self.mounts_root_isolated.load(Ordering::Acquire) {
            return Ok(());
        }
        init_private_mounts_root(&self.mounts_root)?;
        let _ = fs::create_dir_all(self.mounts_root.join("layers"));
        let _ = fs::create_dir_all(self.mounts_root.join("sandboxes"));
        self.mounts_root_isolated.store(true, Ordering::Release);
        Ok(())
    }

    pub(super) fn teardown_active_sandbox_mount(mut active: ActiveSandboxMount) -> ApiResult<()> {
        let mut first_err: Option<ApiError> = None;
        if let Err(e) = unmount_clean(&active.merged_dir) {
            first_err.get_or_insert(e);
        }
        if let Some(cow) = &active.cow_block_dev {
            if let Err(e) = cow.detach() {
                first_err.get_or_insert(e);
            }
        } else if let Some(loop_dev) = &active.recovered_loop_dev {
            if loop_dev.starts_with("/dev/loop") {
                let _ = crate::cow_block::detach_loop_device(loop_dev);
            }
        }
        if let Some(tmpfs_dir) = &active.scratch_tmpfs_dir {
            if let Err(e) = unmount_clean(tmpfs_dir) {
                first_err.get_or_insert(e);
            }
        }
        if let Some(quota) = &active.scratch_quota {
            if let Err(e) = quota.unmount_before_rm() {
                first_err.get_or_insert(e);
            }
        }
        let _ = remove_any_entry(&active.sandbox_root);
        if let Some(quota) = active.scratch_quota.take() {
            quota.release_after_rm();
        }
        // Release active L2 layer/blob pins after OverlayFS and CoW block mounts are unmounted.
        active.layer_pins.clear();

        if let Some(e) = first_err {
            return Err(e);
        }
        Ok(())
    }

    fn shutdown_blocking_cleanup(&self) {
        if self.preserve_sandboxes_on_drop.load(Ordering::SeqCst) {
            return;
        }
        let sbx_keys: Vec<SandboxId> = self
            .active_sandbox_mounts
            .iter()
            .map(|r| r.key().clone())
            .collect();
        for key in sbx_keys {
            if let Some((_, sbx)) = self.active_sandbox_mounts.remove(&key) {
                let _ = Self::teardown_active_sandbox_mount(sbx);
            }
        }

        let layer_keys: Vec<String> = self
            .active_layer_mounts
            .iter()
            .map(|r| r.key().clone())
            .collect();
        for key in layer_keys {
            if let Some((_, lm)) = self.active_layer_mounts.remove(&key) {
                if lm.is_kernel_mount {
                    let _ = unmount_clean(&lm.mount_dir);
                }
            }
        }

        if let Some(srv) = self.provider_fuse.lock().take() {
            srv.shutdown();
        }

        if self.mounts_root_isolated.swap(false, Ordering::SeqCst) {
            let _ = unmount_clean(&self.mounts_root);
        }

        if let Some(bs) = &self.backing_store {
            bs.cleanup_temp_ext4_cache();
        }
        self.local_block_store.shutdown_blocking_cleanup();
        if self.owns_ext4_root {
            let _ = remove_any_entry(&self.ext4_root);
        }
    }
}

impl Drop for ProviderInner {
    fn drop(&mut self) {
        self.shutdown_blocking_cleanup();
    }
}

/// Linux `StorageProvider` managing EROFS/OverlayFS composable layers, 256 KiB chunked L2 cache
/// integration, refcounted watermark LRU eviction, S3/3FS OCI remote auto-cache, CoW VM block
/// devices, offline compaction, and scrubbed `pack_diff`.
#[derive(Clone)]
pub struct LinuxStorageProvider {
    pub(super) inner: Arc<ProviderInner>,
}

impl LinuxStorageProvider {
    /// Initialize `LinuxStorageProvider` with default `LocalExt4` scratch under `root_dir`.
    pub fn new(root_dir: impl Into<PathBuf>) -> ApiResult<Self> {
        Self::with_config(StorageConfig::new(root_dir), None)
    }

    /// Initialize `LinuxStorageProvider` with custom `StorageConfig` and optional `ChunkedBackingStore`.
    pub fn with_config(
        config: StorageConfig,
        backing_store: Option<Arc<ChunkedBackingStore>>,
    ) -> ApiResult<Self> {
        fs::create_dir_all(&config.root_dir).map_err(|e| {
            ApiError::internal(format!(
                "failed creating storage root {}: {e}",
                config.root_dir.display()
            ))
        })?;

        let _ = gc_orphan_fallback_ext4_dirs();
        let _ = gc_orphan_fncall_pool_dirs();
        let _ = gc_orphan_fc_dirs();
        let _ = gc_orphan_stratabox_cgroups();

        let (ext4_root, owns_ext4_root, fallback_guard) = if is_on_tmpfs(&config.root_dir) {
            let fallback_base = writable_fallback_base_dir();
            let (p, lock_file) = create_and_lock_fallback_ext4_dir(&fallback_base)?;
            let guard = FallbackDirInitGuard::new(p.clone(), lock_file);
            (p, true, Some(guard))
        } else {
            (config.root_dir.clone(), false, None)
        };

        let has_persisted_sandboxes = config
            .root_dir
            .parent()
            .map(|p| p.join("runtime").join("sandboxes"))
            .and_then(|d| fs::read_dir(d).ok())
            .is_some_and(|mut rd| {
                rd.any(|e| {
                    e.ok()
                        .is_some_and(|ent| ent.path().join("state.json").is_file())
                })
            });
        if !config.preserve_existing_mounts && !has_persisted_sandboxes {
            let _ = gc_stale_mounts_and_loops(&[&config.root_dir, &ext4_root]);
        }

        let mounts_root = ext4_root.join("mounts");
        let images_dir = ext4_root.join("images");
        let staging_dir = ext4_root.join("staging");
        let fallback_empty_lower = ext4_root.join("empty_base_ro");

        for dir in [&images_dir, &staging_dir, &fallback_empty_lower] {
            fs::create_dir_all(dir).map_err(|e| {
                ApiError::internal(format!(
                    "failed creating storage subdir {}: {e}",
                    dir.display()
                ))
            })?;
        }

        let metrics = backing_store
            .as_ref()
            .map(|bs| Arc::clone(bs.metrics()))
            .unwrap_or_else(|| Arc::new(StorageMetrics::new()));

        let effective_backing_store = match backing_store {
            Some(bs) => {
                if config.has_custom_l2_watermarks {
                    bs.evictor()
                        .set_watermark_config(config.l2_watermarks.clone());
                }
                Some(bs)
            }
            None => {
                let s3_cfg_opt = match &config.s3_config {
                    Some(cfg) => Some(cfg.clone()),
                    None => match S3BackendConfig::from_env() {
                        Some(res) => Some(res?),
                        None => None,
                    },
                };
                if let Some(s3_cfg) = s3_cfg_opt {
                    Some(Arc::new(ChunkedBackingStore::with_s3_and_watermarks(
                        s3_cfg,
                        ext4_root.join("s3_l2_cache"),
                        config.l2_watermarks.clone(),
                        Arc::clone(&metrics),
                    )?))
                } else {
                    None
                }
            }
        };

        let local_block_remote =
            Arc::new(LocalDirBackend::new(ext4_root.join("local_block_remote"))?);
        let local_block_store = Arc::new(ChunkedBackingStore::with_backend(
            local_block_remote,
            ext4_root.join("local_block_l2"),
            config.l2_watermarks.clone(),
            Arc::clone(&metrics),
        )?);

        let _ = fs::create_dir_all(mounts_root.join("layers"));
        let _ = fs::create_dir_all(mounts_root.join("sandboxes"));

        let isolated = init_private_mounts_root_or_defer(&mounts_root)?;

        let _ = fs::create_dir_all(mounts_root.join("layers"));
        let _ = fs::create_dir_all(mounts_root.join("sandboxes"));

        let ext4_root_lock = fallback_guard.map(FallbackDirInitGuard::disarm);

        Ok(Self {
            inner: Arc::new(ProviderInner {
                config,
                ext4_root,
                owns_ext4_root,
                mounts_root,
                mounts_root_isolated: AtomicBool::new(isolated),
                mounts_init_lock: Mutex::new(()),
                images_dir,
                staging_dir,
                fallback_empty_lower,
                catalog: DashMap::new(),
                vm_block_catalog: DashMap::new(),
                oci_sources: DashMap::new(),
                catalog_reg_locks: DashMap::new(),
                oci_convert_locks: DashMap::new(),
                layer_mount_locks: DashMap::new(),
                vm_template_locks: DashMap::new(),
                active_layer_mounts: DashMap::new(),
                active_sandbox_mounts: DashMap::new(),
                projid_pool: Arc::new(ProjectIdPool::default()),
                backing_store: effective_backing_store,
                local_block_store,
                provider_fuse: Mutex::new(None),
                metrics,
                pack_seq: AtomicU64::new(0),
                preserve_sandboxes_on_drop: AtomicBool::new(false),
                _ext4_root_lock: ext4_root_lock,
            }),
        })
    }

    /// Access the shared atomic metrics (`DetailedStorageStats` and `StorageStats`).
    pub fn metrics(&self) -> &Arc<StorageMetrics> {
        &self.inner.metrics
    }

    /// Access the active [`L2ChunkEvictor`] governing L2 chunk watermarks and refcounted pins.
    pub fn l2_evictor(&self) -> &Arc<L2ChunkEvictor> {
        self.inner.effective_block_store().evictor()
    }

    /// Active sandbox mount reference count (`refcount`) for `layer_id` in [`L2ChunkEvictor`].
    pub fn layer_refcount(&self, layer_id: &str) -> usize {
        self.l2_evictor().layer_refcount(layer_id)
    }

    /// Synchronously unmount all active sandbox rootfses, shared EROFS layers, FUSE servers,
    /// loop devices, and private bind roots (idempotent; safe to call from `Drop`).
    pub fn shutdown_blocking_cleanup(&self) {
        self.inner.shutdown_blocking_cleanup();
    }

    /// Detailed storage telemetry including `metadata_prefetches`, `layers_mounted`, and L2 eviction stats.
    pub fn detailed_stats(&self) -> DetailedStorageStats {
        self.inner.metrics.snapshot_detailed()
    }

    /// Optional attached `ChunkedBackingStore`.
    pub fn backing_store(&self) -> Option<&Arc<ChunkedBackingStore>> {
        self.inner.backing_store.as_ref()
    }

    /// Primary configured storage root directory.
    pub fn root_dir(&self) -> &Path {
        &self.inner.config.root_dir
    }

    /// Effective `ext4`-backed storage root (`root_dir` itself, or `/var/tmp/stratabox-storage-ext4-<uuid>`
    /// when `root_dir` resides on `tmpfs`).
    pub fn ext4_root(&self) -> &Path {
        &self.inner.ext4_root
    }

    /// Scan `/var/tmp` and clean up orphaned `stratabox-storage-ext4-*` fallback directories.
    pub fn cleanup_orphan_fallback_dirs() -> OrphanCleanupReport {
        gc_orphan_fallback_ext4_dirs()
    }

    /// Scan `base_dir` and clean up orphaned `stratabox-storage-ext4-*` fallback directories
    /// using the specified `legacy_grace_period` for directories lacking `.owner.lock`.
    pub fn cleanup_orphan_fallback_dirs_in(
        base_dir: &Path,
        legacy_grace_period: std::time::Duration,
    ) -> OrphanCleanupReport {
        gc_orphan_fallback_ext4_dirs_in(base_dir, legacy_grace_period)
    }

    /// Scan `/tmp` (and `$TMPDIR`) and clean up orphaned `stratabox-fncall-pool-*` dirs.
    pub fn cleanup_orphan_fncall_pool_dirs() -> OrphanCleanupReport {
        gc_orphan_fncall_pool_dirs()
    }

    /// Scan `base_dir` and clean up orphaned `stratabox-fncall-pool-*` dirs.
    pub fn cleanup_orphan_fncall_pool_dirs_in(
        base_dir: &Path,
        legacy_grace_period: std::time::Duration,
    ) -> OrphanCleanupReport {
        gc_orphan_fncall_pool_dirs_in(base_dir, legacy_grace_period)
    }

    /// Scan `/tmp` (and `$TMPDIR`) and clean up orphaned non-jailer `stratabox-fc-*` workdirs.
    pub fn cleanup_orphan_fc_dirs() -> OrphanCleanupReport {
        gc_orphan_fc_dirs()
    }

    /// Scan `base_dir` and clean up orphaned non-jailer `stratabox-fc-*` workdirs.
    pub fn cleanup_orphan_fc_dirs_in(
        base_dir: &Path,
        legacy_grace_period: std::time::Duration,
    ) -> OrphanCleanupReport {
        gc_orphan_fc_dirs_in(base_dir, legacy_grace_period)
    }

    /// Scan `/sys/fs/cgroup` and remove empty orphaned `stratabox-*` cgroup directories.
    pub fn cleanup_orphan_cgroups() -> CgroupCleanupReport {
        gc_orphan_stratabox_cgroups()
    }

    /// Scan `/sys/fs/cgroup` and remove empty orphaned `stratabox-*` cgroup directories,
    /// excluding any top-level names in `skip_names`.
    pub fn cleanup_orphan_cgroups_excluding(skip_names: &[String]) -> CgroupCleanupReport {
        gc_orphan_stratabox_cgroups_excluding(skip_names)
    }

    /// Persistent `ext4`-backed directory where compiled EROFS images and OCI manifests live.
    pub fn images_dir(&self) -> &Path {
        &self.inner.images_dir
    }

    /// Inspect active `LocalExt4` scratch quota enforcement status for a running sandbox.
    pub fn active_scratch_quota(&self, sandbox_id: &SandboxId) -> Option<ScratchQuotaStatus> {
        self.inner
            .active_sandbox_mounts
            .get(sandbox_id)
            .and_then(|r| r.scratch_quota.as_ref().map(ActiveScratchQuota::status))
    }

    /// Number of Project Quota IDs currently leased by active sandboxes.
    pub fn active_project_quota_count(&self) -> usize {
        self.inner.projid_pool.in_use_count()
    }

    /// Number of currently mounted shared read-only EROFS layers on this node.
    pub fn active_erofs_mount_count(&self) -> usize {
        self.inner
            .active_layer_mounts
            .iter()
            .filter(|e| e.value().is_kernel_mount)
            .count()
    }
}
