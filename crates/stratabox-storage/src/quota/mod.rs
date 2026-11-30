//! Disk-capacity and inode hard quota enforcement for Container `LocalExt4` scratch.
//!
//! Both `upper/` and `work/` live under a common `sandboxes/<slug>/scratch/` parent directory so
//! OverlayFS copy-up (`rename` from `work/` into `upper/`) shares the same project ID or loopback
//! superblock and never fails with `EXDEV`:
//! - Native Project Quota (`ProjectQuota`): assigns a unique `projid` from [`ProjectIdPool`], sets
//!   `FS_XFLAG_PROJINHERIT` on `scratch/` before creating `upper/` and `work/`, and configures
//!   block (`bhard`) and inode (`ihard`) hard limits via `quotactl`.
//! - Sparse Loopback `ext4` (`LoopbackExt4`): when the host filesystem lacks `pquota`/`prjquota`,
//!   `Auto` mode formats `sandboxes/<slug>/scratch.ext4` with explicit `-N <inodes>`, attaches an
//!   `LO_FLAGS_AUTOCLEAR` `/dev/loopN` device, and mounts it at `sandboxes/<slug>/scratch`.

mod loopback;
mod project_quota;
#[cfg(test)]
mod tests;

pub use project_quota::{read_fsxattr, FsXattr};

use crate::cow_block::detach_loop_device;
use crate::erofs::unmount_clean;
use loopback::provision_loopback_ext4_scratch;
use parking_lot::Mutex;
use project_quota::{
    clear_native_project_quota, try_apply_native_project_quota, NativeQuotaError, NativeQuotaFsKind,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use stratabox_proto::error::{ApiError, ApiResult};

/// Default inclusive lower bound of the per-provider project ID pool (`>= 1`; `0` is kernel default).
pub const DEFAULT_PROJID_START: u32 = 10_000;

/// Default inclusive upper bound of the per-provider project ID pool.
pub const DEFAULT_PROJID_END: u32 = 65_000;

/// Default inode density derived from `scratch_quota_mb`: 128 inodes/MiB (1 inode per 8 KiB).
pub const DEFAULT_INODES_PER_MB: u64 = 128;

/// Minimum inode hard limit applied to any quota-enforced scratch directory.
pub const MIN_INODE_LIMIT: u64 = 1_024;

/// Maximum inode hard limit derived automatically from `scratch_quota_mb`.
pub const MAX_INODE_LIMIT: u64 = 200_000;

/// Minimum sparse ext4 loopback image size in MiB so `mkfs.ext4 -b 4096` succeeds with room for
/// `upper/`, `work/`, and `MIN_INODE_LIMIT` inodes.
pub const MIN_LOOPBACK_EXT4_MB: u64 = 4;

/// Policy governing how Container `LocalExt4` `scratch_quota_mb` limits are enforced.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum QuotaEnforcementMode {
    /// Try native kernel Project Quota (`FS_XFLAG_PROJINHERIT` + `quotactl`) first; when the
    /// backing filesystem does not support project quotas, fall back to a size- and inode-bounded
    /// sparse loopback `ext4` image mounted on `sandboxes/<slug>/scratch`.
    #[default]
    Auto,
    /// Require native XFS `pquota` / ext4 `prjquota`; fail sandbox creation if unsupported.
    StrictProjectQuota,
    /// Always create and mount a dedicated sparse loopback `ext4` image (`scratch.ext4`) with
    /// explicit byte capacity and `-N <inodes>` hard limits.
    LoopbackExt4,
    /// Try native Project Quota, then Loopback `ext4`; if neither is permitted in the current
    /// environment, log a warning and continue with plain `scratch/{upper,work}` directories.
    BestEffort,
}

/// Precomputed disk block and inode hard limits derived from `scratch_quota_mb`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScratchQuotaLimits {
    /// Requested capacity cap in MiB.
    pub quota_mb: u64,
    /// Hard byte capacity (`quota_mb * 1 MiB`, saturating).
    pub bytes_hard: u64,
    /// Hard block limit in 1 KiB units for Linux VFS `Q_SETQUOTA` (`ext4`).
    pub blocks_1k_hard: u64,
    /// Hard block limit in 512-byte Basic Blocks (BBs) for XFS `Q_XSETQLIM`.
    pub blocks_512b_hard: u64,
    /// Hard inode limit (`ihard` / `mkfs.ext4 -N`), clamped to `[MIN_INODE_LIMIT, MAX_INODE_LIMIT]`.
    pub inodes_hard: u64,
}

impl ScratchQuotaLimits {
    /// Convert `quota_mb` into block limits (`1 KiB` and `512 B`) and bounded inode hard limit.
    pub fn from_mb(quota_mb: u64) -> Self {
        let bytes_hard = quota_mb.saturating_mul(1024 * 1024);
        let blocks_1k_hard = quota_mb.saturating_mul(1024);
        let blocks_512b_hard = quota_mb.saturating_mul(2048);
        let inodes_hard = quota_mb
            .saturating_mul(DEFAULT_INODES_PER_MB)
            .clamp(MIN_INODE_LIMIT, MAX_INODE_LIMIT);
        Self {
            quota_mb,
            bytes_hard,
            blocks_1k_hard,
            blocks_512b_hard,
            inodes_hard,
        }
    }

    /// Effective loopback `ext4` image size in MiB (clamped up to [`MIN_LOOPBACK_EXT4_MB`]).
    pub fn loopback_ext4_mb(&self) -> u64 {
        self.quota_mb.max(MIN_LOOPBACK_EXT4_MB)
    }
}

/// Thread-safe allocator for Linux filesystem Project Quota IDs (`projid: u32`).
///
/// Guarantees every live sandbox gets a distinct `projid >= 1`, recycles released IDs, and
/// ignores duplicate or out-of-range release calls.
#[derive(Debug)]
pub struct ProjectIdPool {
    start: u32,
    end: u32,
    state: Mutex<PoolState>,
}

#[derive(Debug)]
struct PoolState {
    next: Option<u32>,
    free_list: VecDeque<u32>,
    in_use: HashSet<u32>,
}

impl Default for ProjectIdPool {
    fn default() -> Self {
        Self::new(DEFAULT_PROJID_START, DEFAULT_PROJID_END)
            .expect("default projid range is always valid")
    }
}

impl ProjectIdPool {
    /// Construct a new pool covering the inclusive range `start..=end` (`start >= 1`).
    pub fn new(start: u32, end: u32) -> ApiResult<Self> {
        if start == 0 || start > end {
            return Err(ApiError::invalid_argument(format!(
                "invalid project quota ID range {start}..={end} (must satisfy 1 <= start <= end)"
            )));
        }
        Ok(Self {
            start,
            end,
            state: Mutex::new(PoolState {
                next: Some(start),
                free_list: VecDeque::new(),
                in_use: HashSet::new(),
            }),
        })
    }

    /// Inclusive range bounds `(start, end)`.
    pub fn range(&self) -> (u32, u32) {
        (self.start, self.end)
    }

    /// Total capacity of this pool.
    pub fn capacity(&self) -> usize {
        (self.end - self.start) as usize + 1
    }

    /// Allocate a unique unused `projid`. Returns `ResourceExhausted` if the pool is full.
    pub fn allocate(&self) -> ApiResult<u32> {
        let mut st = self.state.lock();
        if let Some(id) = st.free_list.pop_front() {
            st.in_use.insert(id);
            return Ok(id);
        }
        if let Some(id) = st.next {
            st.next = if id < self.end { Some(id + 1) } else { None };
            st.in_use.insert(id);
            return Ok(id);
        }
        Err(ApiError::resource_exhausted(format!(
            "project quota ID pool ({}..={}) exhausted ({} in use)",
            self.start,
            self.end,
            st.in_use.len()
        )))
    }

    /// Return a previously allocated `projid` to the pool.
    pub fn release(&self, id: u32) -> bool {
        let mut st = self.state.lock();
        if st.in_use.remove(&id) {
            st.free_list.push_back(id);
            true
        } else {
            false
        }
    }

    /// Number of currently leased project IDs.
    pub fn in_use_count(&self) -> usize {
        self.state.lock().in_use.len()
    }

    /// Number of remaining available project IDs.
    pub fn available_count(&self) -> usize {
        self.capacity().saturating_sub(self.in_use_count())
    }
}

/// Summary of which enforcement backend is active for a sandbox's `LocalExt4` scratch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScratchQuotaKind {
    /// Native kernel XFS `pquota` / ext4 `prjquota` with `FS_XFLAG_PROJINHERIT`.
    ProjectQuota { projid: u32, fstype: String },
    /// Dedicated sparse loopback `ext4` image mounted at `sandboxes/<slug>/scratch`.
    LoopbackExt4 {
        loop_dev: PathBuf,
        image_path: PathBuf,
    },
    /// `BestEffort` mode fell back to plain directory without hard kernel enforcement.
    Unenforced,
}

/// Snapshot of active scratch quota enforcement for a running sandbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScratchQuotaStatus {
    pub kind: ScratchQuotaKind,
    pub limits: ScratchQuotaLimits,
}

#[derive(Debug)]
pub(crate) struct ActiveScratchQuota {
    inner: ActiveScratchQuotaInner,
    released: bool,
}

#[derive(Debug)]
pub(super) enum ActiveScratchQuotaInner {
    ProjectQuota {
        projid: u32,
        fs_device: String,
        fstype: String,
        fs_kind: NativeQuotaFsKind,
        anchor_dir: PathBuf,
        limits: ScratchQuotaLimits,
        pool: Arc<ProjectIdPool>,
    },
    LoopbackExt4 {
        mount_dir: PathBuf,
        loop_dev: PathBuf,
        image_path: PathBuf,
        limits: ScratchQuotaLimits,
    },
    Unenforced {
        limits: ScratchQuotaLimits,
    },
}

impl ActiveScratchQuota {
    pub(super) fn new(inner: ActiveScratchQuotaInner) -> Self {
        Self {
            inner,
            released: false,
        }
    }

    pub(crate) fn status(&self) -> ScratchQuotaStatus {
        match &self.inner {
            ActiveScratchQuotaInner::ProjectQuota {
                projid,
                fstype,
                limits,
                ..
            } => ScratchQuotaStatus {
                kind: ScratchQuotaKind::ProjectQuota {
                    projid: *projid,
                    fstype: fstype.clone(),
                },
                limits: *limits,
            },
            ActiveScratchQuotaInner::LoopbackExt4 {
                loop_dev,
                image_path,
                limits,
                ..
            } => ScratchQuotaStatus {
                kind: ScratchQuotaKind::LoopbackExt4 {
                    loop_dev: loop_dev.clone(),
                    image_path: image_path.clone(),
                },
                limits: *limits,
            },
            ActiveScratchQuotaInner::Unenforced { limits } => ScratchQuotaStatus {
                kind: ScratchQuotaKind::Unenforced,
                limits: *limits,
            },
        }
    }

    /// Phase 1 teardown (before removing `sandbox_root`): unmount loopback `ext4` scratch and
    /// detach `/dev/loopN` so `sandbox_root` (including `scratch.ext4`) can be removed cleanly.
    pub(crate) fn unmount_before_rm(&self) -> ApiResult<()> {
        if let ActiveScratchQuotaInner::LoopbackExt4 {
            mount_dir,
            loop_dev,
            ..
        } = &self.inner
        {
            unmount_clean(mount_dir)?;
            detach_loop_device(loop_dev)?;
        }
        Ok(())
    }

    /// Phase 2 teardown (after removing `sandbox_root`): clear kernel project quota limits to 0
    /// once all files carrying `projid` have been unlinked, then return `projid` to the pool.
    pub(crate) fn release_after_rm(mut self) {
        self.released = true;
        if let ActiveScratchQuotaInner::ProjectQuota {
            projid,
            ref fs_device,
            fs_kind,
            ref anchor_dir,
            ref pool,
            ..
        } = self.inner
        {
            if let Err(err) = clear_native_project_quota(fs_device, fs_kind, anchor_dir, projid) {
                tracing::warn!(
                    projid,
                    device = %fs_device,
                    error = %err,
                    "failed clearing project quota limits before returning projid to pool"
                );
            }
            pool.release(projid);
        }
    }
}

impl Drop for ActiveScratchQuota {
    fn drop(&mut self) {
        if self.released {
            return;
        }
        self.released = true;
        match &self.inner {
            ActiveScratchQuotaInner::LoopbackExt4 {
                mount_dir,
                loop_dev,
                ..
            } => {
                let _ = unmount_clean(mount_dir);
                let _ = detach_loop_device(loop_dev);
            }
            ActiveScratchQuotaInner::ProjectQuota {
                projid,
                fs_device,
                fs_kind,
                anchor_dir,
                pool,
                ..
            } => {
                let _ = clear_native_project_quota(fs_device, *fs_kind, anchor_dir, *projid);
                pool.release(*projid);
            }
            ActiveScratchQuotaInner::Unenforced { .. } => {}
        }
    }
}

/// Provision hard disk and inode quota enforcement on `scratch_dir` (`sandboxes/<slug>/scratch`)
/// before `upper/` and `work/` are created inside it.
pub(crate) fn provision_scratch_quota(
    sandbox_root: &Path,
    scratch_dir: &Path,
    quota_mb: u64,
    mode: QuotaEnforcementMode,
    pool: &Arc<ProjectIdPool>,
) -> ApiResult<ActiveScratchQuota> {
    fs::create_dir_all(scratch_dir).map_err(|e| {
        ApiError::internal(format!(
            "failed creating scratch dir {}: {e}",
            scratch_dir.display()
        ))
    })?;

    let limits = ScratchQuotaLimits::from_mb(quota_mb);

    match mode {
        QuotaEnforcementMode::StrictProjectQuota => {
            match try_apply_native_project_quota(sandbox_root, scratch_dir, limits, pool) {
                Ok(active) => Ok(active),
                Err(NativeQuotaError::Unsupported(reason)) => Err(ApiError::internal(format!(
                    "strict project quota enforcement failed on {}: {reason}",
                    scratch_dir.display()
                ))),
                Err(NativeQuotaError::Fatal(err)) => Err(err),
            }
        }
        QuotaEnforcementMode::LoopbackExt4 => {
            provision_loopback_ext4_scratch(sandbox_root, scratch_dir, limits)
        }
        QuotaEnforcementMode::Auto => {
            match try_apply_native_project_quota(sandbox_root, scratch_dir, limits, pool) {
                Ok(active) => Ok(active),
                Err(NativeQuotaError::Unsupported(reason)) => {
                    tracing::debug!(
                        scratch = %scratch_dir.display(),
                        quota_mb,
                        reason = %reason,
                        "native project quota unavailable; falling back to loopback ext4 scratch quota"
                    );
                    provision_loopback_ext4_scratch(sandbox_root, scratch_dir, limits)
                }
                Err(NativeQuotaError::Fatal(err)) => Err(err),
            }
        }
        QuotaEnforcementMode::BestEffort => {
            match try_apply_native_project_quota(sandbox_root, scratch_dir, limits, pool) {
                Ok(active) => Ok(active),
                Err(NativeQuotaError::Unsupported(native_reason)) => {
                    match provision_loopback_ext4_scratch(sandbox_root, scratch_dir, limits) {
                        Ok(active) => Ok(active),
                        Err(loop_err) => {
                            tracing::warn!(
                                scratch = %scratch_dir.display(),
                                quota_mb,
                                native_reason = %native_reason,
                                loopback_error = %loop_err,
                                "BestEffort quota mode: neither native project quota nor loopback ext4 is available; continuing unenforced"
                            );
                            Ok(ActiveScratchQuota::new(
                                ActiveScratchQuotaInner::Unenforced { limits },
                            ))
                        }
                    }
                }
                Err(NativeQuotaError::Fatal(err)) => {
                    tracing::warn!(
                        scratch = %scratch_dir.display(),
                        quota_mb,
                        error = %err,
                        "BestEffort quota mode: native project quota failed; continuing unenforced"
                    );
                    Ok(ActiveScratchQuota::new(
                        ActiveScratchQuotaInner::Unenforced { limits },
                    ))
                }
            }
        }
    }
}
