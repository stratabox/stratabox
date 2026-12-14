//! Orphaned staging directory, pool workdir, and cgroup cleanup entry points on [`LinuxStorageProvider`].

use super::LinuxStorageProvider;
use crate::orphan_gc::{
    gc_orphan_fallback_ext4_dirs, gc_orphan_fallback_ext4_dirs_in, gc_orphan_fc_dirs,
    gc_orphan_fc_dirs_in, gc_orphan_fncall_pool_dirs, gc_orphan_fncall_pool_dirs_in,
    gc_orphan_stratabox_cgroups, gc_orphan_stratabox_cgroups_excluding, CgroupCleanupReport,
    OrphanCleanupReport,
};
use std::path::Path;
use std::time::Duration;

impl LinuxStorageProvider {
    /// Scan `/var/tmp` and clean up orphaned `stratabox-storage-ext4-*` fallback directories.
    pub fn cleanup_orphan_fallback_dirs() -> OrphanCleanupReport {
        gc_orphan_fallback_ext4_dirs()
    }

    /// Scan `base_dir` and clean up orphaned `stratabox-storage-ext4-*` fallback directories
    /// using the specified `legacy_grace_period` for directories lacking `.owner.lock`.
    pub fn cleanup_orphan_fallback_dirs_in(
        base_dir: &Path,
        legacy_grace_period: Duration,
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
        legacy_grace_period: Duration,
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
        legacy_grace_period: Duration,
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
}
