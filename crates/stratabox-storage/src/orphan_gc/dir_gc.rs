//! Orphan directory garbage collection (`stratabox-storage-ext4-*`, `stratabox-fncall-pool-*`,
//! and non-jailer `stratabox-fc-*` workdirs).

mod helpers;

#[cfg(test)]
pub(crate) use helpers::firecracker_cmdline_references_prefixes;
use helpers::{check_mount_safety, live_firecracker_references_dir, remove_and_record};

use super::mountinfo::path_has_active_mounts_or_loops;
use super::{
    lock_file_matches_path, open_existing_lock_file, try_flock_exclusive, try_flock_shared,
    FallbackOwnerLock, DEFAULT_LEGACY_ORPHAN_GRACE_PERIOD, FALLBACK_EXT4_BASE_DIR,
    FALLBACK_EXT4_DIR_PREFIX, FALLBACK_OWNER_LOCK_FILE, FALLBACK_OWNER_LOCK_TMP_FILE,
    FC_WORKDIR_BASE_DIR, FC_WORKDIR_DIR_PREFIX, FNCALL_POOL_BASE_DIR, FNCALL_POOL_DIR_PREFIX,
};
use crate::fs_util::{is_dir_writable, remove_any_entry};
use std::fs::{self, OpenOptions};
use std::io::{self, Write as _};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};
use stratabox_proto::error::{ApiError, ApiResult};
use uuid::Uuid;

/// Summary of a fallback `/var/tmp/stratabox-storage-ext4-*` orphan cleanup scan.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OrphanCleanupReport {
    /// Candidate directories matching `stratabox-storage-ext4-*` inspected during the scan.
    pub scanned: usize,
    /// Orphaned directories successfully removed.
    pub removed: usize,
    /// Directories skipped because `.owner.lock` is actively held (`EWOULDBLOCK`).
    pub skipped_live: usize,
    /// Directories skipped because active mounts in `/proc/self/mountinfo` (or active
    /// `/dev/loop*` backing files) still reference them.
    pub skipped_mounted: usize,
    /// Legacy directories without `.owner.lock` skipped because their `mtime` is newer than the
    /// configured grace period (or in the future due to clock skew).
    pub skipped_recent_legacy: usize,
    /// Non-fatal errors encountered during scanning or removal (logged as warnings).
    pub errors: usize,
}

/// Create a fresh `<base_dir>/stratabox-storage-ext4-<uuid>` directory and acquire an exclusive
/// non-blocking `flock(2)` on `<dir>/.owner.lock`.
pub(crate) fn create_and_lock_fallback_ext4_dir(
    base_dir: &Path,
) -> ApiResult<(PathBuf, FallbackOwnerLock)> {
    fs::create_dir_all(base_dir).map_err(|e| {
        ApiError::internal(format!(
            "failed creating fallback ext4 base dir {}: {e}",
            base_dir.display()
        ))
    })?;

    let dir = base_dir.join(format!(
        "{FALLBACK_EXT4_DIR_PREFIX}{}",
        Uuid::new_v4().simple()
    ));
    fs::create_dir(&dir)
        .map_err(|e| ApiError::internal(format!("mkdir {}: {e}", dir.display())))?;

    let tmp_lock_path = dir.join(FALLBACK_OWNER_LOCK_TMP_FILE);
    let final_lock_path = dir.join(FALLBACK_OWNER_LOCK_FILE);

    let mut lock_file = match OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&tmp_lock_path)
    {
        Ok(f) => f,
        Err(e) => {
            let _ = remove_any_entry(&dir);
            return Err(ApiError::internal(format!(
                "failed creating fallback owner lock {}: {e}",
                tmp_lock_path.display()
            )));
        }
    };

    match try_flock_exclusive(&lock_file) {
        Ok(true) => {}
        Ok(false) => {
            let _ = remove_any_entry(&dir);
            return Err(ApiError::internal(format!(
                "unexpected lock contention on fresh fallback lock {}",
                tmp_lock_path.display()
            )));
        }
        Err(e) => {
            let _ = remove_any_entry(&dir);
            return Err(ApiError::internal(format!(
                "flock(LOCK_EX | LOCK_NB) failed on {}: {e}",
                tmp_lock_path.display()
            )));
        }
    }

    let _ = writeln!(lock_file, "pid={}", std::process::id());
    let _ = lock_file.flush();

    if let Err(e) = fs::rename(&tmp_lock_path, &final_lock_path) {
        let _ = remove_any_entry(&dir);
        return Err(ApiError::internal(format!(
            "failed publishing fallback owner lock {} -> {}: {e}",
            tmp_lock_path.display(),
            final_lock_path.display()
        )));
    }

    Ok((dir, FallbackOwnerLock(lock_file)))
}

/// Non-destructive liveness probe for a `stratabox-storage-ext4-*`,
/// `stratabox-fncall-pool-*`, or `stratabox-fc-*` directory.
pub fn is_locked_orphan_dir_live(dir: &Path) -> bool {
    let lock_path = dir.join(FALLBACK_OWNER_LOCK_FILE);
    if let Ok(lock_file) = open_existing_lock_file(&lock_path) {
        if let Ok(meta) = lock_file.metadata() {
            if meta.file_type().is_file() {
                if let Ok(false) = try_flock_shared(&lock_file) {
                    return true;
                }
                unsafe {
                    let _ = libc::flock(lock_file.as_raw_fd(), libc::LOCK_UN);
                }
            }
        }
    }
    matches!(path_has_active_mounts_or_loops(dir), Ok(true))
}

/// Scan `/var/tmp` (falling back to `std::env::temp_dir()` when `/var/tmp` is read-only) for
/// orphaned `stratabox-storage-ext4-*` fallback directories and safely remove those belonging
/// to dead processes.
pub fn gc_orphan_fallback_ext4_dirs() -> OrphanCleanupReport {
    let primary = Path::new(FALLBACK_EXT4_BASE_DIR);
    if is_dir_writable(primary) {
        gc_orphan_fallback_ext4_dirs_in(primary, DEFAULT_LEGACY_ORPHAN_GRACE_PERIOD)
    } else {
        let fallback = std::env::temp_dir();
        if is_dir_writable(&fallback) {
            gc_orphan_fallback_ext4_dirs_in(&fallback, DEFAULT_LEGACY_ORPHAN_GRACE_PERIOD)
        } else {
            OrphanCleanupReport::default()
        }
    }
}

/// Scan `base_dir` for orphaned `stratabox-storage-ext4-*` directories and safely remove those
/// belonging to dead processes.
pub fn gc_orphan_fallback_ext4_dirs_in(
    base_dir: &Path,
    legacy_grace_period: Duration,
) -> OrphanCleanupReport {
    gc_orphan_fallback_ext4_dirs_with_checker(
        base_dir,
        legacy_grace_period,
        path_has_active_mounts_or_loops,
    )
}

/// Scan the system temp directory (and `/tmp` when `TMPDIR` differs) for orphaned
/// `stratabox-fncall-pool-*` directories left behind after `SIGKILL`.
pub fn gc_orphan_fncall_pool_dirs() -> OrphanCleanupReport {
    gc_orphan_tmp_dirs_dedup(
        Path::new(FNCALL_POOL_BASE_DIR),
        gc_orphan_fncall_pool_dirs_in,
    )
}

/// Scan `base_dir` for orphaned `stratabox-fncall-pool-*` directories.
pub fn gc_orphan_fncall_pool_dirs_in(
    base_dir: &Path,
    legacy_grace_period: Duration,
) -> OrphanCleanupReport {
    gc_orphan_prefixed_dirs_with_checker(
        base_dir,
        FNCALL_POOL_DIR_PREFIX,
        "orphan fncall pool cleanup",
        legacy_grace_period,
        path_has_active_mounts_or_loops,
        |_| false,
    )
}

/// Scan the system temp directory (and `/tmp` when `TMPDIR` differs) for orphaned non-jailer
/// Firecracker `stratabox-fc-*` workdirs left behind after `SIGKILL`.
pub fn gc_orphan_fc_dirs() -> OrphanCleanupReport {
    gc_orphan_tmp_dirs_dedup(Path::new(FC_WORKDIR_BASE_DIR), gc_orphan_fc_dirs_in)
}

/// Scan `base_dir` for orphaned non-jailer Firecracker `stratabox-fc-*` workdirs.
pub fn gc_orphan_fc_dirs_in(base_dir: &Path, legacy_grace_period: Duration) -> OrphanCleanupReport {
    gc_orphan_prefixed_dirs_with_checker(
        base_dir,
        FC_WORKDIR_DIR_PREFIX,
        "orphan firecracker workdir cleanup",
        legacy_grace_period,
        path_has_active_mounts_or_loops,
        live_firecracker_references_dir,
    )
}

fn gc_orphan_tmp_dirs_dedup(
    default_base: &Path,
    scan_in: fn(&Path, Duration) -> OrphanCleanupReport,
) -> OrphanCleanupReport {
    let tmp_dir = std::env::temp_dir();
    let mut report = scan_in(&tmp_dir, DEFAULT_LEGACY_ORPHAN_GRACE_PERIOD);
    let same_dir = tmp_dir == default_base
        || matches!(
            (fs::canonicalize(&tmp_dir), fs::canonicalize(default_base)),
            (Ok(a), Ok(b)) if a == b
        );
    if !same_dir {
        let extra = scan_in(default_base, DEFAULT_LEGACY_ORPHAN_GRACE_PERIOD);
        report.scanned += extra.scanned;
        report.removed += extra.removed;
        report.skipped_live += extra.skipped_live;
        report.skipped_mounted += extra.skipped_mounted;
        report.skipped_recent_legacy += extra.skipped_recent_legacy;
        report.errors += extra.errors;
    }
    report
}

pub(crate) fn gc_orphan_fallback_ext4_dirs_with_checker<F>(
    base_dir: &Path,
    legacy_grace_period: Duration,
    has_active_mount: F,
) -> OrphanCleanupReport
where
    F: Fn(&Path) -> io::Result<bool>,
{
    gc_orphan_prefixed_dirs_with_checker(
        base_dir,
        FALLBACK_EXT4_DIR_PREFIX,
        "orphan ext4 cleanup",
        legacy_grace_period,
        has_active_mount,
        |_| false,
    )
}

fn gc_orphan_prefixed_dirs_with_checker<F, L>(
    base_dir: &Path,
    dir_prefix: &str,
    label: &str,
    legacy_grace_period: Duration,
    has_active_mount: F,
    is_legacy_live: L,
) -> OrphanCleanupReport
where
    F: Fn(&Path) -> io::Result<bool>,
    L: Fn(&Path) -> bool,
{
    let mut report = OrphanCleanupReport::default();

    let entries = match fs::read_dir(base_dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return report,
        Err(e) => {
            tracing::warn!(
                base_dir = %base_dir.display(),
                error = %e,
                "{label}: failed reading base directory, skipping"
            );
            report.errors += 1;
            return report;
        }
    };

    let prefix_bytes = dir_prefix.as_bytes();

    for entry_res in entries {
        let entry = match entry_res {
            Ok(e) => e,
            Err(e) => {
                tracing::warn!(
                    base_dir = %base_dir.display(),
                    error = %e,
                    "{label}: failed iterating directory entry, skipping"
                );
                report.errors += 1;
                continue;
            }
        };

        let name = entry.file_name();
        let name_bytes = name.as_bytes();
        if !name_bytes.starts_with(prefix_bytes) || name_bytes.len() <= prefix_bytes.len() {
            continue;
        }

        let candidate = entry.path();
        let dir_meta = match fs::symlink_metadata(&candidate) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => {
                tracing::warn!(
                    path = %candidate.display(),
                    error = %e,
                    "{label}: lstat failed, skipping"
                );
                report.errors += 1;
                continue;
            }
        };

        if !dir_meta.file_type().is_dir() {
            continue;
        }

        report.scanned += 1;
        let lock_path = candidate.join(FALLBACK_OWNER_LOCK_FILE);

        match open_existing_lock_file(&lock_path) {
            Ok(lock_file) => {
                let lock_meta = match lock_file.metadata() {
                    Ok(m) => m,
                    Err(e) => {
                        tracing::warn!(
                            path = %lock_path.display(),
                            error = %e,
                            "{label}: fstat on .owner.lock failed, skipping"
                        );
                        report.errors += 1;
                        continue;
                    }
                };
                if !lock_meta.file_type().is_file() {
                    tracing::warn!(
                        path = %lock_path.display(),
                        "{label}: .owner.lock is not a regular file, skipping"
                    );
                    report.errors += 1;
                    continue;
                }

                match try_flock_exclusive(&lock_file) {
                    Ok(true) => {
                        if !lock_file_matches_path(&lock_meta, &lock_path) {
                            continue;
                        }
                        if !check_mount_safety(&candidate, label, &has_active_mount, &mut report) {
                            continue;
                        }
                        remove_and_record(&candidate, label, false, &mut report);
                    }
                    Ok(false) => {
                        tracing::debug!(
                            path = %candidate.display(),
                            "{label}: skipping live directory (flock held)"
                        );
                        report.skipped_live += 1;
                    }
                    Err(e) => {
                        tracing::warn!(
                            path = %lock_path.display(),
                            error = %e,
                            "{label}: flock failed, skipping"
                        );
                        report.errors += 1;
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let fresh_meta = match fs::symlink_metadata(&candidate) {
                    Ok(m) => m,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                    Err(e) => {
                        tracing::warn!(
                            path = %candidate.display(),
                            error = %e,
                            "{label}: re-lstat failed on legacy candidate, skipping"
                        );
                        report.errors += 1;
                        continue;
                    }
                };
                if !fresh_meta.file_type().is_dir() {
                    continue;
                }

                let is_expired_legacy = match fresh_meta.modified() {
                    Ok(mtime) => match SystemTime::now().duration_since(mtime) {
                        Ok(age) => age >= legacy_grace_period,
                        Err(_) => false,
                    },
                    Err(e) => {
                        tracing::warn!(
                            path = %candidate.display(),
                            error = %e,
                            "{label}: failed reading mtime on legacy candidate, skipping"
                        );
                        report.errors += 1;
                        continue;
                    }
                };

                if !is_expired_legacy {
                    tracing::debug!(
                        path = %candidate.display(),
                        "{label}: skipping recent directory without .owner.lock"
                    );
                    report.skipped_recent_legacy += 1;
                    continue;
                }

                if is_legacy_live(&candidate) {
                    tracing::debug!(
                        path = %candidate.display(),
                        "{label}: skipping legacy directory referenced by live process"
                    );
                    report.skipped_live += 1;
                    continue;
                }

                if !check_mount_safety(&candidate, label, &has_active_mount, &mut report) {
                    continue;
                }

                match fs::symlink_metadata(&lock_path) {
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Ok(_) => {
                        report.skipped_live += 1;
                        continue;
                    }
                    Err(e) => {
                        tracing::warn!(
                            path = %lock_path.display(),
                            error = %e,
                            "{label}: failed re-checking .owner.lock, skipping"
                        );
                        report.errors += 1;
                        continue;
                    }
                }

                remove_and_record(&candidate, label, true, &mut report);
            }
            Err(e) => {
                tracing::warn!(
                    path = %lock_path.display(),
                    error = %e,
                    "{label}: failed opening .owner.lock, skipping"
                );
                report.errors += 1;
            }
        }
    }

    report
}
