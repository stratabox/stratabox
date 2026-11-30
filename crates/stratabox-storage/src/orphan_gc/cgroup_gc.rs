//! Orphan empty `/sys/fs/cgroup/stratabox-*` cgroup v2 directory garbage collection and
//! `CgroupOwnerLock` lease management.

use super::{
    lock_file_matches_path, open_existing_lock_file, try_flock_exclusive, try_flock_shared,
    CGROUP_OWNER_LOCK_DIR, CGROUP_V2_ROOT, STRATABOX_CGROUP_PREFIX,
};
use crate::fs_util::is_dir_writable;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

fn effective_cgroup_lock_dir() -> PathBuf {
    let primary = Path::new(CGROUP_OWNER_LOCK_DIR);
    if is_dir_writable(primary) || primary.parent().is_some_and(is_dir_writable) {
        primary.to_path_buf()
    } else {
        std::env::temp_dir().join("stratabox-cgroup-locks")
    }
}

/// Summary of an orphan `stratabox-*` cgroup v2 cleanup scan.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CgroupCleanupReport {
    /// Candidate `stratabox-*` top-level directories inspected.
    pub scanned: usize,
    /// Empty orphaned top-level `stratabox-*` directories successfully removed.
    pub removed: usize,
    /// Candidate directories skipped because `cgroup.procs` is non-empty or `cgroup.events`
    /// reports `populated != 0` (at the parent or any child leaf).
    pub skipped_populated: usize,
    /// Candidate directories skipped because they are listed in `skip_names` or actively locked
    /// via `/var/tmp/stratabox-cgroup-locks/<name>.lock` (`flock` `EWOULDBLOCK`).
    pub skipped_active: usize,
    /// Non-fatal errors encountered (e.g. unreadable `cgroup.procs` / fail-closed checks).
    pub errors: usize,
}

/// Exclusive `flock(2)` ownership lease on `/var/tmp/stratabox-cgroup-locks/<cgroup_name>.lock`.
#[derive(Debug)]
pub struct CgroupOwnerLock {
    file: File,
    lock_path: PathBuf,
}

impl CgroupOwnerLock {
    /// Acquire a non-blocking exclusive lease under [`CGROUP_OWNER_LOCK_DIR`] for `cgroup_name`.
    /// Returns `Ok(None)` if another live process already holds the lease.
    pub fn try_acquire(cgroup_name: &str) -> io::Result<Option<Self>> {
        let lock_dir = effective_cgroup_lock_dir();
        Self::try_acquire_in(&lock_dir, cgroup_name)
    }

    /// Acquire a non-blocking exclusive lease under a custom `lock_dir` (testable).
    pub fn try_acquire_in(lock_dir: &Path, cgroup_name: &str) -> io::Result<Option<Self>> {
        if cgroup_name.is_empty()
            || cgroup_name.contains('/')
            || cgroup_name.contains("..")
            || cgroup_name.contains('\0')
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid cgroup lock name '{cgroup_name}'"),
            ));
        }
        fs::create_dir_all(lock_dir)?;
        let lock_path = lock_dir.join(format!("{cgroup_name}.lock"));

        for _ in 0..8 {
            let mut file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&lock_path)?;

            if !try_flock_exclusive(&file)? {
                return Ok(None);
            }

            let fd_meta = file.metadata()?;
            if lock_file_matches_path(&fd_meta, &lock_path) {
                let _ = file.set_len(0);
                let _ = writeln!(file, "pid={}", std::process::id());
                let _ = file.flush();
                return Ok(Some(Self { file, lock_path }));
            }
        }

        Err(io::Error::other(format!(
            "failed stabilizing cgroup owner lock {}",
            lock_path.display()
        )))
    }

    pub fn lock_path(&self) -> &Path {
        &self.lock_path
    }

    /// Unlink the lockfile while still holding the exclusive `flock`, then release the lock.
    pub fn unlock_and_remove(self) {
        let _ = fs::remove_file(&self.lock_path);
    }
}

impl Drop for CgroupOwnerLock {
    fn drop(&mut self) {
        unsafe {
            let _ = libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

/// Scan `/sys/fs/cgroup` for empty orphaned `stratabox-*` cgroup directories and safely remove
/// them via `rmdir`.
pub fn gc_orphan_stratabox_cgroups() -> CgroupCleanupReport {
    gc_orphan_stratabox_cgroups_excluding(&[])
}

/// Same as [`gc_orphan_stratabox_cgroups`], additionally skipping any top-level directory names
/// listed in `skip_names`.
pub fn gc_orphan_stratabox_cgroups_excluding(skip_names: &[String]) -> CgroupCleanupReport {
    let cg_root = Path::new(CGROUP_V2_ROOT);
    if !is_dir_writable(cg_root) {
        return CgroupCleanupReport::default();
    }
    let lock_dir = effective_cgroup_lock_dir();
    gc_orphan_stratabox_cgroups_inner(cg_root, &lock_dir, skip_names, false)
}

/// Testable entry point scanning `cgroup_root` for empty orphaned `stratabox-*` cgroup directories
/// while skipping any directory name present in `skip_names`.
pub fn gc_orphan_stratabox_cgroups_in(
    cgroup_root: &Path,
    skip_names: &[String],
) -> CgroupCleanupReport {
    let allow_synthetic = cgroup_root != Path::new(CGROUP_V2_ROOT) && !is_cgroup2_fs(cgroup_root);
    let lock_dir = effective_cgroup_lock_dir();
    gc_orphan_stratabox_cgroups_inner(cgroup_root, &lock_dir, skip_names, allow_synthetic)
}

/// Testable entry point allowing an explicit `lock_dir` alongside a custom `cgroup_root`.
pub fn gc_orphan_stratabox_cgroups_in_with_locks(
    cgroup_root: &Path,
    lock_dir: &Path,
    skip_names: &[String],
) -> CgroupCleanupReport {
    let allow_synthetic = cgroup_root != Path::new(CGROUP_V2_ROOT) && !is_cgroup2_fs(cgroup_root);
    gc_orphan_stratabox_cgroups_inner(cgroup_root, lock_dir, skip_names, allow_synthetic)
}

/// Non-destructive liveness probe for a `/sys/fs/cgroup/stratabox-*` directory.
pub fn is_stratabox_cgroup_live_in(cgroup_dir: &Path, lock_dir: &Path) -> bool {
    if let Some(name) = cgroup_dir.file_name().and_then(|n| n.to_str()) {
        let lock_path = lock_dir.join(format!("{name}.lock"));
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
    }

    let mut dirs_postorder = Vec::new();
    if collect_cgroup_dirs_postorder(cgroup_dir, &mut dirs_postorder).is_err() {
        return false;
    }
    for dir in &dirs_postorder {
        if let Ok(procs) = read_cgroup_control_file(&dir.join("cgroup.procs")) {
            if !procs.trim().is_empty() {
                return true;
            }
        }
        if let Ok(events) = read_cgroup_control_file(&dir.join("cgroup.events")) {
            if matches!(parse_cgroup_events_populated(&events), Some(n) if n > 0) {
                return true;
            }
        }
    }
    false
}

#[derive(Debug)]
enum CgroupDirStatus {
    EmptyAndUnpopulated,
    Populated,
    Error(String),
}

fn is_cgroup2_fs(path: &Path) -> bool {
    const CGROUP2_SUPER_MAGIC: i64 = 0x6367_7270;
    let Ok(cpath) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statfs(cpath.as_ptr(), &mut st) };
    rc == 0 && (st.f_type as i64) == CGROUP2_SUPER_MAGIC
}

fn read_cgroup_control_file(path: &Path) -> io::Result<String> {
    let mut f = open_existing_lock_file(path)?;
    let mut content = String::new();
    f.read_to_string(&mut content)?;
    Ok(content)
}

fn parse_cgroup_events_populated(content: &str) -> Option<u64> {
    for line in content.lines() {
        let mut parts = line.split_whitespace();
        if parts.next() == Some("populated") {
            return parts.next().and_then(|v| v.parse::<u64>().ok());
        }
    }
    None
}

fn check_cgroup_dir_empty(dir: &Path) -> CgroupDirStatus {
    let procs_path = dir.join("cgroup.procs");
    let procs = match read_cgroup_control_file(&procs_path) {
        Ok(s) => s,
        Err(e) => {
            return CgroupDirStatus::Error(format!("failed reading {}: {e}", procs_path.display()));
        }
    };
    if !procs.trim().is_empty() {
        return CgroupDirStatus::Populated;
    }

    let events_path = dir.join("cgroup.events");
    match read_cgroup_control_file(&events_path) {
        Ok(events) => match parse_cgroup_events_populated(&events) {
            Some(0) => {}
            Some(_) => return CgroupDirStatus::Populated,
            None => {
                return CgroupDirStatus::Error(format!(
                    "{} missing valid 'populated <n>' line",
                    events_path.display()
                ));
            }
        },
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => {
            return CgroupDirStatus::Error(format!(
                "failed reading {}: {e}",
                events_path.display()
            ));
        }
    }

    CgroupDirStatus::EmptyAndUnpopulated
}

fn collect_cgroup_dirs_postorder(root: &Path, out: &mut Vec<PathBuf>) -> io::Result<()> {
    let rd = fs::read_dir(root)?;
    let mut children = Vec::new();
    for item in rd {
        let ent = item?;
        let path = ent.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        if meta.file_type().is_dir() {
            children.push(path);
        }
    }
    children.sort();
    for child in children {
        collect_cgroup_dirs_postorder(&child, out)?;
    }
    out.push(root.to_path_buf());
    Ok(())
}

fn is_synthetic_cgroup_control_file(name: &str) -> bool {
    name.starts_with("cgroup.")
        || name.starts_with("memory.")
        || name.starts_with("cpu.")
        || name.starts_with("cpuset.")
        || name.starts_with("pids.")
        || name.starts_with("io.")
}

fn remove_empty_cgroup_dir(dir: &Path, allow_synthetic: bool) -> io::Result<bool> {
    if allow_synthetic {
        let rd = match fs::read_dir(dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e),
        };
        for item in rd {
            let ent = item?;
            let path = ent.path();
            let meta = fs::symlink_metadata(&path)?;
            let name = ent.file_name();
            if meta.file_type().is_file()
                && is_synthetic_cgroup_control_file(&name.to_string_lossy())
            {
                let _ = fs::remove_file(&path);
            } else {
                return Err(io::Error::new(
                    io::ErrorKind::DirectoryNotEmpty,
                    format!("unexpected non-control entry inside {}", dir.display()),
                ));
            }
        }
    }

    match fs::remove_dir(dir) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

fn gc_orphan_stratabox_cgroups_inner(
    cgroup_root: &Path,
    lock_dir: &Path,
    skip_names: &[String],
    allow_synthetic: bool,
) -> CgroupCleanupReport {
    let mut report = CgroupCleanupReport::default();

    let entries = match fs::read_dir(cgroup_root) {
        Ok(rd) => rd,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return report,
        Err(e) => {
            tracing::warn!(
                cgroup_root = %cgroup_root.display(),
                error = %e,
                "orphan cgroup cleanup: failed reading cgroup root, skipping"
            );
            report.errors += 1;
            return report;
        }
    };

    let prefix_bytes = STRATABOX_CGROUP_PREFIX.as_bytes();

    for entry_res in entries {
        let entry = match entry_res {
            Ok(e) => e,
            Err(e) => {
                tracing::warn!(
                    cgroup_root = %cgroup_root.display(),
                    error = %e,
                    "orphan cgroup cleanup: failed iterating cgroup root entry, skipping"
                );
                report.errors += 1;
                continue;
            }
        };

        let name_os = entry.file_name();
        let name_bytes = name_os.as_bytes();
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
                    "orphan cgroup cleanup: lstat failed, skipping"
                );
                report.errors += 1;
                continue;
            }
        };

        if !dir_meta.file_type().is_dir() {
            continue;
        }

        report.scanned += 1;
        let name_str = name_os.to_string_lossy();
        if skip_names.iter().any(|s| s == name_str.as_ref()) {
            report.skipped_active += 1;
            continue;
        }

        let lock_path = lock_dir.join(format!("{name_str}.lock"));
        let held_lock: Option<(File, PathBuf)> = match open_existing_lock_file(&lock_path) {
            Ok(lock_file) => {
                let lock_meta = match lock_file.metadata() {
                    Ok(m) => m,
                    Err(e) => {
                        tracing::warn!(
                            path = %lock_path.display(),
                            error = %e,
                            "orphan cgroup cleanup: fstat on owner lock failed, skipping"
                        );
                        report.errors += 1;
                        continue;
                    }
                };
                if !lock_meta.file_type().is_file() {
                    tracing::warn!(
                        path = %lock_path.display(),
                        "orphan cgroup cleanup: owner lock is not a regular file, skipping"
                    );
                    report.errors += 1;
                    continue;
                }
                match try_flock_exclusive(&lock_file) {
                    Ok(true) => {
                        if !lock_file_matches_path(&lock_meta, &lock_path) {
                            continue;
                        }
                        Some((lock_file, lock_path))
                    }
                    Ok(false) => {
                        tracing::debug!(
                            path = %candidate.display(),
                            "orphan cgroup cleanup: skipping live cgroup (owner lock held)"
                        );
                        report.skipped_active += 1;
                        continue;
                    }
                    Err(e) => {
                        tracing::warn!(
                            path = %lock_path.display(),
                            error = %e,
                            "orphan cgroup cleanup: flock failed, skipping"
                        );
                        report.errors += 1;
                        continue;
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => {
                tracing::warn!(
                    path = %lock_path.display(),
                    error = %e,
                    "orphan cgroup cleanup: failed opening owner lock, skipping"
                );
                report.errors += 1;
                continue;
            }
        };

        let mut dirs_postorder = Vec::new();
        if let Err(e) = collect_cgroup_dirs_postorder(&candidate, &mut dirs_postorder) {
            tracing::warn!(
                path = %candidate.display(),
                error = %e,
                "orphan cgroup cleanup: failed traversing cgroup subtree, skipping"
            );
            report.errors += 1;
            continue;
        }

        let mut skip_populated = false;
        let mut hit_error = false;
        for dir in &dirs_postorder {
            match check_cgroup_dir_empty(dir) {
                CgroupDirStatus::EmptyAndUnpopulated => {}
                CgroupDirStatus::Populated => {
                    skip_populated = true;
                    break;
                }
                CgroupDirStatus::Error(msg) => {
                    tracing::warn!(
                        path = %dir.display(),
                        error = %msg,
                        "orphan cgroup cleanup: fail-closed check failed, skipping subtree"
                    );
                    hit_error = true;
                    break;
                }
            }
        }
        if skip_populated {
            report.skipped_populated += 1;
            continue;
        }
        if hit_error {
            report.errors += 1;
            continue;
        }

        let mut removed_top = false;
        let mut remove_failed = false;
        for (idx, dir) in dirs_postorder.iter().enumerate() {
            let is_top = idx + 1 == dirs_postorder.len();
            match remove_empty_cgroup_dir(dir, allow_synthetic) {
                Ok(was_removed) => {
                    if is_top && was_removed {
                        removed_top = true;
                    }
                }
                Err(e) => {
                    if matches!(check_cgroup_dir_empty(dir), CgroupDirStatus::Populated) {
                        report.skipped_populated += 1;
                    } else {
                        tracing::warn!(
                            path = %dir.display(),
                            error = %e,
                            "orphan cgroup cleanup: rmdir failed"
                        );
                        report.errors += 1;
                    }
                    remove_failed = true;
                    break;
                }
            }
        }

        if !remove_failed && removed_top {
            tracing::info!(
                path = %candidate.display(),
                "orphan cgroup cleanup: removed empty orphaned stratabox cgroup directory"
            );
            report.removed += 1;
            if let Some((lock_file, lpath)) = held_lock {
                let _ = fs::remove_file(&lpath);
                unsafe {
                    let _ = libc::flock(lock_file.as_raw_fd(), libc::LOCK_UN);
                }
            }
        } else if let Some((lock_file, _)) = held_lock {
            unsafe {
                let _ = libc::flock(lock_file.as_raw_fd(), libc::LOCK_UN);
            }
        }
    }

    report
}
