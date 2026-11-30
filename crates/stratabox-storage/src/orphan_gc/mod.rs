//! Ownership locking (`flock(2)`) and startup orphan garbage collection for temporary
//! `/var/tmp/stratabox-storage-ext4-<uuid>` fallback directories, warm worker pools,
//! Firecracker workdirs, and empty `stratabox-*` cgroups.
//!
//! Liveness relies on open-file-description locks (`flock`) rather than PID files, avoiding PID
//! reuse races and cross-PID-namespace mismatches while releasing automatically on `SIGKILL`.

pub(crate) mod cgroup_gc;
pub(crate) mod dir_gc;
pub(crate) mod mountinfo;
#[cfg(test)]
mod tests;

use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::time::Duration;

pub use cgroup_gc::{
    gc_orphan_stratabox_cgroups, gc_orphan_stratabox_cgroups_excluding,
    gc_orphan_stratabox_cgroups_in, gc_orphan_stratabox_cgroups_in_with_locks,
    is_stratabox_cgroup_live_in, CgroupCleanupReport, CgroupOwnerLock,
};
pub(crate) use dir_gc::create_and_lock_fallback_ext4_dir;
pub use dir_gc::{
    gc_orphan_fallback_ext4_dirs, gc_orphan_fallback_ext4_dirs_in, gc_orphan_fc_dirs,
    gc_orphan_fc_dirs_in, gc_orphan_fncall_pool_dirs, gc_orphan_fncall_pool_dirs_in,
    is_locked_orphan_dir_live, OrphanCleanupReport,
};
#[cfg(test)]
pub(crate) use mountinfo::mountinfo_has_active_mount_under;

/// Default base directory for `tmpfs`-fallback ext4 storage roots.
pub const FALLBACK_EXT4_BASE_DIR: &str = "/var/tmp";

/// Filename prefix for temporary fallback ext4 roots created by `LinuxStorageProvider`.
pub const FALLBACK_EXT4_DIR_PREFIX: &str = "stratabox-storage-ext4-";

/// Default base directory for `FnCallPool` temporary worker roots.
pub const FNCALL_POOL_BASE_DIR: &str = "/tmp";

/// Filename prefix for temporary worker pool roots created by `FnCallPool`.
pub const FNCALL_POOL_DIR_PREFIX: &str = "stratabox-fncall-pool-";

/// Default base directory for non-jailer Firecracker MicroVM socket/workdir roots.
pub const FC_WORKDIR_BASE_DIR: &str = "/tmp";

/// Filename prefix for temporary non-jailer Firecracker workdirs (`/tmp/stratabox-fc-<uid>`).
pub const FC_WORKDIR_DIR_PREFIX: &str = "stratabox-fc-";

/// Ownership lock file held exclusively via `flock(2)` inside each fallback ext4, FnCall pool, or
/// non-jailer Firecracker workdir root.
pub const FALLBACK_OWNER_LOCK_FILE: &str = ".owner.lock";

/// Default Linux cgroup v2 unified hierarchy root.
pub const CGROUP_V2_ROOT: &str = "/sys/fs/cgroup";

/// Prefix for per-instance StrataBox parent cgroup slices (e.g. `stratabox-edge-01-<uid>`).
pub const STRATABOX_CGROUP_PREFIX: &str = "stratabox-";

/// Directory storing `flock(2)` owner lockfiles for live `/sys/fs/cgroup/stratabox-*` slices.
pub const CGROUP_OWNER_LOCK_DIR: &str = "/var/tmp/stratabox-cgroup-locks";

/// Temporary staging filename used to acquire `flock(2)` before publishing `.owner.lock`.
pub(crate) const FALLBACK_OWNER_LOCK_TMP_FILE: &str = ".owner.lock.tmp";

/// Default mtime grace period before removing legacy fallback directories that lack `.owner.lock`.
pub const DEFAULT_LEGACY_ORPHAN_GRACE_PERIOD: Duration = Duration::from_secs(300);

/// RAII handle holding an exclusive `flock(2)` on `<ext4_root>/.owner.lock`.
pub(crate) struct FallbackOwnerLock(pub(crate) File);

impl FallbackOwnerLock {
    #[cfg(test)]
    pub(crate) fn as_raw_fd(&self) -> std::os::unix::io::RawFd {
        self.0.as_raw_fd()
    }
}

impl Drop for FallbackOwnerLock {
    fn drop(&mut self) {
        unsafe {
            let _ = libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

/// Attempt a non-blocking exclusive `flock(2)` (`LOCK_EX | LOCK_NB`) on `file`.
pub(crate) fn try_flock_exclusive(file: &File) -> io::Result<bool> {
    let fd = file.as_raw_fd();
    loop {
        let rc = unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            return Ok(true);
        }
        let err = io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::EINTR) => continue,
            Some(code) if code == libc::EWOULDBLOCK || code == libc::EAGAIN => return Ok(false),
            _ => return Err(err),
        }
    }
}

/// Attempt a non-blocking shared `flock(2)` (`LOCK_SH | LOCK_NB`) on `file`.
pub(crate) fn try_flock_shared(file: &File) -> io::Result<bool> {
    let fd = file.as_raw_fd();
    loop {
        let rc = unsafe { libc::flock(fd, libc::LOCK_SH | libc::LOCK_NB) };
        if rc == 0 {
            return Ok(true);
        }
        let err = io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::EINTR) => continue,
            Some(code) if code == libc::EWOULDBLOCK || code == libc::EAGAIN => return Ok(false),
            _ => return Err(err),
        }
    }
}

/// Open an existing `.owner.lock` without creating it, without following symlinks, and without
/// blocking on FIFOs.
pub(crate) fn open_existing_lock_file(lock_path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(lock_path)
}

pub(crate) fn lock_file_matches_path(lock_meta: &fs::Metadata, lock_path: &Path) -> bool {
    let Ok(path_meta) = fs::symlink_metadata(lock_path) else {
        return false;
    };
    path_meta.file_type().is_file()
        && lock_meta.dev() == path_meta.dev()
        && lock_meta.ino() == path_meta.ino()
}
