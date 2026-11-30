//! Atomic `flock(2)` directory ownership lock (`<dir>/.owner.lock`) shared by
//! Firecracker workdirs (`/tmp/stratabox-fc-<uid>`) and `FnCallPool` (`/tmp/stratabox-fncall-pool-<uid>`).
//!
//! Matches the ownership lock protocol in `stratabox_storage::orphan_gc`: while the owner handle
//! is alive, concurrent startup GC and `stratabox doctor` observe `EWOULDBLOCK` and treat the
//! directory as active. On `SIGKILL`, the kernel closes the `O_CLOEXEC` descriptor immediately,
//! releasing the `flock` lease so subsequent startup GC safely reclaims leftover directories.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write as _};
use std::os::fd::AsRawFd;
#[cfg(test)]
use std::os::fd::RawFd;
use std::path::Path;
use stratabox_proto::error::{ApiError, ApiResult};

pub(crate) const OWNER_LOCK_FILE: &str = ".owner.lock";
pub(crate) const OWNER_LOCK_TMP_FILE: &str = ".owner.lock.tmp";

/// RAII exclusive `flock(2)` lease on `<dir>/.owner.lock`.
#[derive(Debug)]
pub(crate) struct DirOwnerLock(File);

impl DirOwnerLock {
    pub(crate) fn acquire_in(dir: &Path, owner_kind: &str) -> ApiResult<Self> {
        let tmp_path = dir.join(OWNER_LOCK_TMP_FILE);
        let final_path = dir.join(OWNER_LOCK_FILE);

        // `OpenOptions` sets `O_CLOEXEC` automatically on Unix so spawned hypervisor / container
        // child processes never inherit the owner lock file descriptor.
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|e| {
                ApiError::internal(format!(
                    "failed creating {owner_kind} owner lock {}: {e}",
                    tmp_path.display()
                ))
            })?;

        let fd = file.as_raw_fd();
        loop {
            let rc = unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) };
            if rc == 0 {
                break;
            }
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            let _ = fs::remove_file(&tmp_path);
            return Err(ApiError::internal(format!(
                "flock(LOCK_EX | LOCK_NB) failed on {}: {err}",
                tmp_path.display()
            )));
        }

        let _ = writeln!(file, "pid={}", std::process::id());
        let _ = file.flush();

        if let Err(e) = fs::rename(&tmp_path, &final_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(ApiError::internal(format!(
                "failed publishing {owner_kind} owner lock {} -> {}: {e}",
                tmp_path.display(),
                final_path.display()
            )));
        }

        Ok(Self(file))
    }

    #[cfg(test)]
    pub(crate) fn raw_fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }
}

impl Drop for DirOwnerLock {
    fn drop(&mut self) {
        unsafe {
            let _ = libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn dir_owner_lock_publishes_atomically_sets_cloexec_and_releases_on_drop() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join("stratabox-owner-lock-test");
        fs::create_dir_all(&dir).unwrap();

        let lock = DirOwnerLock::acquire_in(&dir, "test").expect("acquire dir owner lock");
        let final_path = dir.join(OWNER_LOCK_FILE);
        let tmp_path = dir.join(OWNER_LOCK_TMP_FILE);
        assert!(final_path.is_file());
        assert!(!tmp_path.exists());

        let fd_flags = unsafe { libc::fcntl(lock.raw_fd(), libc::F_GETFD) };
        assert_ne!(fd_flags, -1);
        assert_ne!(fd_flags & libc::FD_CLOEXEC, 0, "FD_CLOEXEC must be set");

        let probe = File::open(&final_path).unwrap();
        let rc = unsafe { libc::flock(probe.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        assert_eq!(rc, -1);
        let errno = io::Error::last_os_error().raw_os_error();
        assert!(errno == Some(libc::EWOULDBLOCK) || errno == Some(libc::EAGAIN));

        drop(lock);
        let rc_after = unsafe { libc::flock(probe.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        assert_eq!(rc_after, 0);
        unsafe {
            let _ = libc::flock(probe.as_raw_fd(), libc::LOCK_UN);
        }
    }
}
