//! Shared `/proc`, filesystem, `CString`, `pipe2(O_CLOEXEC)`, and temporary-file RAII helpers.

use std::ffi::CString;
use std::fs::{self, OpenOptions};
use std::io;
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use stratabox_proto::error::{ApiError, ApiResult};
use uuid::Uuid;

/// Read resident set size (`RSS`) in bytes of `pid` from `/proc/<pid>/statm`.
pub(crate) fn read_proc_rss_bytes(pid: u32) -> u64 {
    let Ok(statm) = fs::read_to_string(format!("/proc/{pid}/statm")) else {
        return 0;
    };
    let rss_pages = statm
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(4096) as u64;
    rss_pages.saturating_mul(page_size)
}

/// Check whether `pid` is alive and not a zombie (`Z`/`X`), reaping direct zombie children via `WNOHANG`.
pub fn process_is_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let stat_path = format!("/proc/{pid}/stat");
    let Ok(stat) = fs::read_to_string(stat_path) else {
        return false;
    };
    if let Some(rparen) = stat.rfind(')') {
        let after = stat[rparen + 1..].trim_start();
        if after.starts_with('Z') || after.starts_with('X') {
            let mut status: libc::c_int = 0;
            unsafe {
                let _ = libc::waitpid(pid as libc::pid_t, &mut status, libc::WNOHANG);
            }
            return false;
        }
    }
    unsafe { libc::kill(pid as libc::pid_t, 0) == 0 }
}

/// Convert a filesystem [`Path`] into a NUL-checked [`CString`].
pub(crate) fn cstr_path(p: &Path) -> ApiResult<CString> {
    CString::new(p.as_os_str().as_bytes()).map_err(|e| {
        ApiError::invalid_argument(format!("path '{}' contains NUL byte: {e}", p.display()))
    })
}

/// Convert a static/known-NUL-free literal into a [`CString`].
pub(crate) fn cstr_lit(s: &str) -> CString {
    CString::new(s).expect("static literal without NUL")
}

/// `chown(path, uid, gid)` returning [`ApiResult`].
pub(crate) fn chown_path(path: &Path, uid: u32, gid: u32) -> ApiResult<()> {
    let cpath = cstr_path(path)?;
    let rc = unsafe { libc::chown(cpath.as_ptr(), uid, gid) };
    if rc != 0 {
        return Err(ApiError::internal(format!(
            "chown({}, {uid}:{gid}) failed: {}",
            path.display(),
            io::Error::last_os_error()
        )));
    }
    Ok(())
}

/// Create an `O_CLOEXEC` pipe pair wrapped in [`OwnedFd`].
pub(crate) fn create_pipe_cloexec() -> ApiResult<(OwnedFd, OwnedFd)> {
    let mut fds = [0 as libc::c_int; 2];
    let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
    if rc != 0 {
        return Err(ApiError::internal(format!(
            "pipe2(O_CLOEXEC) failed: {}",
            io::Error::last_os_error()
        )));
    }
    unsafe { Ok((OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1]))) }
}

/// Construct a unique temporary sibling path next to `target` for atomic write+rename commits.
pub(crate) fn sibling_temp_path(target: &Path, tag: &str) -> PathBuf {
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    let fname = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    parent.join(format!(".{fname}.{tag}.{}.tmp", Uuid::new_v4().simple()))
}

/// Return `/var/tmp` when writable+traversable by the current process, falling back cleanly to
/// `std::env::temp_dir()` when `/var/tmp` is mounted read-only (`EROFS`) in restricted sandboxes.
pub(crate) fn writable_persistent_temp_root() -> PathBuf {
    let ok = unsafe { libc::access(c"/var/tmp".as_ptr(), libc::W_OK | libc::X_OK) == 0 };
    if ok {
        PathBuf::from("/var/tmp")
    } else {
        std::env::temp_dir()
    }
}

/// RAII temporary file created in `std::env::temp_dir()` with `O_CREAT | O_EXCL | 0o600`
/// and automatically unlinked on [`Drop`].
pub(crate) struct TempFileGuard {
    path: PathBuf,
}

impl TempFileGuard {
    pub(crate) fn create(prefix: &str) -> io::Result<Self> {
        let base = std::env::temp_dir();
        for _ in 0..8 {
            let cand = base.join(format!(".stratabox-{prefix}-{}.tmp", Uuid::new_v4().simple()));
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&cand)
            {
                Ok(_f) => return Ok(Self { path: cand }),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "exhausted temporary file creation retries",
        ))
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}
