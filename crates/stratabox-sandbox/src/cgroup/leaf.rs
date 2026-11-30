//! Per-sandbox [`CgroupLeaf`] controls, freeze/reclaim primitives, and RAII [`CgroupLeafGuard`].

use super::CgroupLimits;
use std::ffi::CString;
use std::fs;
use std::io::{self, Write};
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::models::QoSClass;

/// Scoped RAII guard for a freshly created [`CgroupLeaf`] during multi-step sandbox spawn.
pub(crate) struct CgroupLeafGuard {
    leaf: Option<CgroupLeaf>,
    known_pgid: Option<i32>,
}

impl CgroupLeafGuard {
    pub(crate) fn new(leaf: CgroupLeaf) -> Self {
        Self {
            leaf: Some(leaf),
            known_pgid: None,
        }
    }

    pub(crate) fn set_known_pgid(&mut self, pgid: i32) {
        self.known_pgid = Some(pgid);
    }

    pub(crate) fn leaf(&self) -> &CgroupLeaf {
        self.leaf.as_ref().expect("CgroupLeafGuard still armed")
    }

    pub(crate) fn commit(mut self) -> CgroupLeaf {
        self.leaf.take().expect("CgroupLeafGuard committed once")
    }
}

impl Drop for CgroupLeafGuard {
    fn drop(&mut self) {
        if let Some(leaf) = self.leaf.take() {
            let _ = leaf.kill_and_remove(self.known_pgid);
        }
    }
}

/// Handle to a single sandbox's leaf cgroup v2 directory.
#[derive(Debug, Clone)]
pub struct CgroupLeaf {
    path: PathBuf,
}

impl CgroupLeaf {
    pub fn from_path(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn cgroup_id(&self) -> ApiResult<u64> {
        let meta = fs::metadata(&self.path).map_err(|e| {
            ApiError::internal(format!(
                "failed reading cgroup inode metadata for {}: {e}",
                self.path.display()
            ))
        })?;
        Ok(meta.ino())
    }

    pub fn open_dir_fd(&self) -> ApiResult<OwnedFd> {
        let cpath = CString::new(self.path.as_os_str().as_bytes()).map_err(|e| {
            ApiError::invalid_argument(format!(
                "cgroup path {} contains NUL: {e}",
                self.path.display()
            ))
        })?;
        let raw_fd = unsafe {
            libc::open(
                cpath.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if raw_fd < 0 {
            return Err(ApiError::internal(format!(
                "failed opening cgroup leaf directory {}: {}",
                self.path.display(),
                io::Error::last_os_error()
            )));
        }
        Ok(unsafe { OwnedFd::from_raw_fd(raw_fd) })
    }

    pub fn apply_limits(&self, limits: &CgroupLimits) -> ApiResult<()> {
        let mem_bytes = limits.memory_limit_mb.max(16).saturating_mul(1024 * 1024);
        write_cgroup_file(&self.path.join("memory.max"), &mem_bytes.to_string())?;

        let _ = write_cgroup_file(&self.path.join("memory.swap.max"), "0");

        let quota_us = limits.effective_cpu_quota_us();
        write_cgroup_file(&self.path.join("cpu.max"), &format!("{quota_us} 100000"))?;

        let pids_max = limits.pids_max.max(4);
        write_cgroup_file(&self.path.join("pids.max"), &pids_max.to_string())?;

        let idle_val = match limits.qos_class {
            QoSClass::BE => "1",
            QoSClass::LS => "0",
        };
        let _ = write_cgroup_file(&self.path.join("cpu.idle"), idle_val);

        Ok(())
    }

    pub fn attach_pid(&self, pid: u32) -> ApiResult<()> {
        write_cgroup_file(&self.path.join("cgroup.procs"), &pid.to_string())
    }

    pub fn set_pids_max(&self, pids_max: u32) -> ApiResult<()> {
        write_cgroup_file(&self.path.join("pids.max"), &pids_max.max(4).to_string())
    }

    pub fn list_pids(&self) -> io::Result<Vec<u32>> {
        let raw = fs::read_to_string(self.path.join("cgroup.procs"))?;
        let mut pids = Vec::new();
        for line in raw.lines() {
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                if let Ok(p) = trimmed.parse::<u32>() {
                    pids.push(p);
                }
            }
        }
        Ok(pids)
    }

    pub fn memory_current(&self) -> io::Result<u64> {
        read_cgroup_u64(&self.path.join("memory.current"))
    }

    pub fn set_swap_max(&self, value: &str) -> io::Result<()> {
        fs::write(self.path.join("memory.swap.max"), value)
    }

    pub fn set_frozen(&self, freeze: bool) -> ApiResult<()> {
        let val = if freeze { "1" } else { "0" };
        write_cgroup_file(&self.path.join("cgroup.freeze"), val)?;

        let events_path = self.path.join("cgroup.events");
        let expected_line = if freeze { "frozen 1" } else { "frozen 0" };
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if let Ok(events) = fs::read_to_string(&events_path) {
                if events.lines().any(|l| l.trim() == expected_line) {
                    return Ok(());
                }
            }
            thread::sleep(Duration::from_millis(2));
        }
        Ok(())
    }

    pub fn is_frozen(&self) -> bool {
        fs::read_to_string(self.path.join("cgroup.freeze"))
            .map(|s| s.trim() == "1")
            .unwrap_or(false)
    }

    pub fn trigger_memory_reclaim(&self, target_bytes: u64) -> io::Result<()> {
        if target_bytes == 0 {
            return Ok(());
        }
        let mut f = fs::OpenOptions::new()
            .write(true)
            .open(self.path.join("memory.reclaim"))?;
        match f.write_all(target_bytes.to_string().as_bytes()) {
            Ok(()) => Ok(()),
            Err(e) if e.raw_os_error() == Some(libc::EAGAIN) => Ok(()),
            Err(e) => Err(e),
        }
    }

    pub fn kill_and_remove(&self, known_pgid: Option<i32>) -> ApiResult<()> {
        if !self.path.exists() {
            return Ok(());
        }

        let _ = fs::write(self.path.join("cgroup.freeze"), "0");

        if fs::write(self.path.join("cgroup.kill"), "1").is_err() {
            if let Ok(pids) = self.list_pids() {
                for pid in pids {
                    unsafe {
                        libc::kill(pid as i32, libc::SIGKILL);
                    }
                }
            }
        }

        if let Some(pgid) = known_pgid {
            if pgid > 1 {
                unsafe {
                    libc::kill(-pgid, libc::SIGKILL);
                    libc::kill(pgid, libc::SIGKILL);
                }
            }
        }

        if let Some(pid) = known_pgid {
            if pid > 1 {
                let mut status: libc::c_int = 0;
                unsafe {
                    let _ = libc::waitpid(pid, &mut status, libc::WNOHANG);
                }
            }
        }

        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if let Some(pid) = known_pgid {
                if pid > 1 {
                    let mut status: libc::c_int = 0;
                    unsafe {
                        let _ = libc::waitpid(pid, &mut status, libc::WNOHANG);
                    }
                }
            }
            match fs::remove_dir(&self.path) {
                Ok(()) => return Ok(()),
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
                Err(_) => {
                    let _ = fs::write(self.path.join("cgroup.kill"), "1");
                    thread::sleep(Duration::from_millis(5));
                }
            }
        }

        match fs::remove_dir(&self.path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(ApiError::internal(format!(
                "failed removing cgroup dir {}: {e}",
                self.path.display()
            ))),
        }
    }
}

fn write_cgroup_file(path: &Path, val: &str) -> ApiResult<()> {
    fs::write(path, val).map_err(|e| {
        ApiError::internal(format!(
            "failed writing '{}' to {}: {e}",
            val,
            path.display()
        ))
    })
}

fn read_cgroup_u64(path: &Path) -> io::Result<u64> {
    let s = fs::read_to_string(path)?;
    s.trim()
        .parse::<u64>()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}
