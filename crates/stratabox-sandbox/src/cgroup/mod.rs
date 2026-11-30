//! Cgroups v2 parent slice hierarchy management, `flock(2)` owner locks, and resource limit configs.

mod leaf;

pub use self::leaf::CgroupLeaf;
pub(crate) use self::leaf::CgroupLeafGuard;

use parking_lot::Mutex;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::models::QoSClass;

/// Default parent cgroup v2 directory for StrataBox sandboxes.
pub const DEFAULT_CGROUP_PARENT: &str = "/sys/fs/cgroup/stratabox";

/// Directory storing `flock(2)` owner lockfiles for live `/sys/fs/cgroup/stratabox-*` parent slices.
pub const CGROUP_OWNER_LOCK_DIR: &str = "/var/tmp/stratabox-cgroup-locks";

/// Default fork-bomb containment PID limit per container sandbox.
pub const DEFAULT_PIDS_MAX: u32 = 512;

/// Resource limits applied to a sandbox's leaf cgroup v2 directory.
#[derive(Debug, Clone)]
pub struct CgroupLimits {
    pub memory_limit_mb: u64,
    pub cpu_cores_limit: u32,
    pub cpu_millicores: Option<u32>,
    pub pids_max: u32,
    pub qos_class: QoSClass,
}

impl CgroupLimits {
    /// Compute cgroup v2 `cpu.max` quota in microseconds for a `100000` us (100 ms) period.
    pub fn effective_cpu_quota_us(&self) -> u64 {
        if let Some(m) = self.cpu_millicores.filter(|&m| m > 0) {
            u64::from(m).saturating_mul(100).max(1_000)
        } else {
            u64::from(self.cpu_cores_limit.max(1)).saturating_mul(100_000)
        }
    }
}

/// Exclusive `flock(2)` lease held on `/var/tmp/stratabox-cgroup-locks/<name>.lock` while a
/// `CgroupManager` owns a `/sys/fs/cgroup/stratabox-*` parent slice.
#[derive(Debug)]
struct CgroupParentLock {
    file: File,
    lock_path: PathBuf,
}

impl CgroupParentLock {
    fn try_acquire_for_parent(parent_dir: &Path) -> Option<Self> {
        let root = parent_dir.parent()?;
        if root != Path::new("/sys/fs/cgroup") {
            return None;
        }
        let name = parent_dir.file_name()?.to_str()?;
        if !name.starts_with("stratabox-") || name.len() <= "stratabox-".len() {
            return None;
        }
        if name.contains('/') || name.contains("..") || name.contains('\0') {
            return None;
        }
        let lock_dir = Path::new(CGROUP_OWNER_LOCK_DIR);
        fs::create_dir_all(lock_dir).ok()?;
        let lock_path = lock_dir.join(format!("{name}.lock"));

        for _ in 0..8 {
            let mut file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&lock_path)
                .ok()?;

            let locked = loop {
                let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
                if rc == 0 {
                    break true;
                }
                let err = io::Error::last_os_error();
                match err.raw_os_error() {
                    Some(libc::EINTR) => continue,
                    Some(code) if code == libc::EWOULDBLOCK || code == libc::EAGAIN => break false,
                    _ => return None,
                }
            };
            if !locked {
                return None;
            }

            let Ok(fd_meta) = file.metadata() else {
                return None;
            };
            let Ok(path_meta) = fs::symlink_metadata(&lock_path) else {
                continue;
            };
            if path_meta.file_type().is_file()
                && fd_meta.dev() == path_meta.dev()
                && fd_meta.ino() == path_meta.ino()
            {
                let _ = file.set_len(0);
                let _ = writeln!(file, "pid={}", std::process::id());
                let _ = file.flush();
                return Some(Self { file, lock_path });
            }
        }
        None
    }

    fn unlink_file(&self) {
        let _ = fs::remove_file(&self.lock_path);
    }
}

impl Drop for CgroupParentLock {
    fn drop(&mut self) {
        unsafe {
            let _ = libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

#[derive(Debug)]
struct CgroupManagerInner {
    parent_dir: PathBuf,
    owner_lock: Mutex<Option<CgroupParentLock>>,
}

impl CgroupManagerInner {
    fn is_per_instance_stratabox_slice(&self) -> bool {
        self.parent_dir
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|n| n.starts_with("stratabox-") && n.len() > "stratabox-".len())
    }

    fn cleanup_parent_if_empty(&self) -> bool {
        if self.parent_dir == Path::new("/sys/fs/cgroup") || self.parent_dir == Path::new("/") {
            return false;
        }
        let has_child_dirs = fs::read_dir(&self.parent_dir)
            .ok()
            .is_some_and(|rd| rd.flatten().any(|e| e.path().is_dir()));
        if !has_child_dirs && self.is_per_instance_stratabox_slice() {
            crate::network::detach_global_ebpf_for_parent(&self.parent_dir);
        }
        let removed = match fs::remove_dir(&self.parent_dir) {
            Ok(()) => true,
            Err(e) if e.kind() == io::ErrorKind::NotFound => true,
            Err(_) => false,
        };
        if removed {
            crate::network::detach_global_ebpf_for_parent(&self.parent_dir);
            if let Some(lock) = self.owner_lock.lock().take() {
                lock.unlink_file();
            }
        }
        removed
    }
}

impl Drop for CgroupManagerInner {
    fn drop(&mut self) {
        if self.is_per_instance_stratabox_slice() {
            let _ = self.cleanup_parent_if_empty();
        }
    }
}

/// Manages the parent cgroup v2 slice (e.g. `/sys/fs/cgroup/stratabox`).
#[derive(Debug, Clone)]
pub struct CgroupManager {
    inner: Arc<CgroupManagerInner>,
}

impl CgroupManager {
    pub fn new(parent_dir: impl Into<PathBuf>) -> ApiResult<Self> {
        let parent_dir = parent_dir.into();
        let owner_lock = CgroupParentLock::try_acquire_for_parent(&parent_dir);

        if let Err(e) = fs::create_dir_all(&parent_dir) {
            if let Some(lock) = owner_lock {
                lock.unlink_file();
            }
            return Err(ApiError::internal(format!(
                "failed creating parent cgroup {}: {e}",
                parent_dir.display()
            )));
        }

        if let Err(e) = Self::enable_subtree_controllers(&parent_dir) {
            if let Some(lock) = owner_lock {
                if fs::remove_dir(&parent_dir).is_ok() {
                    lock.unlink_file();
                }
            }
            return Err(e);
        }

        Ok(Self {
            inner: Arc::new(CgroupManagerInner {
                parent_dir,
                owner_lock: Mutex::new(owner_lock),
            }),
        })
    }

    pub fn parent_dir(&self) -> &Path {
        &self.inner.parent_dir
    }

    #[cfg(test)]
    pub(crate) fn new_noop_for_test(parent_dir: PathBuf) -> Self {
        Self {
            inner: Arc::new(CgroupManagerInner {
                parent_dir,
                owner_lock: Mutex::new(None),
            }),
        }
    }

    pub fn cleanup_parent_if_empty(&self) -> bool {
        self.inner.cleanup_parent_if_empty()
    }

    fn enable_subtree_controllers(dir: &Path) -> ApiResult<()> {
        let controllers_path = dir.join("cgroup.controllers");
        let subtree_path = dir.join("cgroup.subtree_control");
        let available = fs::read_to_string(&controllers_path).map_err(|e| {
            ApiError::internal(format!(
                "failed reading {}: {e}",
                controllers_path.display()
            ))
        })?;

        let wanted = ["cpu", "cpuset", "memory", "pids", "io"];
        let mut tokens = Vec::new();
        for ctrl in wanted {
            if available.split_whitespace().any(|c| c == ctrl) {
                tokens.push(format!("+{ctrl}"));
            }
        }

        if !tokens.is_empty() {
            let payload = tokens.join(" ");
            if fs::write(&subtree_path, &payload).is_err() {
                for tok in &tokens {
                    let _ = fs::write(&subtree_path, tok);
                }
            }
        }
        Ok(())
    }

    pub fn create_leaf(&self, leaf_name: &str, limits: &CgroupLimits) -> ApiResult<CgroupLeaf> {
        if !self.inner.parent_dir.exists() {
            fs::create_dir_all(&self.inner.parent_dir).map_err(|e| {
                ApiError::internal(format!(
                    "failed recreating parent cgroup {}: {e}",
                    self.inner.parent_dir.display()
                ))
            })?;
        }
        Self::enable_subtree_controllers(&self.inner.parent_dir)?;
        let leaf_path = self.inner.parent_dir.join(leaf_name);
        fs::create_dir_all(&leaf_path).map_err(|e| {
            ApiError::internal(format!(
                "failed creating leaf cgroup {}: {e}",
                leaf_path.display()
            ))
        })?;

        let leaf = CgroupLeaf::from_path(leaf_path);
        if let Err(e) = leaf.apply_limits(limits) {
            let _ = fs::remove_dir(leaf.path());
            return Err(e);
        }
        Ok(leaf)
    }
}
