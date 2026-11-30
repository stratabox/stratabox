//! RAII chroot lifecycle, command construction, and deterministic reverse-order
//! `umount2(MNT_DETACH)` teardown for one Firecracker `jailer` instance generation.

mod staging;

use super::inspect::collect_mounts_under_from_mountinfo;
use super::{sanitize_jail_id, FirecrackerJailerConfig};
use parking_lot::Mutex;
use std::ffi::CString;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;
use stratabox_proto::error::{ApiError, ApiResult};
use tokio::process::Command;

/// RAII chroot staging and teardown manager for one Firecracker `jailer` instance generation.
pub struct JailedSandboxRoot {
    jail_id: String,
    config: FirecrackerJailerConfig,
    exec_basename: String,
    jail_dir: PathBuf,
    root_dir: PathBuf,
    bind_mounts: Mutex<Vec<PathBuf>>,
    disarmed: AtomicBool,
}

impl JailedSandboxRoot {
    /// Prepare a fresh Jailer directory layout `<chroot_base_dir>/<exec_basename>/<jail_id>/root`.
    pub fn new(
        config: FirecrackerJailerConfig,
        firecracker_bin: &Path,
        jail_id: impl AsRef<str>,
    ) -> ApiResult<Self> {
        let exec_basename = firecracker_bin
            .file_name()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty() && !s.contains('/'))
            .ok_or_else(|| {
                ApiError::invalid_argument(format!(
                    "firecracker binary path '{}' has no valid filename",
                    firecracker_bin.display()
                ))
            })?
            .to_string();

        let sanitized_id = sanitize_jail_id(jail_id.as_ref());
        let exec_dir = config.chroot_base_dir.join(&exec_basename);
        let jail_dir = exec_dir.join(&sanitized_id);
        let root_dir = jail_dir.join("root");

        if jail_dir.exists() {
            unmount_stale_mounts_under(&jail_dir);
            let _ = fs::remove_dir_all(&jail_dir);
        }

        fs::create_dir_all(&root_dir).map_err(|e| {
            ApiError::internal(format!(
                "failed creating jailer root directory {}: {e}",
                root_dir.display()
            ))
        })?;

        ensure_dir_traversable(&config.chroot_base_dir);
        for dir in [&exec_dir, &jail_dir, &root_dir] {
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o755));
        }

        let vsock_host_len = root_dir.join("vsock.sock").as_os_str().len();
        if vsock_host_len >= 104 {
            tracing::warn!(
                path = %root_dir.join("vsock.sock").display(),
                len = vsock_host_len,
                "jailer host vsock.sock path approaches 108-byte sun_path limit; consider a shorter chroot_base_dir"
            );
        }

        Ok(Self {
            jail_id: sanitized_id,
            config,
            exec_basename,
            jail_dir,
            root_dir,
            bind_mounts: Mutex::new(Vec::new()),
            disarmed: AtomicBool::new(false),
        })
    }

    /// Re-adopt an already-staged Jailer directory without deleting or unmounting its contents.
    pub fn reattach_existing(
        config: FirecrackerJailerConfig,
        firecracker_bin: &Path,
        jail_id: impl AsRef<str>,
    ) -> Option<Self> {
        let exec_basename = firecracker_bin
            .file_name()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty() && !s.contains('/'))?
            .to_string();
        let sanitized_id = sanitize_jail_id(jail_id.as_ref());
        let jail_dir = config
            .chroot_base_dir
            .join(&exec_basename)
            .join(&sanitized_id);
        let root_dir = jail_dir.join("root");
        if !root_dir.is_dir() {
            return None;
        }
        Some(Self {
            jail_id: sanitized_id,
            config,
            exec_basename,
            jail_dir,
            root_dir,
            bind_mounts: Mutex::new(Vec::new()),
            disarmed: AtomicBool::new(false),
        })
    }

    /// Prevent `Drop` from unmounting or removing `<jail_dir>` during a hot upgrade.
    pub fn disarm(&self) {
        self.disarmed.store(true, Ordering::Release);
    }

    /// Convenience constructor generating a fresh per-generation `jail_id` (`<uid>-g<gen>`).
    pub fn for_generation(
        config: FirecrackerJailerConfig,
        firecracker_bin: &Path,
        sandbox_uid: &str,
        generation: u64,
    ) -> ApiResult<Self> {
        let id = super::generation_jail_id(sandbox_uid, generation);
        Self::new(config, firecracker_bin, id)
    }

    pub fn jail_id(&self) -> &str {
        &self.jail_id
    }

    pub fn exec_basename(&self) -> &str {
        &self.exec_basename
    }

    pub fn jail_dir(&self) -> &Path {
        &self.jail_dir
    }

    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    pub fn config(&self) -> &FirecrackerJailerConfig {
        &self.config
    }

    pub fn pid_file_path(&self) -> PathBuf {
        self.root_dir.join("firecracker.pid")
    }

    pub fn bind_mount_count(&self) -> usize {
        self.bind_mounts.lock().len()
    }

    pub fn bind_mounts(&self) -> Vec<PathBuf> {
        self.bind_mounts.lock().clone()
    }

    /// Translate a jail-relative path into its host path `<root_dir>/<rel>`, rejecting traversal.
    pub fn host_path_for(&self, jail_rel: impl AsRef<Path>) -> ApiResult<PathBuf> {
        let clean = normalize_jail_rel_path(jail_rel.as_ref())?;
        Ok(self.root_dir.join(clean))
    }

    /// Translate a jail-relative path into canonical jail-internal `/<rel>`.
    pub fn jail_path_for(&self, jail_rel: impl AsRef<Path>) -> ApiResult<PathBuf> {
        let clean = normalize_jail_rel_path(jail_rel.as_ref())?;
        Ok(PathBuf::from("/").join(clean))
    }

    /// Build the CLI argument vector passed to `jailer` (rejecting `--no-seccomp`).
    pub fn jailer_args(
        &self,
        firecracker_bin: &Path,
        extra_fc_args: &[String],
    ) -> ApiResult<Vec<String>> {
        if extra_fc_args.iter().any(|arg| {
            let trimmed = arg.trim();
            trimmed == "--no-seccomp" || trimmed.starts_with("--no-seccomp=")
        }) {
            return Err(ApiError::invalid_argument(
                "refusing to disable seccomp (--no-seccomp) inside jailed Firecracker",
            ));
        }

        let exec_str = firecracker_bin.to_string_lossy().into_owned();
        let chroot_str = self.config.chroot_base_dir.to_string_lossy().into_owned();

        let mut args = vec![
            "--id".to_string(),
            self.jail_id.clone(),
            "--exec-file".to_string(),
            exec_str,
            "--uid".to_string(),
            self.config.uid.to_string(),
            "--gid".to_string(),
            self.config.gid.to_string(),
            "--chroot-base-dir".to_string(),
            chroot_str,
            "--cgroup-version".to_string(),
            self.config.cgroup_version.to_string(),
            "--resource-limit".to_string(),
            format!("no-file={}", self.config.resource_limit_nofile.max(64)),
        ];

        if let Some(fsize) = self.config.resource_limit_fsize {
            args.push("--resource-limit".to_string());
            args.push(format!("fsize={fsize}"));
        }
        if self.config.new_pid_ns {
            args.push("--new-pid-ns".to_string());
        }
        if !extra_fc_args.is_empty() {
            args.push("--".to_string());
            args.extend(extra_fc_args.iter().cloned());
        }

        Ok(args)
    }

    /// Construct a [`tokio::process::Command`] invoking Firecracker `jailer`.
    pub fn build_jailer_command(
        &self,
        firecracker_bin: &Path,
        extra_fc_args: &[String],
    ) -> ApiResult<Command> {
        let args = self.jailer_args(firecracker_bin, extra_fc_args)?;
        let mut cmd = Command::new(&self.config.jailer_bin);
        cmd.args(args);
        Ok(cmd)
    }

    /// Resolve the live host PID of the jailed `firecracker` process.
    ///
    /// When `new_pid_ns == true`, `jailer` forks into a new PID namespace and writes
    /// `<root>/firecracker.pid` asynchronously right before exiting; poll briefly (`<= 50 ms`)
    /// so cgroup/QoS attachment never races `firecracker.pid` creation.
    pub fn resolve_jailed_pid(&self, spawned_pid: u32) -> u32 {
        if !self.config.new_pid_ns {
            return spawned_pid;
        }
        let pid_file = self.pid_file_path();
        for attempt in 0..25 {
            if let Some(pid) = fs::read_to_string(&pid_file)
                .ok()
                .and_then(|s| s.trim().parse::<u32>().ok())
                .filter(|&pid| pid > 0)
            {
                return pid;
            }
            if attempt < 24 {
                thread::sleep(Duration::from_millis(2));
            }
        }
        spawned_pid
    }

    /// Unmount every recorded cross-FS bind mount in reverse order (`umount2(MNT_DETACH)`)
    /// and remove `<chroot_base_dir>/<exec_basename>/<jail_id>`. Safe to call multiple times.
    pub fn cleanup(&self) {
        let mounts: Vec<PathBuf> = std::mem::take(&mut *self.bind_mounts.lock());
        for target in mounts.into_iter().rev() {
            let _ = umount_detach(&target);
        }
        if self.jail_dir.exists() {
            unmount_stale_mounts_under(&self.jail_dir);
            let _ = fs::remove_dir_all(&self.jail_dir);
        }
    }
}

impl Drop for JailedSandboxRoot {
    fn drop(&mut self) {
        if !self.disarmed.load(Ordering::Acquire) {
            self.cleanup();
        }
    }
}

pub(crate) fn normalize_jail_rel_path(path: &Path) -> ApiResult<PathBuf> {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(part) => {
                if part.as_bytes().contains(&0) {
                    return Err(ApiError::invalid_argument(format!(
                        "jail relative path '{}' contains NUL byte",
                        path.display()
                    )));
                }
                out.push(part);
            }
            Component::ParentDir | Component::Prefix(_) => {
                return Err(ApiError::invalid_argument(format!(
                    "jail relative path '{}' must not contain '..' or path prefixes",
                    path.display()
                )));
            }
        }
    }
    if out.as_os_str().is_empty() {
        return Err(ApiError::invalid_argument(
            "jail relative path must not be empty",
        ));
    }
    Ok(out)
}

fn umount_detach(target: &Path) -> io::Result<()> {
    let Ok(cpath) = CString::new(target.as_os_str().as_bytes()) else {
        return Ok(());
    };
    let rc = unsafe { libc::umount2(cpath.as_ptr(), libc::MNT_DETACH) };
    if rc != 0 {
        let err = io::Error::last_os_error();
        if matches!(err.raw_os_error(), Some(libc::EINVAL | libc::ENOENT)) {
            return Ok(());
        }
        return Err(err);
    }
    Ok(())
}

fn ensure_dir_traversable(dir: &Path) {
    if let Ok(meta) = fs::metadata(dir) {
        let mode = meta.mode() & 0o7777;
        if (mode & 0o005) != 0o005 {
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(mode | 0o055));
        }
    }
}

fn unmount_stale_mounts_under(jail_dir: &Path) {
    let Ok(mountinfo) = fs::read_to_string("/proc/self/mountinfo") else {
        return;
    };
    let mut prefixes = vec![jail_dir.to_path_buf()];
    if let Ok(canon) = fs::canonicalize(jail_dir) {
        if canon != jail_dir {
            prefixes.push(canon);
        }
    }
    for target in collect_mounts_under_from_mountinfo(&mountinfo, &prefixes) {
        let _ = umount_detach(&target);
    }
}
