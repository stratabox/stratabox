//! Zero-copy hardlink and cross-filesystem bind-mount staging into [`JailedSandboxRoot`].

use super::{normalize_jail_rel_path, umount_detach, JailedSandboxRoot};
use crate::common::proc_fs::{chown_path, cstr_path};
use crate::jailer::{StagedFile, StagedSnapshotPaths, StagingMethod};
use std::ffi::CString;
use std::fs;
use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use stratabox_proto::error::{ApiError, ApiResult};

/// Maximum file size eligible for copy fallback when both hardlink and bind-mount fail.
const SMALL_FILE_COPY_FALLBACK_MAX_BYTES: u64 = 16 * 1024 * 1024;

impl JailedSandboxRoot {
    /// Write a small read-only file (`fc-config.json`) directly into `<root>/<rel>` with `0o444`.
    pub fn write_readonly_file(
        &self,
        jail_rel_path: impl AsRef<Path>,
        contents: &[u8],
    ) -> ApiResult<StagedFile> {
        let host_dst = self.host_path_for(&jail_rel_path)?;
        let jail_path = self.jail_path_for(&jail_rel_path)?;
        self.ensure_parent_dirs_traversable(&host_dst)?;
        self.clear_existing_target(&host_dst);

        fs::write(&host_dst, contents).map_err(|e| {
            ApiError::internal(format!(
                "failed writing jail file {}: {e}",
                host_dst.display()
            ))
        })?;
        fs::set_permissions(&host_dst, fs::Permissions::from_mode(0o444)).map_err(|e| {
            ApiError::internal(format!(
                "failed setting 0444 permissions on {}: {e}",
                host_dst.display()
            ))
        })?;

        Ok(StagedFile {
            host_path: host_dst,
            jail_path,
            method: StagingMethod::Copy,
        })
    }

    /// Stage a read-only host file (`vmlinux`, `initrd`, or shared EROFS `pmem` layer) into
    /// `<root>/<jail_rel_path>` via zero-copy hardlink or read-only bind mount.
    pub fn stage_readonly_file(
        &self,
        host_src: &Path,
        jail_rel_path: impl AsRef<Path>,
    ) -> ApiResult<StagedFile> {
        let canonical_src = fs::canonicalize(host_src).map_err(|e| {
            ApiError::internal(format!(
                "failed resolving readonly host file {}: {e}",
                host_src.display()
            ))
        })?;
        let meta = fs::metadata(&canonical_src).map_err(|e| {
            ApiError::internal(format!(
                "failed stating readonly host file {}: {e}",
                canonical_src.display()
            ))
        })?;
        if meta.is_dir() {
            return Err(ApiError::invalid_argument(format!(
                "cannot stage directory {} as readonly file",
                canonical_src.display()
            )));
        }

        let mode = meta.mode() & 0o7777;
        let readable_by_jail = (mode & 0o004) != 0
            || (meta.uid() == self.config.uid && (mode & 0o400) != 0)
            || (meta.gid() == self.config.gid && (mode & 0o040) != 0);
        if !readable_by_jail {
            let new_mode = mode | 0o444;
            fs::set_permissions(&canonical_src, fs::Permissions::from_mode(new_mode)).map_err(
                |e| {
                    ApiError::internal(format!(
                        "readonly file {} (mode {:o}) is not readable by jail uid:gid {}:{} and chmod failed: {e}",
                        canonical_src.display(),
                        mode,
                        self.config.uid,
                        self.config.gid
                    ))
                },
            )?;
        }

        let host_dst = self.host_path_for(&jail_rel_path)?;
        let jail_path = self.jail_path_for(&jail_rel_path)?;
        self.ensure_parent_dirs_traversable(&host_dst)?;
        self.clear_existing_target(&host_dst);

        match fs::hard_link(&canonical_src, &host_dst) {
            Ok(()) => Ok(StagedFile {
                host_path: host_dst,
                jail_path,
                method: StagingMethod::HardLink,
            }),
            Err(link_err) => {
                let raw_err = link_err.raw_os_error();
                let should_try_bind = matches!(
                    raw_err,
                    Some(
                        libc::EXDEV
                            | libc::EMLINK
                            | libc::EPERM
                            | libc::EACCES
                            | libc::ENOSYS
                            | libc::EOPNOTSUPP
                            | libc::EROFS
                    )
                );
                if !should_try_bind {
                    return Err(ApiError::internal(format!(
                        "failed hardlinking {} -> {}: {link_err}",
                        canonical_src.display(),
                        host_dst.display()
                    )));
                }

                match self.bind_mount_file(&canonical_src, &host_dst, true) {
                    Ok(()) => Ok(StagedFile {
                        host_path: host_dst,
                        jail_path,
                        method: StagingMethod::BindMountReadOnly,
                    }),
                    Err(mount_err) => {
                        if meta.len() <= SMALL_FILE_COPY_FALLBACK_MAX_BYTES {
                            let _ = fs::remove_file(&host_dst);
                            fs::copy(&canonical_src, &host_dst).map_err(|copy_err| {
                                ApiError::internal(format!(
                                    "failed staging readonly file {} -> {} (hardlink: {link_err}; ro-bind: {mount_err}; copy: {copy_err})",
                                    canonical_src.display(),
                                    host_dst.display()
                                ))
                            })?;
                            let _ =
                                fs::set_permissions(&host_dst, fs::Permissions::from_mode(0o444));
                            Ok(StagedFile {
                                host_path: host_dst,
                                jail_path,
                                method: StagingMethod::Copy,
                            })
                        } else {
                            Err(ApiError::internal(format!(
                                "failed staging large readonly file {} ({} bytes) -> {} without copy (hardlink: {link_err}; ro-bind: {mount_err})",
                                canonical_src.display(),
                                meta.len(),
                                host_dst.display()
                            )))
                        }
                    }
                }
            }
        }
    }

    /// Stage a per-sandbox writable disk image (`rwdisk`, `dockerdisk`) into `<root>/<jail_rel_path>`.
    pub fn stage_writable_file(
        &self,
        host_src: &Path,
        jail_rel_path: impl AsRef<Path>,
    ) -> ApiResult<StagedFile> {
        let canonical_src = fs::canonicalize(host_src).map_err(|e| {
            ApiError::internal(format!(
                "failed resolving writable host file {}: {e}",
                host_src.display()
            ))
        })?;
        let meta = fs::metadata(&canonical_src).map_err(|e| {
            ApiError::internal(format!(
                "failed stating writable host file {}: {e}",
                canonical_src.display()
            ))
        })?;
        if meta.is_dir() {
            return Err(ApiError::invalid_argument(format!(
                "cannot stage directory {} as writable file",
                canonical_src.display()
            )));
        }

        chown_path(&canonical_src, self.config.uid, self.config.gid)?;
        fs::set_permissions(&canonical_src, fs::Permissions::from_mode(0o660)).map_err(|e| {
            ApiError::internal(format!(
                "failed setting 0660 permissions on writable file {}: {e}",
                canonical_src.display()
            ))
        })?;

        let host_dst = self.host_path_for(&jail_rel_path)?;
        let jail_path = self.jail_path_for(&jail_rel_path)?;
        self.ensure_parent_dirs_traversable(&host_dst)?;
        self.clear_existing_target(&host_dst);

        match fs::hard_link(&canonical_src, &host_dst) {
            Ok(()) => Ok(StagedFile {
                host_path: host_dst,
                jail_path,
                method: StagingMethod::HardLink,
            }),
            Err(link_err) => {
                if matches!(
                    link_err.raw_os_error(),
                    Some(libc::EXDEV | libc::EMLINK | libc::EPERM | libc::EACCES)
                ) {
                    self.bind_mount_file(&canonical_src, &host_dst, false)?;
                    Ok(StagedFile {
                        host_path: host_dst,
                        jail_path,
                        method: StagingMethod::BindMountReadWrite,
                    })
                } else {
                    Err(ApiError::internal(format!(
                        "failed hardlinking writable file {} -> {}: {link_err}",
                        canonical_src.display(),
                        host_dst.display()
                    )))
                }
            }
        }
    }

    /// Create `<root>/<jail_rel_dir>` owned by `uid:gid` (`0o755`) for snapshot save/load.
    pub fn prepare_snapshot_dir(
        &self,
        jail_rel_dir: impl AsRef<Path>,
    ) -> ApiResult<(PathBuf, PathBuf)> {
        let host_dir = self.host_path_for(&jail_rel_dir)?;
        let jail_dir = self.jail_path_for(&jail_rel_dir)?;
        self.ensure_parent_dirs_traversable(&host_dir)?;
        fs::create_dir_all(&host_dir).map_err(|e| {
            ApiError::internal(format!(
                "failed creating jail snapshot dir {}: {e}",
                host_dir.display()
            ))
        })?;
        chown_path(&host_dir, self.config.uid, self.config.gid)?;
        fs::set_permissions(&host_dir, fs::Permissions::from_mode(0o755)).map_err(|e| {
            ApiError::internal(format!(
                "failed setting 0755 permissions on jail snapshot dir {}: {e}",
                host_dir.display()
            ))
        })?;
        Ok((host_dir, jail_dir))
    }

    /// Stage host snapshot state and optional guest memory read-only for `PUT /snapshot/load`.
    pub fn stage_snapshot_for_load(
        &self,
        host_snap: &Path,
        host_mem: Option<&Path>,
        jail_rel_dir: impl AsRef<Path>,
    ) -> ApiResult<StagedSnapshotPaths> {
        let rel_dir = normalize_jail_rel_path(jail_rel_dir.as_ref())?;
        self.prepare_snapshot_dir(&rel_dir)?;
        let snap = self.stage_readonly_file(host_snap, rel_dir.join("vm.snap"))?;
        let mem = match host_mem {
            Some(m) => Some(self.stage_readonly_file(m, rel_dir.join("vm.mem"))?),
            None => None,
        };
        Ok(StagedSnapshotPaths { snap, mem })
    }

    /// Prepare host and jail paths for a host-bound UFFD Unix domain socket inside `<root>/`.
    pub fn prepare_uffd_socket(
        &self,
        jail_rel_path: impl AsRef<Path>,
    ) -> ApiResult<(PathBuf, PathBuf)> {
        let host_path = self.host_path_for(&jail_rel_path)?;
        let jail_path = self.jail_path_for(&jail_rel_path)?;
        self.ensure_parent_dirs_traversable(&host_path)?;
        if host_path.exists() {
            self.chown_socket_for_jail(&host_path)?;
        }
        Ok((host_path, jail_path))
    }

    /// Grant the jailed Firecracker `uid:gid` connect permission (`chown` + `0o660`) on `host_sock_path`.
    pub fn chown_socket_for_jail(&self, host_sock_path: &Path) -> ApiResult<()> {
        chown_path(host_sock_path, self.config.uid, self.config.gid)?;
        fs::set_permissions(host_sock_path, fs::Permissions::from_mode(0o660)).map_err(|e| {
            ApiError::internal(format!(
                "failed setting 0660 permissions on jail socket {}: {e}",
                host_sock_path.display()
            ))
        })?;
        Ok(())
    }

    fn ensure_parent_dirs_traversable(&self, host_target: &Path) -> ApiResult<()> {
        let Some(parent) = host_target.parent() else {
            return Ok(());
        };
        if parent == self.root_dir {
            return Ok(());
        }
        fs::create_dir_all(parent).map_err(|e| {
            ApiError::internal(format!(
                "failed creating jail parent directory {}: {e}",
                parent.display()
            ))
        })?;
        let mut cur = parent;
        while cur != self.root_dir && cur.starts_with(&self.root_dir) {
            let _ = fs::set_permissions(cur, fs::Permissions::from_mode(0o755));
            match cur.parent() {
                Some(p) => cur = p,
                None => break,
            }
        }
        Ok(())
    }

    fn clear_existing_target(&self, host_dst: &Path) {
        let mut guard = self.bind_mounts.lock();
        if let Some(pos) = guard.iter().position(|p| p == host_dst) {
            let target = guard.remove(pos);
            let _ = umount_detach(&target);
        }
        drop(guard);
        let _ = fs::remove_file(host_dst);
    }

    fn bind_mount_file(&self, src: &Path, dst: &Path, read_only: bool) -> ApiResult<()> {
        fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(dst)
            .map_err(|e| {
                ApiError::internal(format!(
                    "failed creating bind-mount file target {}: {e}",
                    dst.display()
                ))
            })?;

        let src_c = cstr_path(src)?;
        let dst_c = cstr_path(dst)?;

        let rc = unsafe {
            libc::mount(
                src_c.as_ptr(),
                dst_c.as_ptr(),
                std::ptr::null(),
                libc::MS_BIND,
                std::ptr::null(),
            )
        };
        if rc != 0 {
            let err = io::Error::last_os_error();
            let _ = fs::remove_file(dst);
            return Err(ApiError::internal(format!(
                "mount(MS_BIND) {} -> {} failed: {err}",
                src.display(),
                dst.display()
            )));
        }

        self.bind_mounts.lock().push(dst.to_path_buf());

        if read_only {
            let vfs_flags = existing_mount_vfs_flags(&dst_c);
            let remount_flags = libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY | vfs_flags;
            let rc_ro = unsafe {
                libc::mount(
                    std::ptr::null(),
                    dst_c.as_ptr(),
                    std::ptr::null(),
                    remount_flags,
                    std::ptr::null(),
                )
            };
            if rc_ro != 0 {
                let err = io::Error::last_os_error();
                let mut guard = self.bind_mounts.lock();
                if let Some(pos) = guard.iter().rposition(|p| p == dst) {
                    guard.remove(pos);
                }
                drop(guard);
                let _ = umount_detach(dst);
                let _ = fs::remove_file(dst);
                return Err(ApiError::internal(format!(
                    "mount(MS_BIND | MS_REMOUNT | MS_RDONLY) on {} failed: {err}",
                    dst.display()
                )));
            }
        }

        Ok(())
    }
}

fn existing_mount_vfs_flags(cpath: &CString) -> libc::c_ulong {
    const ST_NOSUID: libc::c_ulong = 2;
    const ST_NODEV: libc::c_ulong = 4;
    const ST_NOEXEC: libc::c_ulong = 8;
    const ST_SYNCHRONOUS: libc::c_ulong = 16;
    const ST_NOATIME: libc::c_ulong = 1024;
    const ST_NODIRATIME: libc::c_ulong = 2048;
    const ST_RELATIME: libc::c_ulong = 4096;

    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(cpath.as_ptr(), &mut st) } != 0 {
        return 0;
    }

    let f = st.f_flag;
    let mut flags: libc::c_ulong = 0;
    if (f & ST_NOSUID) != 0 {
        flags |= libc::MS_NOSUID;
    }
    if (f & ST_NODEV) != 0 {
        flags |= libc::MS_NODEV;
    }
    if (f & ST_NOEXEC) != 0 {
        flags |= libc::MS_NOEXEC;
    }
    if (f & ST_SYNCHRONOUS) != 0 {
        flags |= libc::MS_SYNCHRONOUS;
    }
    if (f & ST_NOATIME) != 0 {
        flags |= libc::MS_NOATIME;
    }
    if (f & ST_NODIRATIME) != 0 {
        flags |= libc::MS_NODIRATIME;
    }
    if (f & ST_RELATIME) != 0 {
        flags |= libc::MS_RELATIME;
    }
    flags
}
