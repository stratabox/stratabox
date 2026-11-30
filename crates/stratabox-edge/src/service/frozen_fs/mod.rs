//! Zero-wake host-direct filesystem operations for frozen (`SandboxState::Paused`) Linux
//! `Container` sandboxes using `SYS_openat2(..., RESOLVE_IN_ROOT)`.
//!
//! Security boundary:
//! Every path lookup, creation, stat, directory walk, deletion, and `.tar.gz` archive read on a
//! paused container's `rootfs.merged_dir` is confined at the Linux kernel VFS layer via
//! `openat2(root_dirfd, rel_path, &OpenHow { resolve: RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS })`
//! combined with `O_NOFOLLOW` descriptor-relative `*at` syscalls. Neither relative traversals
//! (`../../../../etc/shadow`) nor absolute symlinks inside the container (`/workspace/evil -> /etc/shadow`)
//! can ever escape `merged_dir` onto the host filesystem.

mod openat2;
mod ops;
mod tar_ops;
pub(crate) mod tar_unpack;

#[cfg(test)]
mod tests;

pub(super) use ops::{
    frozen_file_list, frozen_file_read, frozen_file_stat, frozen_file_write,
    frozen_file_write_raw_stream, open_frozen_raw_read_stream,
};
pub(super) use tar_ops::{frozen_download_tar, open_frozen_tar_stream};
pub(super) use tar_unpack::{frozen_file_batch_write, frozen_file_delete};

use openat2::{dup_fd_cloexec, ensure_parent_dir_in_root, open_root_dirfd, sys_openat2_in_root};
use std::ffi::CString;
use std::io::{self, ErrorKind, Seek, SeekFrom};
use std::os::fd::{AsFd, BorrowedFd};
use stratabox_proto::{ApiError, ApiResult, MountedRootfs};
use tar_unpack::frozen_file_delete_in_dir;

/// Upper bound on legacy JSON `POST /files/read` payload (32 MiB raw, matching `stratabox-agent`).
pub(super) const MAX_FROZEN_JSON_READ_BYTES: usize = 32 * 1024 * 1024;
/// Upper bound on legacy JSON `POST /files/download_tar` uncompressed content (128 MiB).
pub(super) const MAX_FROZEN_TAR_UNCOMPRESSED_BYTES: u64 = 128 * 1024 * 1024;
/// Upper bound on legacy JSON `POST /files/download_tar` compressed `.tar.gz` bytes (46 MiB).
pub(super) const MAX_FROZEN_TAR_COMPRESSED_BYTES: usize = 46 * 1024 * 1024;

pub(super) fn map_frozen_io_err(op: &str, path: &str, err: io::Error) -> ApiError {
    if let Some(errno) = err.raw_os_error() {
        match errno {
            libc::ENOENT => return ApiError::not_found(format!("{op} '{path}': {err}")),
            libc::EACCES | libc::EPERM | libc::EXDEV => {
                return ApiError::forbidden(format!("{op} '{path}': {err}"));
            }
            libc::EISDIR
            | libc::ENOTDIR
            | libc::ENOTEMPTY
            | libc::EINVAL
            | libc::ENAMETOOLONG
            | libc::ELOOP
            | libc::EBUSY => {
                return ApiError::invalid_argument(format!("{op} '{path}': {err}"));
            }
            _ => {}
        }
    }
    match err.kind() {
        ErrorKind::NotFound => ApiError::not_found(format!("{op} '{path}': {err}")),
        ErrorKind::PermissionDenied => ApiError::forbidden(format!("{op} '{path}': {err}")),
        ErrorKind::InvalidInput => ApiError::invalid_argument(format!("{op} '{path}': {err}")),
        _ => ApiError::internal(format!("{op} '{path}': {err}")),
    }
}

pub(super) fn validate_and_relativize(raw_path: &str) -> ApiResult<&str> {
    if raw_path.is_empty() || raw_path.contains('\0') {
        return Err(ApiError::invalid_argument(
            "file path must be non-empty and contain no NUL bytes",
        ));
    }
    let stripped = raw_path.trim_start_matches('/');
    if stripped.is_empty() {
        Ok(".")
    } else {
        Ok(stripped)
    }
}

/// Mirror a write into `rootfs.upper_dir` only on `MockSandboxRuntime` where `merged_dir` is a
/// plain directory rather than a live Linux kernel `overlayfs` mount.
pub(super) fn maybe_mirror_mock_upper_write(
    rootfs: &MountedRootfs,
    is_mock_runtime: bool,
    raw_path: &str,
    mode: Option<u32>,
    merged_file_fd: BorrowedFd<'_>,
) {
    if !is_mock_runtime || !rootfs.upper_dir.is_dir() {
        return;
    }
    let Ok(rel) = validate_and_relativize(raw_path) else {
        return;
    };
    let Ok(upper_root) = open_root_dirfd(&rootfs.upper_dir) else {
        return;
    };
    let Ok(_parent) = ensure_parent_dir_in_root(upper_root.as_fd(), rel, true) else {
        return;
    };
    let Ok(c_rel) = CString::new(rel.as_bytes()) else {
        return;
    };
    let create_mode = mode.map(|m| (m & 0o7777) as u64).unwrap_or(0o644);
    let Ok(dst_fd) = sys_openat2_in_root(
        upper_root.as_fd(),
        &c_rel,
        (libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC) as u64,
        create_mode,
        0,
    ) else {
        return;
    };
    if let Ok(src_dup) = dup_fd_cloexec(merged_file_fd) {
        let mut src_file = std::fs::File::from(src_dup);
        let _ = src_file.seek(SeekFrom::Start(0));
        let mut dst_file = std::fs::File::from(dst_fd);
        let _ = io::copy(&mut src_file, &mut dst_file);
    }
}

pub(super) fn maybe_mirror_mock_upper_delete(
    rootfs: &MountedRootfs,
    is_mock_runtime: bool,
    raw_path: &str,
    recursive: bool,
) {
    if !is_mock_runtime || !rootfs.upper_dir.is_dir() {
        return;
    }
    let _ = frozen_file_delete_in_dir(&rootfs.upper_dir, raw_path, recursive);
}
