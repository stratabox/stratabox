//! Confined recursive deletion and tar archive unpacking (`batch_write`) for frozen containers.

use super::openat2::{
    apply_fchmod_if_requested, dup_fd_cloexec, ensure_parent_dir_in_root, fstatat_nofollow,
    is_stat_dir, is_stat_lnk, open_root_dirfd, openat_dir_nofollow, os_to_cstring, path_to_cstring,
    readdir_entries, sys_openat2_in_root, RESOLVE_NO_SYMLINKS,
};
use super::ops::frozen_file_write;
use super::{map_frozen_io_err, maybe_mirror_mock_upper_delete, validate_and_relativize};
use std::io::{self, Cursor, Read};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::path::{Component, Path, PathBuf};
use stratabox_proto::{
    ApiError, ApiResult, BatchFileWriteRequest, BatchFileWriteResponse, FileDeleteRequest,
    FileDeleteResponse, MountedRootfs,
};

fn unlink_dir_contents_recursive(dir_fd: BorrowedFd<'_>) -> io::Result<()> {
    let names = readdir_entries(dir_fd)?;
    for os_name in names {
        let c_name = os_to_cstring(&os_name)?;
        let st = match fstatat_nofollow(dir_fd, &c_name) {
            Ok(s) => s,
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => continue,
            Err(e) => return Err(e),
        };
        if is_stat_dir(&st) {
            let sub_fd = openat_dir_nofollow(dir_fd, &c_name)?;
            unlink_dir_contents_recursive(sub_fd.as_fd())?;
            drop(sub_fd);
            // SAFETY: `dir_fd` is valid and `AT_REMOVEDIR` removes the now-empty child directory.
            let rc =
                unsafe { libc::unlinkat(dir_fd.as_raw_fd(), c_name.as_ptr(), libc::AT_REMOVEDIR) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() != Some(libc::ENOENT) {
                    return Err(err);
                }
            }
        } else {
            // SAFETY: `unlinkat(..., 0)` unlinks files/symlinks without following symlinks.
            let rc = unsafe { libc::unlinkat(dir_fd.as_raw_fd(), c_name.as_ptr(), 0) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() != Some(libc::ENOENT) {
                    return Err(err);
                }
            }
        }
    }
    Ok(())
}

pub(super) fn frozen_file_delete_in_dir(
    base_dir: &Path,
    raw_path: &str,
    recursive: bool,
) -> ApiResult<bool> {
    let trimmed = raw_path.trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(ApiError::invalid_argument(
            "cannot delete sandbox root directory '/'",
        ));
    }
    let rel = validate_and_relativize(trimmed)?;
    let comps: Vec<Component<'_>> = Path::new(rel).components().collect();
    let Some(Component::Normal(leaf_os)) = comps.last().copied() else {
        return Err(ApiError::invalid_argument(format!(
            "cannot delete path '{raw_path}'"
        )));
    };

    let root_fd =
        open_root_dirfd(base_dir).map_err(|e| map_frozen_io_err("delete", raw_path, e))?;
    let parent_fd = match ensure_parent_dir_in_root(root_fd.as_fd(), rel, false) {
        Ok(fd) => fd,
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => return Ok(false),
        Err(e) => return Err(map_frozen_io_err("delete", raw_path, e)),
    };

    let c_leaf = os_to_cstring(leaf_os).map_err(|e| map_frozen_io_err("delete", raw_path, e))?;
    let sym_st = match fstatat_nofollow(parent_fd.as_fd(), &c_leaf) {
        Ok(s) => s,
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => return Ok(false),
        Err(e) => return Err(map_frozen_io_err("delete", raw_path, e)),
    };

    if is_stat_dir(&sym_st) {
        if recursive {
            let sub_fd = openat_dir_nofollow(parent_fd.as_fd(), &c_leaf)
                .map_err(|e| map_frozen_io_err("remove_dir_all", raw_path, e))?;
            unlink_dir_contents_recursive(sub_fd.as_fd())
                .map_err(|e| map_frozen_io_err("remove_dir_all", raw_path, e))?;
            drop(sub_fd);
        }
        // SAFETY: `AT_REMOVEDIR` removes an empty directory inside `parent_fd`.
        let rc =
            unsafe { libc::unlinkat(parent_fd.as_raw_fd(), c_leaf.as_ptr(), libc::AT_REMOVEDIR) };
        if rc < 0 {
            return Err(map_frozen_io_err(
                "remove_dir",
                raw_path,
                io::Error::last_os_error(),
            ));
        }
    } else {
        // SAFETY: `unlinkat(..., 0)` unlinks regular files and symlinks without following them.
        let rc = unsafe { libc::unlinkat(parent_fd.as_raw_fd(), c_leaf.as_ptr(), 0) };
        if rc < 0 {
            return Err(map_frozen_io_err(
                "remove_file",
                raw_path,
                io::Error::last_os_error(),
            ));
        }
    }

    Ok(true)
}

pub(crate) fn frozen_file_delete(
    rootfs: &MountedRootfs,
    is_mock_runtime: bool,
    req: FileDeleteRequest,
) -> ApiResult<FileDeleteResponse> {
    let deleted = frozen_file_delete_in_dir(&rootfs.merged_dir, &req.path, req.recursive)?;
    if deleted {
        maybe_mirror_mock_upper_delete(rootfs, is_mock_runtime, &req.path, req.recursive);
    }
    Ok(FileDeleteResponse {
        path: req.path,
        deleted,
    })
}

fn sanitize_tar_rel_path(path: &Path) -> ApiResult<PathBuf> {
    let mut clean = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Normal(part) => clean.push(part),
            Component::CurDir | Component::RootDir => {}
            Component::ParentDir | Component::Prefix(_) => {
                return Err(ApiError::invalid_argument(format!(
                    "disallowed path traversal in tar entry '{}'",
                    path.display()
                )));
            }
        }
    }
    Ok(clean)
}

fn ensure_tar_parent_dirs_no_symlinks(
    dest_fd: BorrowedFd<'_>,
    rel: &Path,
    include_leaf: bool,
) -> ApiResult<OwnedFd> {
    let comps: Vec<Component<'_>> = rel.components().collect();
    let limit = if include_leaf {
        comps.len()
    } else {
        comps.len().saturating_sub(1)
    };
    let mut cur_fd = dup_fd_cloexec(dest_fd)
        .map_err(|e| map_frozen_io_err("mkdir", &rel.to_string_lossy(), e))?;

    for comp in comps.into_iter().take(limit) {
        let Component::Normal(seg) = comp else {
            continue;
        };
        let c_seg = os_to_cstring(seg)
            .map_err(|e| map_frozen_io_err("mkdir", &rel.to_string_lossy(), e))?;
        match fstatat_nofollow(cur_fd.as_fd(), &c_seg) {
            Ok(st) => {
                if is_stat_lnk(&st) {
                    return Err(ApiError::invalid_argument(format!(
                        "disallowed symlink parent traversal in tar entry '{}'",
                        rel.display()
                    )));
                }
                if !is_stat_dir(&st) {
                    return Err(ApiError::invalid_argument(format!(
                        "non-directory ancestor in tar entry '{}'",
                        rel.display()
                    )));
                }
                cur_fd = openat_dir_nofollow(cur_fd.as_fd(), &c_seg)
                    .map_err(|e| map_frozen_io_err("open", &rel.to_string_lossy(), e))?;
            }
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {
                // SAFETY: `cur_fd` is a confined non-symlink directory fd; `c_seg` is a normal segment.
                let rc = unsafe { libc::mkdirat(cur_fd.as_raw_fd(), c_seg.as_ptr(), 0o755) };
                if rc < 0 {
                    let mk_err = io::Error::last_os_error();
                    if mk_err.raw_os_error() != Some(libc::EEXIST) {
                        return Err(map_frozen_io_err("mkdir", &rel.to_string_lossy(), mk_err));
                    }
                }
                cur_fd = openat_dir_nofollow(cur_fd.as_fd(), &c_seg)
                    .map_err(|e| map_frozen_io_err("open", &rel.to_string_lossy(), e))?;
            }
            Err(e) => return Err(map_frozen_io_err("lstat", &rel.to_string_lossy(), e)),
        }
    }

    Ok(cur_fd)
}

fn unpack_tar_into_dest_fd(
    archive_bytes: &[u8],
    dest_fd: BorrowedFd<'_>,
) -> ApiResult<(usize, u64)> {
    let is_gzip = archive_bytes.len() >= 2 && archive_bytes[0] == 0x1f && archive_bytes[1] == 0x8b;
    let reader: Box<dyn Read> = if is_gzip {
        Box::new(flate2::read::GzDecoder::new(Cursor::new(archive_bytes)))
    } else {
        Box::new(Cursor::new(archive_bytes))
    };

    let mut archive = tar::Archive::new(reader);
    let entries = archive
        .entries()
        .map_err(|e| ApiError::invalid_argument(format!("invalid tar archive: {e}")))?;

    let mut files_written = 0usize;
    let mut bytes_written = 0u64;

    for entry_res in entries {
        let mut entry =
            entry_res.map_err(|e| ApiError::invalid_argument(format!("corrupt tar entry: {e}")))?;
        let raw_path = entry
            .path()
            .map_err(|e| ApiError::invalid_argument(format!("invalid tar entry path: {e}")))?
            .into_owned();
        let rel = sanitize_tar_rel_path(&raw_path)?;
        if rel.as_os_str().is_empty() {
            continue;
        }
        let entry_type = entry.header().entry_type();
        let mode = entry.header().mode().ok();

        if entry_type.is_dir() {
            let dir_fd = ensure_tar_parent_dirs_no_symlinks(dest_fd, &rel, true)?;
            if let Some(m) = mode {
                let _ = apply_fchmod_if_requested(dir_fd.as_fd(), &rel.to_string_lossy(), Some(m));
            }
            continue;
        }

        let Some(leaf_os) = rel.file_name() else {
            continue;
        };
        let c_leaf = os_to_cstring(leaf_os)
            .map_err(|e| map_frozen_io_err("tar", &rel.to_string_lossy(), e))?;
        let parent_fd = ensure_tar_parent_dirs_no_symlinks(dest_fd, &rel, false)?;

        if entry_type.is_file() {
            if let Ok(st) = fstatat_nofollow(parent_fd.as_fd(), &c_leaf) {
                if is_stat_lnk(&st) {
                    unsafe {
                        let _ = libc::unlinkat(parent_fd.as_raw_fd(), c_leaf.as_ptr(), 0);
                    }
                }
            }
            let c_rel = path_to_cstring(&rel)
                .map_err(|e| map_frozen_io_err("tar", &rel.to_string_lossy(), e))?;
            let create_mode = mode.map(|m| (m & 0o7777) as u64).unwrap_or(0o644);
            let out_fd = sys_openat2_in_root(
                dest_fd,
                &c_rel,
                (libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC | libc::O_NOFOLLOW) as u64,
                create_mode,
                RESOLVE_NO_SYMLINKS,
            )
            .map_err(|e| map_frozen_io_err("create", &rel.to_string_lossy(), e))?;
            if let Some(m) = mode {
                let _ = apply_fchmod_if_requested(out_fd.as_fd(), &rel.to_string_lossy(), Some(m));
            }
            let mut out_file = std::fs::File::from(out_fd);
            let n = io::copy(&mut entry, &mut out_file)
                .map_err(|e| map_frozen_io_err("write", &rel.to_string_lossy(), e))?;
            files_written += 1;
            bytes_written = bytes_written.saturating_add(n);
        } else if entry_type.is_symlink() {
            let link_target = entry
                .link_name()
                .map_err(|e| ApiError::invalid_argument(format!("invalid symlink target: {e}")))?
                .ok_or_else(|| {
                    ApiError::invalid_argument(format!(
                        "symlink tar entry '{}' missing link target",
                        raw_path.display()
                    ))
                })?
                .into_owned();
            let c_target = os_to_cstring(link_target.as_os_str())
                .map_err(|e| map_frozen_io_err("symlink", &rel.to_string_lossy(), e))?;
            if fstatat_nofollow(parent_fd.as_fd(), &c_leaf).is_ok() {
                unsafe {
                    let _ = libc::unlinkat(parent_fd.as_raw_fd(), c_leaf.as_ptr(), 0);
                }
            }
            // SAFETY: `symlinkat` creates an unfollowed symlink entry inside confined `parent_fd`.
            let rc = unsafe {
                libc::symlinkat(c_target.as_ptr(), parent_fd.as_raw_fd(), c_leaf.as_ptr())
            };
            if rc < 0 {
                return Err(map_frozen_io_err(
                    "symlink",
                    &rel.to_string_lossy(),
                    io::Error::last_os_error(),
                ));
            }
            files_written += 1;
        } else if entry_type.is_hard_link() {
            let raw_link = entry
                .link_name()
                .map_err(|e| ApiError::invalid_argument(format!("invalid hardlink target: {e}")))?
                .ok_or_else(|| {
                    ApiError::invalid_argument(format!(
                        "hardlink tar entry '{}' missing link target",
                        raw_path.display()
                    ))
                })?
                .into_owned();
            let clean_link = sanitize_tar_rel_path(&raw_link)?;
            let Some(src_leaf_os) = clean_link.file_name() else {
                continue;
            };
            let src_parent_fd = ensure_tar_parent_dirs_no_symlinks(dest_fd, &clean_link, false)?;
            let c_src_leaf = os_to_cstring(src_leaf_os)
                .map_err(|e| map_frozen_io_err("hard_link", &rel.to_string_lossy(), e))?;
            if fstatat_nofollow(parent_fd.as_fd(), &c_leaf).is_ok() {
                unsafe {
                    let _ = libc::unlinkat(parent_fd.as_raw_fd(), c_leaf.as_ptr(), 0);
                }
            }
            // SAFETY: `linkat(..., 0)` links strictly within confined `src_parent_fd -> parent_fd`
            // without following symlinks.
            let rc = unsafe {
                libc::linkat(
                    src_parent_fd.as_raw_fd(),
                    c_src_leaf.as_ptr(),
                    parent_fd.as_raw_fd(),
                    c_leaf.as_ptr(),
                    0,
                )
            };
            if rc < 0 {
                return Err(map_frozen_io_err(
                    "hard_link",
                    &rel.to_string_lossy(),
                    io::Error::last_os_error(),
                ));
            }
            files_written += 1;
        }
    }

    Ok((files_written, bytes_written))
}

pub(crate) fn frozen_file_batch_write(
    rootfs: &MountedRootfs,
    is_mock_runtime: bool,
    req: BatchFileWriteRequest,
) -> ApiResult<BatchFileWriteResponse> {
    let mut files_written = 0usize;
    let mut bytes_written = 0u64;

    let archive_opt = req
        .decode_tar()
        .map_err(|e| ApiError::invalid_argument(format!("invalid base64 tar payload: {e}")))?;
    let dest_dir_opt = req.dest_dir;

    for file_req in req.files {
        let resp = frozen_file_write(rootfs, is_mock_runtime, file_req)?;
        files_written += 1;
        bytes_written = bytes_written.saturating_add(resp.bytes_written);
    }

    if let Some(archive_bytes) = archive_opt {
        let raw_dest = dest_dir_opt.as_deref().unwrap_or("/workspace");
        let dest_rel = validate_and_relativize(raw_dest)?;
        let root_fd = open_root_dirfd(&rootfs.merged_dir)
            .map_err(|e| map_frozen_io_err("mkdir", raw_dest, e))?;
        let dest_fd = if dest_rel == "." {
            root_fd
        } else {
            let dummy_child = format!("{}/__leaf__", dest_rel.trim_end_matches('/'));
            ensure_parent_dir_in_root(root_fd.as_fd(), &dummy_child, true)
                .map_err(|e| map_frozen_io_err("mkdir", raw_dest, e))?
        };
        let (tf, tb) = unpack_tar_into_dest_fd(&archive_bytes, dest_fd.as_fd())?;
        if is_mock_runtime && rootfs.upper_dir.is_dir() {
            if let Ok(upper_root) = open_root_dirfd(&rootfs.upper_dir) {
                let upper_dest = if dest_rel == "." {
                    Ok(upper_root)
                } else {
                    let dummy_child = format!("{}/__leaf__", dest_rel.trim_end_matches('/'));
                    ensure_parent_dir_in_root(upper_root.as_fd(), &dummy_child, true)
                };
                if let Ok(ufd) = upper_dest {
                    let _ = unpack_tar_into_dest_fd(&archive_bytes, ufd.as_fd());
                }
            }
        }
        files_written += tf;
        bytes_written = bytes_written.saturating_add(tb);
    }

    Ok(BatchFileWriteResponse {
        files_written,
        bytes_written,
    })
}

pub(crate) fn unpack_targz_into_dir(gz_bytes: &[u8], dst_dir: &Path) -> ApiResult<()> {
    let mut plain_tar = Vec::new();
    let mut decoder = flate2::read::GzDecoder::new(Cursor::new(gz_bytes));
    decoder
        .read_to_end(&mut plain_tar)
        .map_err(|e| ApiError::internal(format!("failed decompressing guest upperdir tar: {e}")))?;
    let root_fd = open_root_dirfd(dst_dir)
        .map_err(|e| map_frozen_io_err("open_root", &dst_dir.display().to_string(), e))?;
    let _ = unpack_tar_into_dest_fd(&plain_tar, root_fd.as_fd())?;
    Ok(())
}
