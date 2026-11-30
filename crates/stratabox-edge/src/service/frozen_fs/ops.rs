//! Zero-wake host-direct `read`, `write`, raw HTTP streaming, `stat`, and `list` operations.

use super::openat2::{
    apply_fchmod_if_requested, ensure_parent_dir_in_root, fstat_empty_path, fstatat_nofollow,
    is_stat_dir, is_stat_lnk, is_stat_reg, open_root_dirfd, os_to_cstring, path_to_cstring,
    readdir_entries, stat_modified_ms, sys_openat2_in_root,
};
use super::tar_unpack::frozen_file_delete_in_dir;
use super::{
    map_frozen_io_err, maybe_mirror_mock_upper_write, validate_and_relativize,
    MAX_FROZEN_JSON_READ_BYTES,
};
use crate::state::ActiveOpGuard;
use axum::body::{Body, Bytes};
use futures::StreamExt;
use std::ffi::CString;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};
use stratabox_proto::{
    ApiError, ApiResult, FileEntry, FileListRequest, FileListResponse, FileReadRequest,
    FileReadResponse, FileStatRequest, FileStatResponse, FileWriteRequest, FileWriteResponse,
    MountedRootfs, RawFileReadQuery, RawFileWriteQuery, BINARY_STREAM_CHUNK_BYTES,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub(crate) fn frozen_file_read(
    merged_dir: &Path,
    req: FileReadRequest,
) -> ApiResult<FileReadResponse> {
    let rel = validate_and_relativize(&req.path)?;
    let root_fd =
        open_root_dirfd(merged_dir).map_err(|e| map_frozen_io_err("read", &req.path, e))?;
    let c_rel = CString::new(rel.as_bytes())
        .map_err(|_| ApiError::invalid_argument("file path contains interior NUL byte"))?;

    let fd = sys_openat2_in_root(root_fd.as_fd(), &c_rel, libc::O_RDONLY as u64, 0, 0)
        .map_err(|e| map_frozen_io_err("read", &req.path, e))?;
    let st = fstat_empty_path(fd.as_fd()).map_err(|e| map_frozen_io_err("stat", &req.path, e))?;
    if is_stat_dir(&st) {
        return Err(ApiError::invalid_argument(format!(
            "cannot read '{}' because it is a directory",
            req.path
        )));
    }

    let mut file = std::fs::File::from(fd);
    if let Some(off) = req.offset {
        file.seek(SeekFrom::Start(off))
            .map_err(|e| map_frozen_io_err("seek", &req.path, e))?;
    }

    let cap = req
        .max_bytes
        .unwrap_or(MAX_FROZEN_JSON_READ_BYTES)
        .min(MAX_FROZEN_JSON_READ_BYTES);
    let mut buf = Vec::new();
    (&mut file)
        .take((cap as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| map_frozen_io_err("read", &req.path, e))?;

    let truncated = if buf.len() > cap {
        buf.truncate(cap);
        true
    } else {
        false
    };

    Ok(FileReadResponse::from_bytes(req.path, &buf, truncated))
}

pub(crate) fn open_frozen_raw_read_stream(
    merged_dir: &Path,
    query: &RawFileReadQuery,
    active_guard: ActiveOpGuard,
) -> ApiResult<(Body, Option<u64>)> {
    let rel = validate_and_relativize(&query.path)?;
    let root_fd =
        open_root_dirfd(merged_dir).map_err(|e| map_frozen_io_err("read", &query.path, e))?;
    let c_rel = CString::new(rel.as_bytes())
        .map_err(|_| ApiError::invalid_argument("file path contains interior NUL byte"))?;

    let fd = sys_openat2_in_root(root_fd.as_fd(), &c_rel, libc::O_RDONLY as u64, 0, 0)
        .map_err(|e| map_frozen_io_err("read", &query.path, e))?;
    let st = fstat_empty_path(fd.as_fd()).map_err(|e| map_frozen_io_err("stat", &query.path, e))?;
    if is_stat_dir(&st) {
        return Err(ApiError::invalid_argument(format!(
            "cannot read '{}' because it is a directory",
            query.path
        )));
    }

    let mut std_file = std::fs::File::from(fd);
    if let Some(off) = query.offset {
        std_file
            .seek(SeekFrom::Start(off))
            .map_err(|e| map_frozen_io_err("seek", &query.path, e))?;
    }

    let file_size = (st.st_size.max(0) as u64).saturating_sub(query.offset.unwrap_or(0));
    let content_len = if is_stat_reg(&st) {
        Some(match query.max_bytes {
            Some(cap) => file_size.min(cap),
            None => file_size,
        })
    } else {
        None
    };

    let tokio_file = tokio::fs::File::from_std(std_file);
    let rem_cap = query.max_bytes;

    let stream = futures::stream::unfold(
        (tokio_file, rem_cap, active_guard),
        |(mut f, rem, guard)| async move {
            if rem == Some(0) {
                return None;
            }
            let max_step = match rem {
                Some(r) => (r.min(BINARY_STREAM_CHUNK_BYTES as u64)) as usize,
                None => BINARY_STREAM_CHUNK_BYTES,
            };
            let mut buf = vec![0u8; max_step];
            match f.read(&mut buf).await {
                Ok(0) => None,
                Ok(n) => {
                    buf.truncate(n);
                    let next_rem = rem.map(|r| r.saturating_sub(n as u64));
                    Some((
                        Ok::<Bytes, io::Error>(Bytes::from(buf)),
                        (f, next_rem, guard),
                    ))
                }
                Err(e) => Some((Err(e), (f, Some(0), guard))),
            }
        },
    );

    Ok((Body::from_stream(stream), content_len))
}

pub(crate) fn frozen_file_write(
    rootfs: &MountedRootfs,
    is_mock_runtime: bool,
    req: FileWriteRequest,
) -> ApiResult<FileWriteResponse> {
    let bytes = req.decode_bytes().map_err(|e| {
        ApiError::invalid_argument(format!("invalid base64 payload for '{}': {e}", req.path))
    })?;
    frozen_write_bytes(
        rootfs,
        is_mock_runtime,
        req.path,
        &bytes,
        req.mode,
        req.create_dirs,
        req.append,
    )
}

fn open_frozen_write_fd(
    merged_dir: &Path,
    raw_path: &str,
    mode: Option<u32>,
    create_dirs: bool,
    append: bool,
) -> ApiResult<(OwnedFd, bool)> {
    let rel = validate_and_relativize(raw_path)?;
    if rel == "." || raw_path.ends_with('/') {
        return Err(ApiError::invalid_argument(format!(
            "cannot write file '{raw_path}': target is an existing directory"
        )));
    }
    let root_fd =
        open_root_dirfd(merged_dir).map_err(|e| map_frozen_io_err("open", raw_path, e))?;
    let _parent_fd = ensure_parent_dir_in_root(root_fd.as_fd(), rel, create_dirs)
        .map_err(|e| map_frozen_io_err("mkdir", raw_path, e))?;

    let c_rel = CString::new(rel.as_bytes())
        .map_err(|_| ApiError::invalid_argument("file path contains interior NUL byte"))?;

    let pre_existed = match sys_openat2_in_root(root_fd.as_fd(), &c_rel, libc::O_PATH as u64, 0, 0)
    {
        Ok(existing_fd) => {
            if let Ok(st) = fstat_empty_path(existing_fd.as_fd()) {
                if is_stat_dir(&st) {
                    return Err(ApiError::invalid_argument(format!(
                        "cannot write file '{raw_path}': target is an existing directory"
                    )));
                }
            }
            true
        }
        Err(_) => false,
    };

    let open_flags = if append {
        (libc::O_RDWR | libc::O_CREAT | libc::O_APPEND) as u64
    } else {
        (libc::O_RDWR | libc::O_CREAT | libc::O_TRUNC) as u64
    };
    let create_mode = mode.map(|m| (m & 0o7777) as u64).unwrap_or(0o644);
    let fd = sys_openat2_in_root(root_fd.as_fd(), &c_rel, open_flags, create_mode, 0)
        .map_err(|e| map_frozen_io_err("open", raw_path, e))?;

    Ok((fd, pre_existed))
}

fn frozen_write_bytes(
    rootfs: &MountedRootfs,
    is_mock_runtime: bool,
    path: String,
    bytes: &[u8],
    mode: Option<u32>,
    create_dirs: bool,
    append: bool,
) -> ApiResult<FileWriteResponse> {
    let (fd, _pre_existed) =
        open_frozen_write_fd(&rootfs.merged_dir, &path, mode, create_dirs, append)?;
    apply_fchmod_if_requested(fd.as_fd(), &path, mode)?;

    let mut file = std::fs::File::from(fd);
    file.write_all(bytes)
        .map_err(|e| map_frozen_io_err("write", &path, e))?;
    file.flush()
        .map_err(|e| map_frozen_io_err("flush", &path, e))?;

    maybe_mirror_mock_upper_write(rootfs, is_mock_runtime, &path, mode, file.as_fd());

    Ok(FileWriteResponse {
        path,
        bytes_written: bytes.len() as u64,
    })
}

pub(crate) async fn frozen_file_write_raw_stream(
    rootfs: MountedRootfs,
    is_mock_runtime: bool,
    query: RawFileWriteQuery,
    body: Body,
    _active_guard: ActiveOpGuard,
) -> ApiResult<FileWriteResponse> {
    let (fd, pre_existed) = open_frozen_write_fd(
        &rootfs.merged_dir,
        &query.path,
        query.mode,
        query.create_parents,
        query.append,
    )?;
    apply_fchmod_if_requested(fd.as_fd(), &query.path, query.mode)?;

    let mut file = tokio::fs::File::from_std(std::fs::File::from(fd));
    let mut stream = body.into_data_stream();
    let mut total_written = 0u64;

    while let Some(chunk_res) = stream.next().await {
        let chunk = match chunk_res {
            Ok(c) => c,
            Err(e) => {
                drop(file);
                if !query.append && !pre_existed {
                    let _ = frozen_file_delete_in_dir(&rootfs.merged_dir, &query.path, false);
                }
                return Err(ApiError::invalid_argument(format!(
                    "failed reading streaming HTTP upload body for '{}': {e}",
                    query.path
                )));
            }
        };
        if !chunk.is_empty() {
            if let Err(e) = file.write_all(&chunk).await {
                drop(file);
                if !query.append && !pre_existed {
                    let _ = frozen_file_delete_in_dir(&rootfs.merged_dir, &query.path, false);
                }
                return Err(map_frozen_io_err("write", &query.path, e));
            }
            total_written = total_written.saturating_add(chunk.len() as u64);
        }
    }

    file.flush()
        .await
        .map_err(|e| map_frozen_io_err("flush", &query.path, e))?;
    let std_file = file.into_std().await;
    maybe_mirror_mock_upper_write(
        &rootfs,
        is_mock_runtime,
        &query.path,
        query.mode,
        std_file.as_fd(),
    );

    Ok(FileWriteResponse {
        path: query.path,
        bytes_written: total_written,
    })
}

pub(crate) fn frozen_file_stat(
    merged_dir: &Path,
    req: FileStatRequest,
) -> ApiResult<FileStatResponse> {
    let rel = validate_and_relativize(&req.path)?;
    let root_fd =
        open_root_dirfd(merged_dir).map_err(|e| map_frozen_io_err("stat", &req.path, e))?;
    let c_rel = CString::new(rel.as_bytes())
        .map_err(|_| ApiError::invalid_argument("file path contains interior NUL byte"))?;

    // Open with `O_PATH | O_NOFOLLOW` + `RESOLVE_IN_ROOT` so ancestor symlinks resolve inside
    // `merged_dir` while the leaf itself is inspected without following a leaf symlink (`lstat`).
    let sym_fd = match sys_openat2_in_root(
        root_fd.as_fd(),
        &c_rel,
        (libc::O_PATH | libc::O_NOFOLLOW) as u64,
        0,
        0,
    ) {
        Ok(fd) => fd,
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {
            return Ok(FileStatResponse {
                path: req.path,
                exists: false,
                is_dir: false,
                is_file: false,
                is_symlink: false,
                size_bytes: 0,
                mode: 0,
                uid: 0,
                gid: 0,
                modified_at_ms: 0,
            });
        }
        Err(e) => return Err(map_frozen_io_err("stat", &req.path, e)),
    };

    let sym_st =
        fstat_empty_path(sym_fd.as_fd()).map_err(|e| map_frozen_io_err("lstat", &req.path, e))?;
    let is_symlink = is_stat_lnk(&sym_st);

    // Resolve leaf symlink target strictly inside `root_fd` via `RESOLVE_IN_ROOT`.
    let resolved_st = if is_symlink {
        sys_openat2_in_root(root_fd.as_fd(), &c_rel, libc::O_PATH as u64, 0, 0)
            .ok()
            .and_then(|rfd| fstat_empty_path(rfd.as_fd()).ok())
    } else {
        None
    };
    let eff = resolved_st.as_ref().unwrap_or(&sym_st);

    Ok(FileStatResponse {
        path: req.path,
        exists: true,
        is_dir: is_stat_dir(eff),
        is_file: is_stat_reg(eff),
        is_symlink,
        size_bytes: eff.st_size.max(0) as u64,
        mode: sym_st.st_mode as u32,
        uid: sym_st.st_uid,
        gid: sym_st.st_gid,
        modified_at_ms: stat_modified_ms(&sym_st),
    })
}

pub(crate) fn frozen_file_list(
    merged_dir: &Path,
    req: FileListRequest,
) -> ApiResult<FileListResponse> {
    let rel = validate_and_relativize(&req.path)?;
    let root_fd =
        open_root_dirfd(merged_dir).map_err(|e| map_frozen_io_err("list", &req.path, e))?;
    let c_rel = CString::new(rel.as_bytes())
        .map_err(|_| ApiError::invalid_argument("file path contains interior NUL byte"))?;

    // Check existence / directory type via `O_PATH` first so non-directories map to `400 INVALID_ARGUMENT`.
    let probe_fd = sys_openat2_in_root(root_fd.as_fd(), &c_rel, libc::O_PATH as u64, 0, 0)
        .map_err(|e| map_frozen_io_err("list", &req.path, e))?;
    let probe_st =
        fstat_empty_path(probe_fd.as_fd()).map_err(|e| map_frozen_io_err("list", &req.path, e))?;
    if !is_stat_dir(&probe_st) {
        return Err(ApiError::invalid_argument(format!(
            "cannot list '{}': not a directory",
            req.path
        )));
    }
    drop(probe_fd);

    let dir_fd = sys_openat2_in_root(
        root_fd.as_fd(),
        &c_rel,
        (libc::O_RDONLY | libc::O_DIRECTORY) as u64,
        0,
        0,
    )
    .map_err(|e| map_frozen_io_err("read_dir", &req.path, e))?;

    let names =
        readdir_entries(dir_fd.as_fd()).map_err(|e| map_frozen_io_err("read_dir", &req.path, e))?;
    let mut entries = Vec::with_capacity(names.len());

    for os_name in names {
        let Ok(c_name) = os_to_cstring(&os_name) else {
            continue;
        };
        let sym_st = match fstatat_nofollow(dir_fd.as_fd(), &c_name) {
            Ok(st) => st,
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => continue,
            Err(e) => return Err(map_frozen_io_err("lstat", &req.path, e)),
        };
        let is_symlink = is_stat_lnk(&sym_st);
        let child_rel = if rel == "." {
            PathBuf::from(&os_name)
        } else {
            Path::new(rel).join(&os_name)
        };
        let resolved_st = if is_symlink {
            path_to_cstring(&child_rel)
                .ok()
                .and_then(|cr| {
                    sys_openat2_in_root(root_fd.as_fd(), &cr, libc::O_PATH as u64, 0, 0).ok()
                })
                .and_then(|rfd| fstat_empty_path(rfd.as_fd()).ok())
        } else {
            None
        };
        let eff = resolved_st.as_ref().unwrap_or(&sym_st);
        let name = os_name.to_string_lossy().to_string();
        let display_path = if req.path == "/" {
            format!("/{name}")
        } else {
            format!("{}/{name}", req.path.trim_end_matches('/'))
        };

        entries.push(FileEntry {
            name,
            path: display_path,
            is_dir: is_stat_dir(eff),
            is_symlink,
            size_bytes: eff.st_size.max(0) as u64,
            mode: sym_st.st_mode as u32,
            modified_at_ms: stat_modified_ms(&sym_st),
        });
    }

    entries.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(FileListResponse {
        path: req.path,
        entries,
    })
}
