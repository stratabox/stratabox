//! Single-file read, write, list, stat, and delete operations.

use super::path::{map_io_err, modified_at_ms, resolve_path};
use std::io::{ErrorKind, SeekFrom};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use stratabox_proto::{
    copy_binary_payload, drain_binary_payload, write_binary_chunks_from_reader, write_rpc_response,
    write_rpc_response_chunked_header, write_rpc_response_with_binary, AetherRpcResponse, ApiError,
    ApiResult, FileDeleteRequest, FileDeleteResponse, FileEntry, FileListRequest, FileListResponse,
    FileReadRequest, FileReadResponse, FileStatRequest, FileStatResponse, FileWriteRequest,
    FileWriteResponse, RpcFrameError,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWrite, AsyncWriteExt};

/// Upper bound on a single `FileRead` payload (32 MiB raw -> ~42.7 MiB base64 < 64 MiB RPC frame cap).
pub const MAX_FILE_READ_BYTES: usize = 32 * 1024 * 1024;

pub(super) async fn file_read(req: FileReadRequest, base_cwd: &Path) -> ApiResult<FileReadResponse> {
    let target = resolve_path(&req.path, base_cwd)?;
    let mut file = tokio::fs::File::open(&target)
        .await
        .map_err(|e| map_io_err("read", &req.path, e))?;

    let meta = file
        .metadata()
        .await
        .map_err(|e| map_io_err("stat", &req.path, e))?;
    if meta.is_dir() {
        return Err(ApiError::invalid_argument(format!(
            "cannot read '{}' because it is a directory",
            req.path
        )));
    }

    if let Some(offset) = req.offset {
        file.seek(SeekFrom::Start(offset))
            .await
            .map_err(|e| map_io_err("seek", &req.path, e))?;
    }

    let cap = req
        .max_bytes
        .unwrap_or(MAX_FILE_READ_BYTES)
        .min(MAX_FILE_READ_BYTES);

    // Read up to `cap + 1` bytes to detect truncation accurately even on virtual `/proc` files.
    let mut buf = Vec::new();
    (&mut file)
        .take((cap as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .await
        .map_err(|e| map_io_err("read", &req.path, e))?;

    let truncated = if buf.len() > cap {
        buf.truncate(cap);
        true
    } else {
        false
    };

    Ok(FileReadResponse::from_bytes(req.path, &buf, truncated))
}

pub(super) async fn file_write(
    req: FileWriteRequest,
    base_cwd: &Path,
) -> ApiResult<FileWriteResponse> {
    let target = resolve_path(&req.path, base_cwd)?;
    let bytes = req.decode_bytes().map_err(|e| {
        ApiError::invalid_argument(format!("invalid base64 payload for '{}': {e}", req.path))
    })?;

    if let Ok(meta) = tokio::fs::metadata(&target).await {
        if meta.is_dir() {
            return Err(ApiError::invalid_argument(format!(
                "cannot write file '{}': target is an existing directory",
                req.path
            )));
        }
    }

    if let Some(parent) = target.parent() {
        if !parent.as_os_str().is_empty() {
            if req.create_dirs {
                tokio::fs::create_dir_all(parent)
                    .await
                    .map_err(|e| map_io_err("mkdir", &req.path, e))?;
            } else if !tokio::fs::try_exists(parent).await.unwrap_or(false) {
                return Err(ApiError::not_found(format!(
                    "parent directory of '{}' does not exist",
                    req.path
                )));
            }
        }
    }

    if req.append {
        let mut file = tokio::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&target)
            .await
            .map_err(|e| map_io_err("open", &req.path, e))?;
        file.write_all(&bytes)
            .await
            .map_err(|e| map_io_err("write", &req.path, e))?;
        file.flush()
            .await
            .map_err(|e| map_io_err("flush", &req.path, e))?;
    } else {
        tokio::fs::write(&target, &bytes)
            .await
            .map_err(|e| map_io_err("write", &req.path, e))?;
    }

    if let Some(mode) = req.mode {
        let perms = std::fs::Permissions::from_mode(mode & 0o7777);
        tokio::fs::set_permissions(&target, perms)
            .await
            .map_err(|e| map_io_err("chmod", &req.path, e))?;
    }

    Ok(FileWriteResponse {
        path: req.path,
        bytes_written: bytes.len() as u64,
    })
}

pub(super) async fn file_list(req: FileListRequest, base_cwd: &Path) -> ApiResult<FileListResponse> {
    let target = resolve_path(&req.path, base_cwd)?;
    let meta = tokio::fs::metadata(&target)
        .await
        .map_err(|e| map_io_err("list", &req.path, e))?;
    if !meta.is_dir() {
        return Err(ApiError::invalid_argument(format!(
            "cannot list '{}': not a directory",
            req.path
        )));
    }

    let mut rd = tokio::fs::read_dir(&target)
        .await
        .map_err(|e| map_io_err("read_dir", &req.path, e))?;

    let mut entries = Vec::new();
    while let Some(ent) = rd
        .next_entry()
        .await
        .map_err(|e| map_io_err("read_dir", &req.path, e))?
    {
        let entry_path = ent.path();
        let sym_meta = tokio::fs::symlink_metadata(&entry_path)
            .await
            .map_err(|e| map_io_err("lstat", &req.path, e))?;
        let is_symlink = sym_meta.file_type().is_symlink();
        let resolved_meta = if is_symlink {
            tokio::fs::metadata(&entry_path).await.ok()
        } else {
            None
        };
        let effective = resolved_meta.as_ref().unwrap_or(&sym_meta);
        let name = ent.file_name().to_string_lossy().to_string();
        let display_path = if req.path == "/" {
            format!("/{name}")
        } else {
            format!("{}/{name}", req.path.trim_end_matches('/'))
        };

        entries.push(FileEntry {
            name,
            path: display_path,
            is_dir: effective.is_dir(),
            is_symlink,
            size_bytes: effective.len(),
            mode: sym_meta.mode(),
            modified_at_ms: modified_at_ms(&sym_meta),
        });
    }

    entries.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(FileListResponse {
        path: req.path,
        entries,
    })
}

pub(super) async fn file_stat(req: FileStatRequest, base_cwd: &Path) -> ApiResult<FileStatResponse> {
    let target = resolve_path(&req.path, base_cwd)?;
    match tokio::fs::symlink_metadata(&target).await {
        Ok(sym_meta) => {
            let is_symlink = sym_meta.file_type().is_symlink();
            let resolved_meta = if is_symlink {
                tokio::fs::metadata(&target).await.ok()
            } else {
                None
            };
            let effective = resolved_meta.as_ref().unwrap_or(&sym_meta);
            Ok(FileStatResponse {
                path: req.path,
                exists: true,
                is_dir: effective.is_dir(),
                is_file: effective.is_file(),
                is_symlink,
                size_bytes: effective.len(),
                mode: sym_meta.mode(),
                uid: sym_meta.uid(),
                gid: sym_meta.gid(),
                modified_at_ms: modified_at_ms(&sym_meta),
            })
        }
        Err(e) if e.kind() == ErrorKind::NotFound || e.raw_os_error() == Some(libc::ENOENT) => {
            Ok(FileStatResponse {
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
            })
        }
        Err(e) => Err(map_io_err("stat", &req.path, e)),
    }
}

pub(super) async fn file_delete(
    req: FileDeleteRequest,
    base_cwd: &Path,
) -> ApiResult<FileDeleteResponse> {
    let target = resolve_path(&req.path, base_cwd)?;
    let sym_meta = match tokio::fs::symlink_metadata(&target).await {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound || e.raw_os_error() == Some(libc::ENOENT) => {
            return Ok(FileDeleteResponse {
                path: req.path,
                deleted: false,
            });
        }
        Err(e) => return Err(map_io_err("delete", &req.path, e)),
    };

    // `sym_meta.is_dir()` is false for symlinks to directories, so symlinks are unlinked via
    // `remove_file` without descending into their target directory.
    if sym_meta.is_dir() {
        if req.recursive {
            tokio::fs::remove_dir_all(&target)
                .await
                .map_err(|e| map_io_err("remove_dir_all", &req.path, e))?;
        } else {
            tokio::fs::remove_dir(&target)
                .await
                .map_err(|e| map_io_err("remove_dir", &req.path, e))?;
        }
    } else {
        tokio::fs::remove_file(&target)
            .await
            .map_err(|e| map_io_err("remove_file", &req.path, e))?;
    }

    Ok(FileDeleteResponse {
        path: req.path,
        deleted: true,
    })
}

/// Stream a `[json_len][bin_len]` or `BIN_LEN_CHUNKED` raw binary payload directly from `reader`
/// into `path` inside the sandbox with `O(1)` 64 KiB memory and zero Base64 decoding.
pub async fn file_write_raw_stream<R>(
    path: String,
    mode: Option<u32>,
    create_dirs: bool,
    append: bool,
    base_cwd: &Path,
    reader: &mut R,
    bin_len: u32,
) -> ApiResult<FileWriteResponse>
where
    R: AsyncRead + Unpin + ?Sized,
{
    let target = match resolve_path(&path, base_cwd) {
        Ok(t) => t,
        Err(err) => {
            let _ = drain_binary_payload(reader, bin_len).await;
            return Err(err);
        }
    };

    let mut pre_existed = false;
    if let Ok(meta) = tokio::fs::metadata(&target).await {
        if meta.is_dir() {
            let _ = drain_binary_payload(reader, bin_len).await;
            return Err(ApiError::invalid_argument(format!(
                "cannot write file '{path}': target is an existing directory"
            )));
        }
        pre_existed = true;
    }

    if let Some(parent) = target.parent() {
        if !parent.as_os_str().is_empty() {
            if create_dirs {
                if let Err(e) = tokio::fs::create_dir_all(parent).await {
                    let _ = drain_binary_payload(reader, bin_len).await;
                    return Err(map_io_err("mkdir", &path, e));
                }
            } else if !tokio::fs::try_exists(parent).await.unwrap_or(false) {
                let _ = drain_binary_payload(reader, bin_len).await;
                return Err(ApiError::not_found(format!(
                    "parent directory of '{path}' does not exist"
                )));
            }
        }
    }

    let open_res = if append {
        tokio::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&target)
            .await
    } else {
        tokio::fs::File::create(&target).await
    };
    let mut file = match open_res {
        Ok(f) => f,
        Err(e) => {
            let _ = drain_binary_payload(reader, bin_len).await;
            return Err(map_io_err("open", &path, e));
        }
    };

    let bytes_written = match copy_binary_payload(reader, bin_len, &mut file).await {
        Ok(n) => n,
        Err(RpcFrameError::Io(io_err)) => {
            drop(file);
            if !append && !pre_existed {
                let _ = tokio::fs::remove_file(&target).await;
            }
            return Err(map_io_err("write", &path, io_err));
        }
        Err(other) => {
            drop(file);
            if !append && !pre_existed {
                let _ = tokio::fs::remove_file(&target).await;
            }
            return Err(ApiError::invalid_argument(format!(
                "binary stream write failed for '{path}': {other}"
            )));
        }
    };

    file.flush().await.map_err(|e| map_io_err("flush", &path, e))?;
    drop(file);

    if let Some(m) = mode {
        let perms = std::fs::Permissions::from_mode(m & 0o7777);
        tokio::fs::set_permissions(&target, perms)
            .await
            .map_err(|e| map_io_err("chmod", &path, e))?;
    }

    Ok(FileWriteResponse {
        path,
        bytes_written,
    })
}

/// Read or stream raw file bytes directly into an `Aether` binary trailer (`[json_len][bin_len]`
/// or `BIN_LEN_CHUNKED` 64 KiB continuation chunks) without Base64 encoding.
pub async fn stream_file_read_raw<W>(
    path: String,
    offset: Option<u64>,
    max_bytes: Option<u64>,
    base_cwd: &Path,
    request_id: u64,
    writer: &mut W,
) -> Result<(), RpcFrameError>
where
    W: AsyncWrite + Unpin + ?Sized,
{
    let target = match resolve_path(&path, base_cwd) {
        Ok(t) => t,
        Err(err) => {
            return write_rpc_response(writer, request_id, AetherRpcResponse::Error(err)).await;
        }
    };
    let mut file = match tokio::fs::File::open(&target).await {
        Ok(f) => f,
        Err(e) => {
            return write_rpc_response(
                writer,
                request_id,
                AetherRpcResponse::Error(map_io_err("read", &path, e)),
            )
            .await;
        }
    };
    let meta = match file.metadata().await {
        Ok(m) => m,
        Err(e) => {
            return write_rpc_response(
                writer,
                request_id,
                AetherRpcResponse::Error(map_io_err("stat", &path, e)),
            )
            .await;
        }
    };
    if meta.is_dir() {
        return write_rpc_response(
            writer,
            request_id,
            AetherRpcResponse::Error(ApiError::invalid_argument(format!(
                "cannot read '{path}' because it is a directory"
            ))),
        )
        .await;
    }

    if let Some(off) = offset {
        if let Err(e) = file.seek(SeekFrom::Start(off)).await {
            return write_rpc_response(
                writer,
                request_id,
                AetherRpcResponse::Error(map_io_err("seek", &path, e)),
            )
            .await;
        }
    }

    // Bounded small/medium read (e.g. `POST /files/read` up to 32 MiB): read `cap + 1` bytes so
    // `truncated` is exact even on `/proc` virtual files where `st_size == 0`, and emit a single
    // `[json_len][bin_len]` binary trailer frame.
    if let Some(cap) = max_bytes.filter(|&c| c <= MAX_FILE_READ_BYTES as u64) {
        let cap_usize = cap as usize;
        let mut buf = Vec::new();
        if let Err(e) = (&mut file)
            .take(cap.saturating_add(1))
            .read_to_end(&mut buf)
            .await
        {
            return write_rpc_response(
                writer,
                request_id,
                AetherRpcResponse::Error(map_io_err("read", &path, e)),
            )
            .await;
        }
        let truncated = if buf.len() > cap_usize {
            buf.truncate(cap_usize);
            true
        } else {
            false
        };
        return write_rpc_response_with_binary(
            writer,
            request_id,
            AetherRpcResponse::FileReadRaw {
                path,
                size_bytes: buf.len() as u64,
                truncated,
            },
            &buf,
        )
        .await;
    }

    // Unlimited or multi-GiB raw streaming (`GET /files/raw`): stream directly in 64 KiB chunks
    // via `BIN_LEN_CHUNKED` with O(1) memory.
    let est_size = meta.len().saturating_sub(offset.unwrap_or(0));
    let (reported_size, truncated) = match max_bytes {
        Some(cap) if est_size > cap => (cap, true),
        Some(cap) => (est_size.min(cap), false),
        None => (est_size, false),
    };
    write_rpc_response_chunked_header(
        writer,
        request_id,
        AetherRpcResponse::FileReadRaw {
            path,
            size_bytes: reported_size,
            truncated,
        },
    )
    .await?;

    match max_bytes {
        Some(cap) => {
            let mut limited = (&mut file).take(cap);
            write_binary_chunks_from_reader(writer, &mut limited).await?;
        }
        None => {
            write_binary_chunks_from_reader(writer, &mut file).await?;
        }
    }
    Ok(())
}
