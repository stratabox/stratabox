//! Symlink-safe `.tar` / `.tar.gz` archive extraction and batch file writing.

use crate::fs_ops::basic::file_write;
use crate::fs_ops::path::{
    ensure_no_symlink_ancestors_under, map_io_err, resolve_path, sanitize_tar_rel_path,
};
use std::io::{Cursor, Read};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use stratabox_proto::{
    drain_binary_payload, read_binary_payload_to_vec, ApiError, ApiResult, BatchFileWriteRequest,
    BatchFileWriteResponse, MAX_RPC_FRAME_BYTES,
};
use tokio::io::AsyncRead;

pub(in crate::fs_ops) async fn file_batch_write(
    req: BatchFileWriteRequest,
    base_cwd: &Path,
) -> ApiResult<BatchFileWriteResponse> {
    let mut files_written = 0usize;
    let mut bytes_written = 0u64;

    for file_req in req.files {
        let resp = file_write(file_req, base_cwd).await?;
        files_written += 1;
        bytes_written = bytes_written.saturating_add(resp.bytes_written);
    }

    if let Some(tar_b64) = req.tar_b64 {
        use base64::engine::general_purpose::STANDARD as B64;
        use base64::Engine as _;
        let archive_bytes = B64.decode(&tar_b64).map_err(|e| {
            ApiError::invalid_argument(format!("invalid base64 tar payload: {e}"))
        })?;
        let raw_dest = req.dest_dir.as_deref().unwrap_or("/workspace");
        let dest_dir = resolve_path(raw_dest, base_cwd)?;

        let (tar_files, tar_bytes) =
            tokio::task::spawn_blocking(move || unpack_tar_safely(&archive_bytes, &dest_dir))
                .await
                .map_err(|e| ApiError::internal(format!("batch_write tar task join error: {e}")))??;

        files_written += tar_files;
        bytes_written = bytes_written.saturating_add(tar_bytes);
    }

    Ok(BatchFileWriteResponse {
        files_written,
        bytes_written,
    })
}

/// Extract a raw `.tar` or `.tar.gz` binary trailer into `dest_dir` without Base64 overhead.
pub async fn file_batch_write_tar_raw<R>(
    dest_dir: Option<&str>,
    base_cwd: &Path,
    reader: &mut R,
    bin_len: u32,
) -> ApiResult<BatchFileWriteResponse>
where
    R: AsyncRead + Unpin + ?Sized,
{
    let raw_dest = dest_dir.unwrap_or("/workspace");
    let resolved_dest = match resolve_path(raw_dest, base_cwd) {
        Ok(d) => d,
        Err(err) => {
            let _ = drain_binary_payload(reader, bin_len).await;
            return Err(err);
        }
    };
    let archive_bytes = read_binary_payload_to_vec(reader, bin_len, MAX_RPC_FRAME_BYTES)
        .await
        .map_err(|e| ApiError::invalid_argument(format!("failed reading binary tar payload: {e}")))?;

    let (files_written, bytes_written) =
        tokio::task::spawn_blocking(move || unpack_tar_safely(&archive_bytes, &resolved_dest))
            .await
            .map_err(|e| ApiError::internal(format!("batch_write_tar_raw join error: {e}")))??;

    Ok(BatchFileWriteResponse {
        files_written,
        bytes_written,
    })
}

fn unpack_tar_safely(archive_bytes: &[u8], dest_dir: &Path) -> ApiResult<(usize, u64)> {
    std::fs::create_dir_all(dest_dir)
        .map_err(|e| map_io_err("mkdir", &dest_dir.to_string_lossy(), e))?;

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
        let mut entry = entry_res
            .map_err(|e| ApiError::invalid_argument(format!("corrupt tar entry: {e}")))?;
        let raw_path = entry
            .path()
            .map_err(|e| ApiError::invalid_argument(format!("invalid tar entry path: {e}")))?
            .into_owned();
        let rel = sanitize_tar_rel_path(&raw_path)?;
        if rel.as_os_str().is_empty() {
            continue;
        }
        let out_path = dest_dir.join(&rel);
        let entry_type = entry.header().entry_type();
        let mode = entry.header().mode().ok();

        if entry_type.is_dir() {
            ensure_no_symlink_ancestors_under(dest_dir, &rel, true)?;
            std::fs::create_dir_all(&out_path)
                .map_err(|e| map_io_err("mkdir", &out_path.to_string_lossy(), e))?;
            if let Some(m) = mode {
                let _ = std::fs::set_permissions(
                    &out_path,
                    std::fs::Permissions::from_mode(m & 0o7777),
                );
            }
        } else if entry_type.is_file() {
            ensure_no_symlink_ancestors_under(dest_dir, &rel, false)?;
            if let Some(parent) = out_path.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| map_io_err("mkdir", &parent.to_string_lossy(), e))?;
            }
            if let Ok(existing) = std::fs::symlink_metadata(&out_path) {
                if existing.file_type().is_symlink() {
                    let _ = std::fs::remove_file(&out_path);
                }
            }
            let mut out_file = std::fs::File::create(&out_path)
                .map_err(|e| map_io_err("create", &out_path.to_string_lossy(), e))?;
            let n = std::io::copy(&mut entry, &mut out_file)
                .map_err(|e| map_io_err("write", &out_path.to_string_lossy(), e))?;
            if let Some(m) = mode {
                let _ = std::fs::set_permissions(
                    &out_path,
                    std::fs::Permissions::from_mode(m & 0o7777),
                );
            }
            files_written += 1;
            bytes_written = bytes_written.saturating_add(n);
        } else if entry_type.is_symlink() {
            ensure_no_symlink_ancestors_under(dest_dir, &rel, false)?;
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
            if let Some(parent) = out_path.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| map_io_err("mkdir", &parent.to_string_lossy(), e))?;
            }
            if std::fs::symlink_metadata(&out_path).is_ok() {
                let _ = std::fs::remove_file(&out_path);
            }
            std::os::unix::fs::symlink(&link_target, &out_path)
                .map_err(|e| map_io_err("symlink", &out_path.to_string_lossy(), e))?;
            files_written += 1;
        } else if entry_type.is_hard_link() {
            ensure_no_symlink_ancestors_under(dest_dir, &rel, false)?;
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
            ensure_no_symlink_ancestors_under(dest_dir, &clean_link, true)?;
            let link_src = dest_dir.join(&clean_link);
            if let Some(parent) = out_path.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| map_io_err("mkdir", &parent.to_string_lossy(), e))?;
            }
            if std::fs::symlink_metadata(&out_path).is_ok() {
                let _ = std::fs::remove_file(&out_path);
            }
            std::fs::hard_link(&link_src, &out_path)
                .map_err(|e| map_io_err("hard_link", &out_path.to_string_lossy(), e))?;
            files_written += 1;
        }
    }

    Ok((files_written, bytes_written))
}
