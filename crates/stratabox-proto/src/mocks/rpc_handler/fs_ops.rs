//! File and raw binary-trailer (`FileWriteRaw`, `FileReadRaw`, `DownloadTarRaw`, `FileOp`)
//! handlers for `MockSandboxRuntime` Aether RPC streams.

use crate::error::ApiError;
use crate::mocks::runtime::MockSandboxEntry;
use crate::mocks::storage::scan_mock_upper_dir;
use crate::mocks::tar_codec::{pack_mock_dir_to_targz_bytes, unpack_mock_plain_tar};
use crate::models::{
    BatchFileWriteResponse, FileDeleteResponse, FileEntry, FileListResponse, FileReadResponse,
    FileStatResponse, FileWriteResponse, ListModifiedFilesResponse,
};
use crate::rpc::{
    copy_binary_payload, drain_binary_payload, finish_binary_chunks, write_binary_chunk,
    write_binary_chunks_from_reader, write_rpc_response, write_rpc_response_chunked_header,
    write_rpc_response_with_binary, AetherRpcResponse, FileOpRequest, FileOpResponse,
};
use std::io::SeekFrom;
use std::path::{Path, PathBuf};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWrite, AsyncWriteExt};

pub(super) async fn handle_mock_file_write_raw<R>(
    entry: &MockSandboxEntry,
    reader: &mut R,
    bin_len: u32,
    path: String,
    mode: Option<u32>,
    create_dirs: bool,
    append: bool,
) -> AetherRpcResponse
where
    R: AsyncRead + Unpin,
{
    if path.is_empty() || path.contains('\0') {
        let _ = drain_binary_payload(reader, bin_len).await;
        return AetherRpcResponse::Error(ApiError::invalid_argument(
            "file path must be non-empty and contain no NUL bytes",
        ));
    }
    let rel = path.trim_start_matches('/');
    let target = entry.merged_dir.join(rel);
    if let Ok(meta) = tokio::fs::metadata(&target).await {
        if meta.is_dir() {
            let _ = drain_binary_payload(reader, bin_len).await;
            return AetherRpcResponse::Error(ApiError::invalid_argument(format!(
                "cannot write file '{path}': target is an existing directory"
            )));
        }
    }
    if let Some(parent) = target.parent() {
        if create_dirs {
            if let Err(e) = tokio::fs::create_dir_all(parent).await {
                let _ = drain_binary_payload(reader, bin_len).await;
                return AetherRpcResponse::Error(ApiError::internal(e.to_string()));
            }
        } else if !tokio::fs::try_exists(parent).await.unwrap_or(false) {
            let _ = drain_binary_payload(reader, bin_len).await;
            return AetherRpcResponse::Error(ApiError::not_found(format!(
                "parent directory of '{path}' does not exist"
            )));
        }
    }

    let file_res = if append {
        tokio::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&target)
            .await
    } else {
        tokio::fs::File::create(&target).await
    } ;
    let mut out_file = match file_res {
        Ok(f) => f,
        Err(e) => {
            let _ = drain_binary_payload(reader, bin_len).await;
            return AetherRpcResponse::Error(ApiError::internal(e.to_string()));
        }
    };

    let written = match copy_binary_payload(reader, bin_len, &mut out_file).await {
        Ok(n) => n,
        Err(err) => {
            drop(out_file);
            if !append {
                let _ = tokio::fs::remove_file(&target).await;
            }
            return AetherRpcResponse::Error(ApiError::invalid_argument(format!(
                "streamed file write aborted for '{path}': {err}"
            )));
        }
    };
    let _ = out_file.flush().await;
    drop(out_file);

    #[cfg(unix)]
    if let Some(m) = mode {
        use std::os::unix::fs::PermissionsExt;
        let _ = tokio::fs::set_permissions(&target, std::fs::Permissions::from_mode(m & 0o7777))
            .await;
    }

    let upper_target = entry.upper_dir.join(rel);
    if let Some(parent) = upper_target.parent() {
        let _ = tokio::fs::create_dir_all(parent).await;
    }
    let _ = tokio::fs::copy(&target, &upper_target).await;

    AetherRpcResponse::FileOp(FileOpResponse::Write(FileWriteResponse {
        path,
        bytes_written: written,
    }))
}

pub(super) async fn handle_mock_file_read_raw<W>(
    entry: &MockSandboxEntry,
    writer: &mut W,
    request_id: u64,
    path: String,
    offset: Option<u64>,
    max_bytes: Option<u64>,
) -> Result<(), crate::rpc::RpcFrameError>
where
    W: AsyncWrite + Unpin,
{
    if path.is_empty() || path.contains('\0') {
        return write_rpc_response(
            writer,
            request_id,
            AetherRpcResponse::Error(ApiError::invalid_argument(
                "file path must be non-empty and contain no NUL bytes",
            )),
        )
        .await;
    }
    let target = entry.merged_dir.join(path.trim_start_matches('/'));
    let mut file = match tokio::fs::File::open(&target).await {
        Ok(f) => f,
        Err(e) => {
            let api_err = if e.kind() == std::io::ErrorKind::NotFound {
                ApiError::not_found(e.to_string())
            } else {
                ApiError::internal(e.to_string())
            };
            return write_rpc_response(writer, request_id, AetherRpcResponse::Error(api_err)).await;
        }
    };
    let meta = match file.metadata().await {
        Ok(m) => m,
        Err(e) => {
            return write_rpc_response(
                writer,
                request_id,
                AetherRpcResponse::Error(ApiError::internal(e.to_string())),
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

    let start = offset.unwrap_or(0);
    if start > 0 {
        let _ = file.seek(SeekFrom::Start(start)).await;
    }
    let avail = meta.len().saturating_sub(start);
    let (to_send, truncated) = match max_bytes {
        Some(cap) if avail > cap => (cap, true),
        Some(cap) => (avail.min(cap), false),
        None => (avail, false),
    };

    write_rpc_response_chunked_header(
        writer,
        request_id,
        AetherRpcResponse::FileReadRaw {
            path,
            size_bytes: to_send,
            truncated,
        },
    )
    .await?;
    let mut limited = (&mut file).take(to_send);
    write_binary_chunks_from_reader(writer, &mut limited).await?;
    Ok(())
}

pub(super) async fn handle_mock_download_tar_raw<W>(
    entry: &MockSandboxEntry,
    writer: &mut W,
    request_id: u64,
    source_dir: String,
    max_uncompressed_bytes: Option<u64>,
    max_compressed_bytes: Option<usize>,
) -> Result<(), crate::rpc::RpcFrameError>
where
    W: AsyncWrite + Unpin,
{
    if source_dir.is_empty() || source_dir.contains('\0') {
        return write_rpc_response(
            writer,
            request_id,
            AetherRpcResponse::Error(ApiError::invalid_argument(
                "source_dir must be non-empty and contain no NUL bytes",
            )),
        )
        .await;
    }
    let rel = source_dir.trim_start_matches('/');
    let mut clean = PathBuf::new();
    for comp in Path::new(rel).components() {
        match comp {
            std::path::Component::Normal(p) => clean.push(p),
            std::path::Component::CurDir | std::path::Component::RootDir => {}
            std::path::Component::ParentDir | std::path::Component::Prefix(_) => {
                return write_rpc_response(
                    writer,
                    request_id,
                    AetherRpcResponse::Error(ApiError::invalid_argument(format!(
                        "disallowed path traversal in source_dir '{source_dir}'"
                    ))),
                )
                .await;
            }
        }
    }
    let mut target = if clean.as_os_str().is_empty() {
        entry.merged_dir.clone()
    } else {
        entry.merged_dir.join(&clean)
    };
    if source_dir == "/.stratabox/upper" && !target.exists() {
        target = entry.upper_dir.clone();
    }
    match pack_mock_dir_to_targz_bytes(&target, &source_dir) {
        Ok((gz_bytes, file_count, total_bytes)) => {
            if let Some(cap) = max_uncompressed_bytes {
                if total_bytes > cap {
                    return write_rpc_response(
                        writer,
                        request_id,
                        AetherRpcResponse::Error(ApiError::invalid_argument(format!(
                            "download_tar '{source_dir}' uncompressed bytes ({total_bytes}) exceed safety cap ({cap})"
                        ))),
                    )
                    .await;
                }
            }
            if let Some(cap) = max_compressed_bytes {
                if gz_bytes.len() > cap {
                    return write_rpc_response(
                        writer,
                        request_id,
                        AetherRpcResponse::Error(ApiError::invalid_argument(format!(
                            "download_tar '{source_dir}' compressed bytes ({}) exceed safety cap ({cap})",
                            gz_bytes.len()
                        ))),
                    )
                    .await;
                }
            }
            if max_compressed_bytes.is_none() {
                write_rpc_response_chunked_header(
                    writer,
                    request_id,
                    AetherRpcResponse::DownloadTarRaw {
                        file_count,
                        total_bytes,
                    },
                )
                .await?;
                for chunk in gz_bytes.chunks(64 * 1024) {
                    write_binary_chunk(writer, chunk).await?;
                }
                finish_binary_chunks(writer).await
            } else {
                write_rpc_response_with_binary(
                    writer,
                    request_id,
                    AetherRpcResponse::DownloadTarRaw {
                        file_count,
                        total_bytes,
                    },
                    &gz_bytes,
                )
                .await
            }
        }
        Err(err) => write_rpc_response(writer, request_id, AetherRpcResponse::Error(err)).await,
    }
}

pub(super) async fn handle_mock_file_op(
    entry: &MockSandboxEntry,
    fop: FileOpRequest,
) -> AetherRpcResponse {
    match fop {
        FileOpRequest::Write(w) => {
            let bytes = match w.decode_bytes() {
                Ok(b) => b,
                Err(e) => return AetherRpcResponse::Error(ApiError::invalid_argument(e.to_string())),
            };
            let rel = w.path.trim_start_matches('/');
            let target = entry.merged_dir.join(rel);
            if let Some(parent) = target.parent() {
                let _ = tokio::fs::create_dir_all(parent).await;
            }
            if let Err(e) = tokio::fs::write(&target, &bytes).await {
                return AetherRpcResponse::Error(ApiError::internal(e.to_string()));
            }
            let upper_target = entry.upper_dir.join(rel);
            if let Some(parent) = upper_target.parent() {
                let _ = tokio::fs::create_dir_all(parent).await;
            }
            let _ = tokio::fs::write(&upper_target, &bytes).await;
            AetherRpcResponse::FileOp(FileOpResponse::Write(FileWriteResponse {
                path: w.path,
                bytes_written: bytes.len() as u64,
            }))
        }
        FileOpRequest::BatchWrite(batch) => {
            let mut files_written = 0usize;
            let mut bytes_written = 0u64;
            for w in &batch.files {
                let bytes = match w.decode_bytes() {
                    Ok(b) => b,
                    Err(e) => {
                        return AetherRpcResponse::Error(ApiError::invalid_argument(e.to_string()))
                    }
                };
                let rel = w.path.trim_start_matches('/');
                for base in [&entry.merged_dir, &entry.upper_dir] {
                    let target = base.join(rel);
                    if let Some(parent) = target.parent() {
                        let _ = tokio::fs::create_dir_all(parent).await;
                    }
                    if let Err(e) = tokio::fs::write(&target, &bytes).await {
                        return AetherRpcResponse::Error(ApiError::internal(e.to_string()));
                    }
                }
                files_written += 1;
                bytes_written = bytes_written.saturating_add(bytes.len() as u64);
            }
            if let Some(raw_tar) = match batch.decode_tar() {
                Ok(opt) => opt,
                Err(e) => return AetherRpcResponse::Error(ApiError::invalid_argument(e.to_string())),
            } {
                let dest_rel = batch
                    .dest_dir
                    .as_deref()
                    .unwrap_or("/workspace")
                    .trim_start_matches('/');
                match unpack_mock_plain_tar(&raw_tar, dest_rel, &entry.merged_dir, &entry.upper_dir)
                {
                    Ok((f, b)) => {
                        files_written += f;
                        bytes_written = bytes_written.saturating_add(b);
                    }
                    Err(err) => return AetherRpcResponse::Error(err),
                }
            }
            AetherRpcResponse::FileOp(FileOpResponse::BatchWrite(BatchFileWriteResponse {
                files_written,
                bytes_written,
            }))
        }
        FileOpRequest::Read(r) => {
            let target = entry.merged_dir.join(r.path.trim_start_matches('/'));
            match tokio::fs::read(&target).await {
                Ok(bytes) => AetherRpcResponse::FileOp(FileOpResponse::Read(
                    FileReadResponse::from_bytes(r.path, &bytes, false),
                )),
                Err(e) => AetherRpcResponse::Error(ApiError::not_found(e.to_string())),
            }
        }
        FileOpRequest::List(l) => {
            let target = entry.merged_dir.join(l.path.trim_start_matches('/'));
            let mut entries = Vec::new();
            if let Ok(mut rd) = tokio::fs::read_dir(&target).await {
                while let Ok(Some(ent)) = rd.next_entry().await {
                    if let Ok(meta) = ent.metadata().await {
                        let name = ent.file_name().to_string_lossy().to_string();
                        entries.push(FileEntry {
                            path: format!("{}/{}", l.path.trim_end_matches('/'), name),
                            name,
                            is_dir: meta.is_dir(),
                            is_symlink: meta.file_type().is_symlink(),
                            size_bytes: meta.len(),
                            mode: 0o644,
                            modified_at_ms: 0,
                        });
                    }
                }
            }
            AetherRpcResponse::FileOp(FileOpResponse::List(FileListResponse {
                path: l.path,
                entries,
            }))
        }
        FileOpRequest::Stat(s) => {
            let target = entry.merged_dir.join(s.path.trim_start_matches('/'));
            match tokio::fs::metadata(&target).await {
                Ok(meta) => AetherRpcResponse::FileOp(FileOpResponse::Stat(FileStatResponse {
                    path: s.path,
                    exists: true,
                    is_dir: meta.is_dir(),
                    is_file: meta.is_file(),
                    is_symlink: meta.file_type().is_symlink(),
                    size_bytes: meta.len(),
                    mode: 0o644,
                    uid: 0,
                    gid: 0,
                    modified_at_ms: 0,
                })),
                Err(_) => AetherRpcResponse::FileOp(FileOpResponse::Stat(FileStatResponse {
                    path: s.path,
                    exists: false,
                    is_dir: false,
                    is_file: false,
                    is_symlink: false,
                    size_bytes: 0,
                    mode: 0,
                    uid: 0,
                    gid: 0,
                    modified_at_ms: 0,
                })),
            }
        }
        FileOpRequest::Delete(d) => {
            let rel = d.path.trim_start_matches('/');
            let target = entry.merged_dir.join(rel);
            let res = if d.recursive {
                tokio::fs::remove_dir_all(&target).await
            } else {
                tokio::fs::remove_file(&target).await
            };
            let upper_target = entry.upper_dir.join(rel);
            if d.recursive {
                let _ = tokio::fs::remove_dir_all(&upper_target).await;
            } else {
                let _ = tokio::fs::remove_file(&upper_target).await;
            }
            AetherRpcResponse::FileOp(FileOpResponse::Delete(FileDeleteResponse {
                path: d.path,
                deleted: res.is_ok(),
            }))
        }
        FileOpRequest::ListModified { upper_dir } => {
            let candidate = PathBuf::from(&upper_dir);
            let scan_root = if candidate.exists() {
                candidate
            } else {
                entry.upper_dir.clone()
            };
            match scan_mock_upper_dir(&scan_root, &entry.lower_dirs) {
                Ok(files) => AetherRpcResponse::FileOp(FileOpResponse::ModifiedFiles(
                    ListModifiedFilesResponse { files },
                )),
                Err(err) => AetherRpcResponse::Error(err),
            }
        }
    }
}
