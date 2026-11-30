//! Batch file writes, safe tar/tar.gz extraction, and pure-Rust directory `.tar.gz` export.

mod unpack;

pub use unpack::file_batch_write_tar_raw;
pub(super) use unpack::file_batch_write;

use super::path::{map_io_err, resolve_path};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use stratabox_proto::{
    abort_binary_chunks, finish_binary_chunks, write_binary_chunk, write_rpc_response,
    write_rpc_response_chunked_header, write_rpc_response_with_binary, AetherRpcResponse, ApiError,
    ApiResult, DownloadTarResponse, RpcFrameError, BINARY_STREAM_CHUNK_BYTES,
};
use tokio::io::AsyncWrite;

/// Upper bound on total uncompressed regular-file bytes packed by [`download_tar`] (128 MiB).
pub const MAX_DOWNLOAD_TAR_UNCOMPRESSED_BYTES: u64 = 128 * 1024 * 1024;

/// Upper bound on compressed `.tar.gz` bytes produced by [`download_tar`] (~46 MiB compressed ->
/// ~61.3 MiB base64, below the 64 MiB RPC frame cap).
pub const MAX_DOWNLOAD_TAR_COMPRESSED_BYTES: usize = 46 * 1024 * 1024;

/// Recursively pack `source_dir` into a gzip-compressed `.tar.gz` archive (base64-encoded in
/// [`DownloadTarResponse::tar_b64`]) without requiring external `tar` or `gzip` binaries.
///
/// Preserves regular files, directories, symlinks (without following them), and UNIX mode bits,
/// enforcing [`MAX_DOWNLOAD_TAR_UNCOMPRESSED_BYTES`] and [`MAX_DOWNLOAD_TAR_COMPRESSED_BYTES`].
pub async fn download_tar(source_dir: &str, base_cwd: &Path) -> ApiResult<DownloadTarResponse> {
    let target = resolve_path(source_dir, base_cwd)?;
    let display = source_dir.to_string();
    tokio::task::spawn_blocking(move || {
        pack_dir_to_targz(
            &target,
            &display,
            MAX_DOWNLOAD_TAR_UNCOMPRESSED_BYTES,
            MAX_DOWNLOAD_TAR_COMPRESSED_BYTES,
        )
    })
    .await
    .map_err(|e| ApiError::internal(format!("download_tar task join error: {e}")))?
}

pub(super) fn pack_dir_to_targz(
    source_dir: &Path,
    raw_display: &str,
    max_uncompressed_bytes: u64,
    max_compressed_bytes: usize,
) -> ApiResult<DownloadTarResponse> {
    let (gz_bytes, file_count, total_bytes) = pack_dir_to_targz_bytes(
        source_dir,
        raw_display,
        max_uncompressed_bytes,
        max_compressed_bytes,
    )?;
    Ok(DownloadTarResponse::from_tar_bytes(
        &gz_bytes,
        file_count,
        total_bytes,
    ))
}

pub(super) fn pack_dir_to_targz_bytes(
    source_dir: &Path,
    raw_display: &str,
    max_uncompressed_bytes: u64,
    max_compressed_bytes: usize,
) -> ApiResult<(Vec<u8>, u64, u64)> {
    let root_meta =
        std::fs::metadata(source_dir).map_err(|e| map_io_err("download_tar", raw_display, e))?;
    if !root_meta.is_dir() {
        return Err(ApiError::invalid_argument(format!(
            "cannot download_tar '{raw_display}': not a directory"
        )));
    }

    let encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    let mut builder = tar::Builder::new(encoder);
    builder.follow_symlinks(false);

    let mut file_count = 0u64;
    let mut total_bytes = 0u64;

    append_dir_recursive_to_tar(
        source_dir,
        Path::new(""),
        &mut builder,
        &mut file_count,
        &mut total_bytes,
        Some(max_uncompressed_bytes),
        Some(max_compressed_bytes),
    )?;

    let encoder = builder
        .into_inner()
        .map_err(|e| ApiError::internal(format!("failed finalizing tar archive: {e}")))?;
    let gz_bytes = encoder
        .finish()
        .map_err(|e| ApiError::internal(format!("failed finalizing gzip stream: {e}")))?;

    if gz_bytes.len() > max_compressed_bytes {
        return Err(ApiError::invalid_argument(format!(
            "download_tar '{raw_display}' compressed archive ({} bytes) exceeds safety cap ({max_compressed_bytes} bytes)",
            gz_bytes.len()
        )));
    }

    Ok((gz_bytes, file_count, total_bytes))
}

struct ChunkChannelWriter {
    tx: tokio::sync::mpsc::Sender<Vec<u8>>,
    buf: Vec<u8>,
}

impl ChunkChannelWriter {
    fn new(tx: tokio::sync::mpsc::Sender<Vec<u8>>) -> Self {
        Self {
            tx,
            buf: Vec::with_capacity(BINARY_STREAM_CHUNK_BYTES),
        }
    }

    fn flush_remaining(&mut self) -> std::io::Result<()> {
        if !self.buf.is_empty() {
            let chunk = std::mem::replace(
                &mut self.buf,
                Vec::with_capacity(BINARY_STREAM_CHUNK_BYTES),
            );
            self.tx.blocking_send(chunk).map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "tar stream receiver disconnected",
                )
            })?;
        }
        Ok(())
    }
}

impl Write for ChunkChannelWriter {
    fn write(&mut self, mut data: &[u8]) -> std::io::Result<usize> {
        let orig_len = data.len();
        while !data.is_empty() {
            let space = BINARY_STREAM_CHUNK_BYTES.saturating_sub(self.buf.len());
            let take = data.len().min(space);
            self.buf.extend_from_slice(&data[..take]);
            data = &data[take..];
            if self.buf.len() >= BINARY_STREAM_CHUNK_BYTES {
                self.flush_remaining()?;
            }
        }
        Ok(orig_len)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Pack `source_dir` into `.tar.gz` and transmit via raw binary trailer (either bounded single
/// trailer for `POST /files/download_tar` or unlimited `O(1)`-RAM 64 KiB streaming for `GET /files/tar_stream`).
pub async fn stream_download_tar_raw<W>(
    source_dir: String,
    base_cwd: &Path,
    max_uncompressed_bytes: Option<u64>,
    max_compressed_bytes: Option<usize>,
    request_id: u64,
    writer: &mut W,
) -> Result<(), RpcFrameError>
where
    W: AsyncWrite + Unpin + ?Sized,
{
    let target = match resolve_path(&source_dir, base_cwd) {
        Ok(t) => t,
        Err(err) => {
            return write_rpc_response(writer, request_id, AetherRpcResponse::Error(err)).await;
        }
    };

    // Bounded mode (`POST /files/download_tar`): preserve exact `file_count` / `total_bytes` metadata
    // and safety caps, transmitting the `.tar.gz` bytes in the binary trailer with zero Base64.
    if let (Some(max_uncomp), Some(max_comp)) = (max_uncompressed_bytes, max_compressed_bytes) {
        let disp = source_dir.clone();
        let packed = tokio::task::spawn_blocking(move || {
            pack_dir_to_targz_bytes(&target, &disp, max_uncomp, max_comp)
        })
        .await
        .map_err(|e| RpcFrameError::Io(std::io::Error::other(e.to_string())))?;

        return match packed {
            Ok((gz_bytes, file_count, total_bytes)) => {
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
            Err(err) => {
                write_rpc_response(writer, request_id, AetherRpcResponse::Error(err)).await
            }
        };
    }

    // Unlimited `O(1)`-RAM streaming mode (`GET /files/tar_stream`): validate root directory first
    // so `404` / `400` errors return cleanly before beginning the chunked stream.
    match tokio::fs::metadata(&target).await {
        Ok(meta) if !meta.is_dir() => {
            return write_rpc_response(
                writer,
                request_id,
                AetherRpcResponse::Error(ApiError::invalid_argument(format!(
                    "cannot download_tar '{source_dir}': not a directory"
                ))),
            )
            .await;
        }
        Err(e) => {
            return write_rpc_response(
                writer,
                request_id,
                AetherRpcResponse::Error(map_io_err("download_tar", &source_dir, e)),
            )
            .await;
        }
        Ok(_) => {}
    }

    write_rpc_response_chunked_header(
        writer,
        request_id,
        AetherRpcResponse::DownloadTarRaw {
            file_count: 0,
            total_bytes: 0,
        },
    )
    .await?;

    let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(4);
    let producer = tokio::task::spawn_blocking(move || -> ApiResult<()> {
        let chan_writer = ChunkChannelWriter::new(tx);
        let encoder = flate2::write::GzEncoder::new(chan_writer, flate2::Compression::fast());
        let mut builder = tar::Builder::new(encoder);
        builder.follow_symlinks(false);
        let mut file_count = 0u64;
        let mut total_bytes = 0u64;
        append_dir_recursive_to_tar(
            &target,
            Path::new(""),
            &mut builder,
            &mut file_count,
            &mut total_bytes,
            max_uncompressed_bytes,
            None,
        )?;
        let encoder = builder
            .into_inner()
            .map_err(|e| ApiError::internal(format!("failed finalizing tar stream: {e}")))?;
        let mut chan_writer = encoder
            .finish()
            .map_err(|e| ApiError::internal(format!("failed finalizing gzip stream: {e}")))?;
        chan_writer
            .flush_remaining()
            .map_err(|e| ApiError::internal(format!("failed flushing final gzip chunk: {e}")))?;
        Ok(())
    });

    while let Some(chunk) = rx.recv().await {
        write_binary_chunk(writer, &chunk).await?;
    }

    match producer.await {
        Ok(Ok(())) => finish_binary_chunks(writer).await,
        Ok(Err(api_err)) => abort_binary_chunks(writer, &api_err.message).await,
        Err(join_err) => abort_binary_chunks(writer, &join_err.to_string()).await,
    }
}

trait OptionalCompressedLen {
    fn maybe_compressed_len(&self) -> Option<usize>;
}

impl OptionalCompressedLen for Vec<u8> {
    fn maybe_compressed_len(&self) -> Option<usize> {
        Some(self.len())
    }
}

impl OptionalCompressedLen for ChunkChannelWriter {
    fn maybe_compressed_len(&self) -> Option<usize> {
        None
    }
}

fn append_dir_recursive_to_tar<W: Write + OptionalCompressedLen>(
    cur_dir: &Path,
    rel_prefix: &Path,
    builder: &mut tar::Builder<flate2::write::GzEncoder<W>>,
    file_count: &mut u64,
    total_bytes: &mut u64,
    max_uncompressed_bytes: Option<u64>,
    max_compressed_bytes: Option<usize>,
) -> ApiResult<()> {
    let mut entries = Vec::new();
    let rd = std::fs::read_dir(cur_dir)
        .map_err(|e| map_io_err("read_dir", &cur_dir.to_string_lossy(), e))?;
    for item in rd {
        let ent = item.map_err(|e| map_io_err("read_dir", &cur_dir.to_string_lossy(), e))?;
        entries.push(ent);
    }
    entries.sort_by_key(|e| e.file_name());

    for ent in entries {
        let full_path = ent.path();
        let name = ent.file_name();
        let rel = if rel_prefix.as_os_str().is_empty() {
            PathBuf::from(&name)
        } else {
            rel_prefix.join(&name)
        };

        let sym_meta = match std::fs::symlink_metadata(&full_path) {
            Ok(m) => m,
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => return Err(map_io_err("lstat", &full_path.to_string_lossy(), e)),
        };

        let ftype = sym_meta.file_type();
        if ftype.is_dir() {
            let mut header = tar::Header::new_gnu();
            header.set_metadata_in_mode(&sym_meta, tar::HeaderMode::Complete);
            header.set_entry_type(tar::EntryType::Directory);
            header.set_size(0);
            builder
                .append_data(&mut header, &rel, std::io::empty())
                .map_err(|e| {
                    ApiError::internal(format!(
                        "failed adding directory '{}' to tar: {e}",
                        rel.display()
                    ))
                })?;
            append_dir_recursive_to_tar(
                &full_path,
                &rel,
                builder,
                file_count,
                total_bytes,
                max_uncompressed_bytes,
                max_compressed_bytes,
            )?;
        } else if ftype.is_symlink() {
            let link_target = std::fs::read_link(&full_path)
                .map_err(|e| map_io_err("read_link", &full_path.to_string_lossy(), e))?;
            let mut header = tar::Header::new_gnu();
            header.set_metadata_in_mode(&sym_meta, tar::HeaderMode::Complete);
            header.set_entry_type(tar::EntryType::Symlink);
            header.set_size(0);
            builder
                .append_link(&mut header, &rel, &link_target)
                .map_err(|e| {
                    ApiError::internal(format!(
                        "failed adding symlink '{}' to tar: {e}",
                        rel.display()
                    ))
                })?;
            *file_count = file_count.saturating_add(1);
        } else if ftype.is_file() {
            // Open with `O_NOFOLLOW` to prevent TOCTOU symlink swaps between `lstat` and `open`.
            let mut file = match std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&full_path)
            {
                Ok(f) => f,
                Err(e) if e.kind() == ErrorKind::NotFound => continue,
                Err(e) => return Err(map_io_err("open", &full_path.to_string_lossy(), e)),
            };
            let fmeta = file
                .metadata()
                .map_err(|e| map_io_err("fstat", &full_path.to_string_lossy(), e))?;
            if !fmeta.is_file() {
                continue;
            }
            let file_len = fmeta.len();
            if let Some(max_uncomp) = max_uncompressed_bytes {
                if total_bytes.saturating_add(file_len) > max_uncomp {
                    return Err(ApiError::invalid_argument(format!(
                        "download_tar uncompressed content exceeds safety cap ({max_uncomp} bytes) at '{}'",
                        rel.display()
                    )));
                }
            }
            builder.append_file(&rel, &mut file).map_err(|e| {
                ApiError::internal(format!("failed adding file '{}' to tar: {e}", rel.display()))
            })?;
            *file_count = file_count.saturating_add(1);
            *total_bytes = total_bytes.saturating_add(file_len);
        } else {
            // Skip sockets, FIFOs, and device nodes so archive creation never blocks on special files.
            continue;
        }

        if let (Some(max_comp), Some(cur_comp)) =
            (max_compressed_bytes, builder.get_ref().get_ref().maybe_compressed_len())
        {
            if cur_comp > max_comp {
                return Err(ApiError::invalid_argument(format!(
                    "download_tar compressed stream exceeds safety cap ({max_comp} bytes)"
                )));
            }
        }
    }

    Ok(())
}
