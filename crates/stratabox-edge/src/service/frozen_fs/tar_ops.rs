//! Confined `.tar.gz` directory packing and streaming (`download_tar` & `/files/tar_stream`)
//! for frozen containers.

use super::openat2::{
    fstat_empty_path, fstatat_nofollow, is_stat_dir, is_stat_lnk, is_stat_reg, open_root_dirfd,
    openat_dir_nofollow, openat_file_nofollow, os_to_cstring, readdir_entries, readlink_at,
    sys_openat2_in_root,
};
use super::{
    map_frozen_io_err, validate_and_relativize, MAX_FROZEN_TAR_COMPRESSED_BYTES,
    MAX_FROZEN_TAR_UNCOMPRESSED_BYTES,
};
use crate::state::ActiveOpGuard;
use axum::body::{Body, Bytes};
use std::ffi::CString;
use std::io::{self, ErrorKind, Write};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use stratabox_proto::{ApiError, ApiResult, DownloadTarResponse, BINARY_STREAM_CHUNK_BYTES};

trait OptionalCompLen {
    fn maybe_comp_len(&self) -> Option<usize>;
}

impl OptionalCompLen for Vec<u8> {
    fn maybe_comp_len(&self) -> Option<usize> {
        Some(self.len())
    }
}

struct BytesChunkSender {
    tx: tokio::sync::mpsc::Sender<io::Result<Bytes>>,
    buf: Vec<u8>,
}

impl BytesChunkSender {
    fn new(tx: tokio::sync::mpsc::Sender<io::Result<Bytes>>) -> Self {
        Self {
            tx,
            buf: Vec::with_capacity(BINARY_STREAM_CHUNK_BYTES),
        }
    }

    fn flush_remaining(&mut self) -> io::Result<()> {
        if !self.buf.is_empty() {
            let chunk =
                std::mem::replace(&mut self.buf, Vec::with_capacity(BINARY_STREAM_CHUNK_BYTES));
            self.tx.blocking_send(Ok(Bytes::from(chunk))).map_err(|_| {
                io::Error::new(
                    ErrorKind::BrokenPipe,
                    "HTTP tar stream consumer disconnected",
                )
            })?;
        }
        Ok(())
    }
}

impl OptionalCompLen for BytesChunkSender {
    fn maybe_comp_len(&self) -> Option<usize> {
        None
    }
}

impl Write for BytesChunkSender {
    fn write(&mut self, mut data: &[u8]) -> io::Result<usize> {
        let orig = data.len();
        while !data.is_empty() {
            let space = BINARY_STREAM_CHUNK_BYTES.saturating_sub(self.buf.len());
            let take = data.len().min(space);
            self.buf.extend_from_slice(&data[..take]);
            data = &data[take..];
            if self.buf.len() >= BINARY_STREAM_CHUNK_BYTES {
                self.flush_remaining()?;
            }
        }
        Ok(orig)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[allow(clippy::unnecessary_cast)]
fn fill_tar_header_from_stat(
    header: &mut tar::Header,
    st: &libc::stat,
    entry_type: tar::EntryType,
    size: u64,
) {
    header.set_entry_type(entry_type);
    header.set_size(size);
    header.set_mode((st.st_mode as u32) & 0o7777);
    header.set_uid(st.st_uid as u64);
    header.set_gid(st.st_gid as u64);
    header.set_mtime(st.st_mtime.max(0) as u64);
}

fn append_fd_dir_recursive_to_tar<W: Write + OptionalCompLen>(
    cur_dir_fd: BorrowedFd<'_>,
    rel_prefix: &Path,
    builder: &mut tar::Builder<flate2::write::GzEncoder<W>>,
    file_count: &mut u64,
    total_bytes: &mut u64,
    max_uncompressed_bytes: Option<u64>,
    max_compressed_bytes: Option<usize>,
) -> ApiResult<()> {
    let mut names = readdir_entries(cur_dir_fd)
        .map_err(|e| map_frozen_io_err("read_dir", &rel_prefix.to_string_lossy(), e))?;
    names.sort();

    for os_name in names {
        let Ok(c_name) = os_to_cstring(&os_name) else {
            continue;
        };
        let rel = if rel_prefix.as_os_str().is_empty() {
            PathBuf::from(&os_name)
        } else {
            rel_prefix.join(&os_name)
        };
        let sym_st = match fstatat_nofollow(cur_dir_fd, &c_name) {
            Ok(st) => st,
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => continue,
            Err(e) => return Err(map_frozen_io_err("lstat", &rel.to_string_lossy(), e)),
        };

        if is_stat_dir(&sym_st) {
            let mut header = tar::Header::new_gnu();
            fill_tar_header_from_stat(&mut header, &sym_st, tar::EntryType::Directory, 0);
            header.set_cksum();
            builder
                .append_data(&mut header, &rel, io::empty())
                .map_err(|e| {
                    ApiError::internal(format!(
                        "failed adding directory '{}' to tar: {e}",
                        rel.display()
                    ))
                })?;
            let sub_fd = match openat_dir_nofollow(cur_dir_fd, &c_name) {
                Ok(fd) => fd,
                Err(e) if e.raw_os_error() == Some(libc::ENOENT) => continue,
                Err(e) => return Err(map_frozen_io_err("open_dir", &rel.to_string_lossy(), e)),
            };
            append_fd_dir_recursive_to_tar(
                sub_fd.as_fd(),
                &rel,
                builder,
                file_count,
                total_bytes,
                max_uncompressed_bytes,
                max_compressed_bytes,
            )?;
        } else if is_stat_lnk(&sym_st) {
            let link_target = readlink_at(cur_dir_fd, &c_name)
                .map_err(|e| map_frozen_io_err("readlink", &rel.to_string_lossy(), e))?;
            let mut header = tar::Header::new_gnu();
            fill_tar_header_from_stat(&mut header, &sym_st, tar::EntryType::Symlink, 0);
            builder
                .append_link(&mut header, &rel, Path::new(&link_target))
                .map_err(|e| {
                    ApiError::internal(format!(
                        "failed adding symlink '{}' to tar: {e}",
                        rel.display()
                    ))
                })?;
            *file_count = file_count.saturating_add(1);
        } else if is_stat_reg(&sym_st) {
            let f_fd = match openat_file_nofollow(cur_dir_fd, &c_name) {
                Ok(fd) => fd,
                Err(e) if e.raw_os_error() == Some(libc::ENOENT) => continue,
                Err(e) => return Err(map_frozen_io_err("open", &rel.to_string_lossy(), e)),
            };
            let fst = fstat_empty_path(f_fd.as_fd())
                .map_err(|e| map_frozen_io_err("fstat", &rel.to_string_lossy(), e))?;
            if !is_stat_reg(&fst) {
                continue;
            }
            let file_len = fst.st_size.max(0) as u64;
            if let Some(cap) = max_uncompressed_bytes {
                if total_bytes.saturating_add(file_len) > cap {
                    return Err(ApiError::invalid_argument(format!(
                        "download_tar uncompressed content exceeds safety cap ({cap} bytes) at '{}'",
                        rel.display()
                    )));
                }
            }
            let mut std_file = std::fs::File::from(f_fd);
            builder.append_file(&rel, &mut std_file).map_err(|e| {
                ApiError::internal(format!(
                    "failed adding file '{}' to tar: {e}",
                    rel.display()
                ))
            })?;
            *file_count = file_count.saturating_add(1);
            *total_bytes = total_bytes.saturating_add(file_len);
        } else {
            continue;
        }

        if let (Some(max_comp), Some(cur_comp)) = (
            max_compressed_bytes,
            builder.get_ref().get_ref().maybe_comp_len(),
        ) {
            if cur_comp > max_comp {
                return Err(ApiError::invalid_argument(format!(
                    "download_tar compressed stream exceeds safety cap ({max_comp} bytes)"
                )));
            }
        }
    }

    Ok(())
}

fn open_frozen_source_dir_fd(merged_dir: &Path, source_dir: &str) -> ApiResult<OwnedFd> {
    let rel = validate_and_relativize(source_dir)?;
    let root_fd = open_root_dirfd(merged_dir)
        .map_err(|e| map_frozen_io_err("download_tar", source_dir, e))?;
    let c_rel = CString::new(rel.as_bytes())
        .map_err(|_| ApiError::invalid_argument("source_dir contains interior NUL byte"))?;

    let probe_fd = sys_openat2_in_root(root_fd.as_fd(), &c_rel, libc::O_PATH as u64, 0, 0)
        .map_err(|e| map_frozen_io_err("download_tar", source_dir, e))?;
    let st = fstat_empty_path(probe_fd.as_fd())
        .map_err(|e| map_frozen_io_err("download_tar", source_dir, e))?;
    if !is_stat_dir(&st) {
        return Err(ApiError::invalid_argument(format!(
            "cannot download_tar '{source_dir}': not a directory"
        )));
    }
    drop(probe_fd);

    sys_openat2_in_root(
        root_fd.as_fd(),
        &c_rel,
        (libc::O_RDONLY | libc::O_DIRECTORY) as u64,
        0,
        0,
    )
    .map_err(|e| map_frozen_io_err("download_tar", source_dir, e))
}

pub(crate) fn frozen_download_tar(
    merged_dir: &Path,
    source_dir: &str,
) -> ApiResult<DownloadTarResponse> {
    let dir_fd = open_frozen_source_dir_fd(merged_dir, source_dir)?;
    let encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    let mut builder = tar::Builder::new(encoder);
    builder.follow_symlinks(false);

    let mut file_count = 0u64;
    let mut total_bytes = 0u64;
    append_fd_dir_recursive_to_tar(
        dir_fd.as_fd(),
        Path::new(""),
        &mut builder,
        &mut file_count,
        &mut total_bytes,
        Some(MAX_FROZEN_TAR_UNCOMPRESSED_BYTES),
        Some(MAX_FROZEN_TAR_COMPRESSED_BYTES),
    )?;

    let encoder = builder
        .into_inner()
        .map_err(|e| ApiError::internal(format!("failed finalizing tar archive: {e}")))?;
    let gz_bytes = encoder
        .finish()
        .map_err(|e| ApiError::internal(format!("failed finalizing gzip stream: {e}")))?;
    if gz_bytes.len() > MAX_FROZEN_TAR_COMPRESSED_BYTES {
        return Err(ApiError::invalid_argument(format!(
            "download_tar '{source_dir}' compressed archive ({} bytes) exceeds safety cap ({MAX_FROZEN_TAR_COMPRESSED_BYTES} bytes)",
            gz_bytes.len()
        )));
    }

    Ok(DownloadTarResponse::from_tar_bytes(
        &gz_bytes,
        file_count,
        total_bytes,
    ))
}

pub(crate) fn open_frozen_tar_stream(
    merged_dir: &Path,
    source_dir: &str,
    active_guard: ActiveOpGuard,
) -> ApiResult<Body> {
    let dir_fd = open_frozen_source_dir_fd(merged_dir, source_dir)?;
    let (tx, rx) = tokio::sync::mpsc::channel::<io::Result<Bytes>>(4);

    tokio::task::spawn_blocking(move || {
        let _keep_active = active_guard;
        let err_tx = tx.clone();
        let run = || -> ApiResult<()> {
            let sender = BytesChunkSender::new(tx);
            let encoder = flate2::write::GzEncoder::new(sender, flate2::Compression::fast());
            let mut builder = tar::Builder::new(encoder);
            builder.follow_symlinks(false);
            let mut file_count = 0u64;
            let mut total_bytes = 0u64;
            append_fd_dir_recursive_to_tar(
                dir_fd.as_fd(),
                Path::new(""),
                &mut builder,
                &mut file_count,
                &mut total_bytes,
                None,
                None,
            )?;
            let encoder = builder
                .into_inner()
                .map_err(|e| ApiError::internal(format!("failed finalizing tar stream: {e}")))?;
            let mut sender = encoder
                .finish()
                .map_err(|e| ApiError::internal(format!("failed finalizing gzip stream: {e}")))?;
            sender.flush_remaining().map_err(|e| {
                ApiError::internal(format!("failed flushing final gzip chunk: {e}"))
            })?;
            Ok(())
        };
        if let Err(err) = run() {
            let _ = err_tx.blocking_send(Err(io::Error::other(err.message)));
        }
    });

    let out_stream =
        futures::stream::unfold(
            rx,
            |mut r| async move { r.recv().await.map(|item| (item, r)) },
        );
    Ok(Body::from_stream(out_stream))
}
