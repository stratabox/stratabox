//! Ordered incremental Firecracker memory snapshot chains, `FICLONE` CoW sparse cloning,
//! and sparse extent-aware diff merging.

use super::abi::FICLONE;
use super::server::UffdBacking;
use super::sparse::{measure_sparse_mem_file, SparseExtentMap};
use crate::common::proc_fs::sibling_temp_path;
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use stratabox_proto::error::{ApiError, ApiResult};

/// Ordered incremental Firecracker memory snapshot chain (`base_mem` + oldest-to-newest `diff_mems`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffSnapshotChain {
    pub base_mem: PathBuf,
    pub diff_mems: Vec<PathBuf>,
}

impl DiffSnapshotChain {
    pub fn new(base_mem: impl Into<PathBuf>, diff_mems: Vec<PathBuf>) -> Self {
        Self {
            base_mem: base_mem.into(),
            diff_mems,
        }
    }

    pub fn push_diff(&mut self, diff_mem: impl Into<PathBuf>) {
        self.diff_mems.push(diff_mem.into());
    }

    pub fn depth(&self) -> usize {
        self.diff_mems.len()
    }

    /// Convert directly into a zero-merge [`UffdBacking`].
    pub fn to_uffd_backing(&self) -> UffdBacking {
        if self.diff_mems.is_empty() {
            UffdBacking::FullFile(self.base_mem.clone())
        } else {
            UffdBacking::DiffChain {
                base_mem: self.base_mem.clone(),
                diff_mems: self.diff_mems.clone(),
            }
        }
    }

    /// Validate that `base_mem` and every `diff_mem` file exists on disk.
    pub fn validate(&self) -> ApiResult<()> {
        if !self.base_mem.is_file() {
            return Err(ApiError::not_found(format!(
                "base snapshot memory file not found: {}",
                self.base_mem.display()
            )));
        }
        for diff in &self.diff_mems {
            if !diff.is_file() {
                return Err(ApiError::not_found(format!(
                    "diff snapshot memory file not found: {}",
                    diff.display()
                )));
            }
        }
        Ok(())
    }

    /// Sum `SEEK_DATA` dirty bytes across all diff layers in this chain.
    pub fn total_dirty_bytes(&self) -> io::Result<u64> {
        let mut total = 0u64;
        for diff in &self.diff_mems {
            total = total.saturating_add(measure_sparse_mem_file(diff)?.data_bytes);
        }
        Ok(total)
    }

    /// Flatten this chain into a standalone sparse memory file at `dst_mem`.
    pub fn merge_into(&self, dst_mem: &Path) -> ApiResult<MergeStats> {
        merge_diff_into_base(&self.base_mem, &self.diff_mems, dst_mem)
    }
}

/// Statistics returned by [`merge_diff_into_base`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct MergeStats {
    pub logical_bytes: u64,
    pub used_reflink: bool,
    pub layers_merged: usize,
    pub extents_overlaid: usize,
    pub dirty_bytes_overlaid: u64,
    pub output_allocated_bytes: u64,
}

/// Merge `base_mem` plus oldest-to-newest `diff_mems` into a new standalone file at `dst_mem`.
pub fn merge_diff_into_base(
    base_mem: &Path,
    diff_mems: &[PathBuf],
    dst_mem: &Path,
) -> ApiResult<MergeStats> {
    if !base_mem.is_file() {
        return Err(ApiError::not_found(format!(
            "base snapshot memory file not found: {}",
            base_mem.display()
        )));
    }
    if let Some(parent) = dst_mem.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| {
                ApiError::internal(format!(
                    "failed creating destination directory {}: {e}",
                    parent.display()
                ))
            })?;
        }
    }

    let tmp_path = sibling_temp_path(dst_mem, "merge");
    let res = merge_diff_into_base_inner(base_mem, diff_mems, &tmp_path, dst_mem);
    if res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    res
}

fn merge_diff_into_base_inner(
    base_mem: &Path,
    diff_mems: &[PathBuf],
    tmp_path: &Path,
    dst_mem: &Path,
) -> ApiResult<MergeStats> {
    let used_reflink = clone_file_cow_sparse(base_mem, tmp_path).map_err(|e| {
        ApiError::internal(format!(
            "failed cloning base snapshot {} -> {}: {e}",
            base_mem.display(),
            tmp_path.display()
        ))
    })?;
    ensure_owner_writable(tmp_path).map_err(|e| {
        ApiError::internal(format!(
            "failed ensuring owner-write permission on merged snapshot staging file {}: {e}",
            tmp_path.display()
        ))
    })?;

    let dst_file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(tmp_path)
        .map_err(|e| {
            ApiError::internal(format!(
                "failed opening merged snapshot staging file {}: {e}",
                tmp_path.display()
            ))
        })?;

    let mut logical_bytes = dst_file
        .metadata()
        .map_err(|e| ApiError::internal(format!("failed statting merged snapshot: {e}")))?
        .len();

    let mut buf = vec![0u8; 256 * 1024];
    let mut extents_overlaid = 0usize;
    let mut dirty_bytes_overlaid = 0u64;

    for diff_path in diff_mems {
        let diff_file = File::open(diff_path).map_err(|e| {
            ApiError::not_found(format!(
                "failed opening diff snapshot layer {}: {e}",
                diff_path.display()
            ))
        })?;
        let diff_len = diff_file
            .metadata()
            .map_err(|e| {
                ApiError::internal(format!(
                    "failed statting diff snapshot {}: {e}",
                    diff_path.display()
                ))
            })?
            .len();

        if diff_len > logical_bytes {
            dst_file.set_len(diff_len).map_err(|e| {
                ApiError::internal(format!("failed extending merged snapshot file: {e}"))
            })?;
            logical_bytes = diff_len;
        }

        let extent_map =
            SparseExtentMap::from_fd(diff_file.as_raw_fd(), diff_len).map_err(|e| {
                ApiError::internal(format!(
                    "failed scanning sparse extents of {}: {e}",
                    diff_path.display()
                ))
            })?;

        for ext in extent_map.extents() {
            copy_range_pread_pwrite(&diff_file, &dst_file, ext.start, ext.end, &mut buf).map_err(
                |e| {
                    ApiError::internal(format!(
                        "failed overlaying extent [{}, {}) from {}: {e}",
                        ext.start,
                        ext.end,
                        diff_path.display()
                    ))
                },
            )?;
            extents_overlaid += 1;
            dirty_bytes_overlaid = dirty_bytes_overlaid.saturating_add(ext.len());
        }
    }

    let output_allocated_bytes = dst_file
        .metadata()
        .map(|m| m.blocks().saturating_mul(512))
        .unwrap_or(0);
    drop(dst_file);

    fs::rename(tmp_path, dst_mem).map_err(|e| {
        ApiError::internal(format!(
            "failed atomically committing merged snapshot {}: {e}",
            dst_mem.display()
        ))
    })?;

    Ok(MergeStats {
        logical_bytes,
        used_reflink,
        layers_merged: diff_mems.len(),
        extents_overlaid,
        dirty_bytes_overlaid,
        output_allocated_bytes,
    })
}

fn copy_range_pread_pwrite(
    src: &File,
    dst: &File,
    start: u64,
    end: u64,
    buf: &mut [u8],
) -> io::Result<()> {
    let mut off = start;
    while off < end {
        let want = ((end - off) as usize).min(buf.len());
        let n = src.read_at(&mut buf[..want], off)?;
        if n == 0 {
            break;
        }
        let mut written = 0usize;
        while written < n {
            let w = dst.write_at(&buf[written..n], off + written as u64)?;
            if w == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "write_at returned 0 bytes during sparse overlay",
                ));
            }
            written += w;
        }
        off += n as u64;
    }
    Ok(())
}

/// Clone `src` to `dst` using `FICLONE` zero-copy CoW reflink, falling back to a sparse-preserving
/// extent copy if the filesystem does not support reflinks (`EOPNOTSUPP` / `EXDEV` / `EINVAL`).
pub fn clone_file_cow_sparse(src: &Path, dst: &Path) -> io::Result<bool> {
    if let Some(parent) = dst.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let src_file = File::open(src)?;
    let src_meta = src_file.metadata()?;
    let src_len = src_meta.len();
    let src_mode = src_meta.permissions().mode();

    let tmp_path = sibling_temp_path(dst, "cow");
    let res = (|| -> io::Result<bool> {
        let dst_file = OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&tmp_path)?;

        let rc = unsafe {
            libc::ioctl(
                dst_file.as_raw_fd(),
                FICLONE as libc::Ioctl,
                src_file.as_raw_fd(),
            )
        };
        let used_reflink = if rc == 0 {
            true
        } else {
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(
                    libc::EOPNOTSUPP
                    | libc::EXDEV
                    | libc::EINVAL
                    | libc::ENOSYS
                    | libc::EPERM
                    | libc::EBADF
                    | libc::ENOTTY,
                ) => {
                    dst_file.set_len(src_len)?;
                    let extents = SparseExtentMap::from_fd(src_file.as_raw_fd(), src_len)?;
                    let mut buf = vec![0u8; 256 * 1024];
                    for ext in extents.extents() {
                        copy_range_pread_pwrite(
                            &src_file, &dst_file, ext.start, ext.end, &mut buf,
                        )?;
                    }
                    false
                }
                _ => return Err(err),
            }
        };

        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(src_mode & 0o7777));
        drop(dst_file);
        fs::rename(&tmp_path, dst)?;
        Ok(used_reflink)
    })();

    if res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    res
}

/// Clone a writable disk template (`rwdisk` / `dockerdisk`) for a newly cloned sandbox using
/// `FICLONE` CoW reflink with automatic sparse-preserving copy fallback.
pub fn clone_disk_cow(src_disk: &Path, dst_disk: &Path) -> io::Result<()> {
    let _ = clone_file_cow_sparse(src_disk, dst_disk)?;
    ensure_owner_writable(dst_disk)?;
    Ok(())
}

fn ensure_owner_writable(path: &Path) -> io::Result<()> {
    let mode = fs::metadata(path)?.permissions().mode() & 0o7777;
    if (mode & 0o200) == 0 {
        fs::set_permissions(path, fs::Permissions::from_mode(mode | 0o200))?;
    }
    Ok(())
}
