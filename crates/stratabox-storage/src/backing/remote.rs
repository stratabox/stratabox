//! Remote chunk & manifest storage backend abstraction (`RemoteChunkBackend`) and local/3FS
//! filesystem implementation (`LocalDirBackend`).

mod contiguous;
#[cfg(test)]
mod tests;

use super::core::{ChunkedBlobManifest};
use crate::fs_util::sanitize_relative_path;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use stratabox_proto::error::{ApiError, ApiResult};
use uuid::Uuid;

/// Pluggable remote object & 256 KiB chunk backend backing [`super::ChunkedBackingStore`].
///
/// Implementations must be safe to invoke from synchronous threads (such as `/dev/fuse` worker
/// threads) as well as inside `tokio` async / `spawn_blocking` tasks without panicking.
pub trait RemoteChunkBackend: Send + Sync {
    /// Human-readable backend driver identifier (`"local_dir"` or `"s3_range"`).
    fn backend_kind(&self) -> &'static str;

    /// Underlying filesystem root when backed by a local or shared 3FS directory (`None` for S3).
    fn local_dir(&self) -> Option<&Path> {
        None
    }

    /// Check whether object `key` exists, returning `Ok(Some(size_bytes))` when present or
    /// `Ok(None)` when absent (`404 Not Found` / `ENOENT`).
    fn head_object(&self, key: &str) -> ApiResult<Option<u64>>;

    /// Fetch the entire payload of object `key` (`ApiError::NotFound` if missing).
    fn get_object(&self, key: &str) -> ApiResult<Vec<u8>>;

    /// Fetch byte range `[offset .. offset + length)` of object `key` (`Range: bytes=start-end`).
    fn get_range(&self, key: &str, offset: u64, length: usize) -> ApiResult<Vec<u8>>;

    /// Atomically upload/overwrite object `key` with `data`.
    fn put_object(&self, key: &str, data: &[u8]) -> ApiResult<()>;

    /// Upload local file `path` to object `key`, returning the uploaded byte length.
    fn put_file(&self, key: &str, path: &Path) -> ApiResult<u64> {
        let bytes = fs::read(path).map_err(|e| {
            ApiError::internal(format!(
                "failed reading local file {} for upload to {key}: {e}",
                path.display()
            ))
        })?;
        let len = bytes.len() as u64;
        self.put_object(key, &bytes)?;
        Ok(len)
    }

    /// Atomically create object `key` only if it does not already exist in remote storage.
    ///
    /// Returns `Ok(true)` if this caller won and created `key`, or `Ok(false)` if `key` was
    /// already present (enabling lock-free multi-node convergence on OCI layer manifests).
    fn put_object_if_absent(&self, key: &str, data: &[u8]) -> ApiResult<bool>;

    /// Publish a raw binary blob file (`data.blob` or VM `ext4` image) into 256 KiB-indexed
    /// remote storage and write its `blobs/<blob_slug>/blob_manifest.json`.
    fn publish_blob_file(
        &self,
        blob_slug: &str,
        blob_id: &str,
        blob_path: &Path,
    ) -> ApiResult<ChunkedBlobManifest>;

    /// Publish an ordered sequence of pre-sliced 256 KiB chunks (used by incremental CoW VM block
    /// snapshot delta export) and write `blobs/<blob_slug>/blob_manifest.json`.
    fn publish_blob_chunks(
        &self,
        blob_slug: &str,
        blob_id: &str,
        chunks: &[Vec<u8>],
    ) -> ApiResult<ChunkedBlobManifest>;

    /// Fetch 256 KiB chunk `chunk_idx` of `blob_slug` (`blob_id`) from remote storage.
    fn fetch_blob_chunk(
        &self,
        blob_slug: &str,
        blob_id: &str,
        chunk_idx: u32,
        expected_len: Option<usize>,
    ) -> ApiResult<Vec<u8>>;
}

/// Local / shared-3FS directory implementation of [`RemoteChunkBackend`].
#[derive(Debug, Clone)]
pub struct LocalDirBackend {
    pub(super) root_dir: PathBuf,
    pub(super) contiguous_blobs: bool,
}

impl LocalDirBackend {
    /// Initialize a directory-backed remote store under `root_dir`.
    pub fn new(root_dir: impl Into<PathBuf>) -> ApiResult<Self> {
        let root_dir = root_dir.into();
        for sub in ["blobs", "layers", "archives", "block_snapshots"] {
            fs::create_dir_all(root_dir.join(sub))
                .map_err(|e| ApiError::internal(format!("mkdir remote {sub}: {e}")))?;
        }
        Ok(Self {
            root_dir,
            contiguous_blobs: false,
        })
    }

    /// Configure whether published blobs are stored as a single contiguous `blobs/<slug>/data.blob`
    /// file (`true`, matching S3/HTTP Range object layout) or individual `chunk_XXXXXX.bin` files (`false`).
    pub fn with_contiguous_blobs(mut self, contiguous: bool) -> Self {
        self.contiguous_blobs = contiguous;
        self
    }

    /// Returns `true` when this backend writes single-file contiguous `data.blob` objects.
    pub const fn contiguous_blobs(&self) -> bool {
        self.contiguous_blobs
    }

    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    fn resolve_key(&self, key: &str) -> ApiResult<PathBuf> {
        let rel = sanitize_relative_path(key)?;
        if rel.as_os_str().is_empty() {
            return Err(ApiError::invalid_argument(
                "remote object key must not be empty",
            ));
        }
        Ok(self.root_dir.join(rel))
    }
}

impl RemoteChunkBackend for LocalDirBackend {
    fn backend_kind(&self) -> &'static str {
        "local_dir"
    }

    fn local_dir(&self) -> Option<&Path> {
        Some(&self.root_dir)
    }

    fn head_object(&self, key: &str) -> ApiResult<Option<u64>> {
        let path = self.resolve_key(key)?;
        match fs::metadata(&path) {
            Ok(m) if m.is_file() => Ok(Some(m.len())),
            Ok(_) => Ok(None),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(ApiError::internal(format!(
                "stat remote object {}: {e}",
                path.display()
            ))),
        }
    }

    fn get_object(&self, key: &str) -> ApiResult<Vec<u8>> {
        let path = self.resolve_key(key)?;
        fs::read(&path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                ApiError::not_found(format!(
                    "remote object {key:?} not found at {}",
                    path.display()
                ))
            } else {
                ApiError::internal(format!("read remote object {}: {e}", path.display()))
            }
        })
    }

    fn get_range(&self, key: &str, offset: u64, length: usize) -> ApiResult<Vec<u8>> {
        if length == 0 {
            return Ok(Vec::new());
        }
        let path = self.resolve_key(key)?;
        let file = File::open(&path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                ApiError::not_found(format!(
                    "remote object {key:?} not found at {}",
                    path.display()
                ))
            } else {
                ApiError::internal(format!("open remote object {}: {e}", path.display()))
            }
        })?;
        let file_len = file
            .metadata()
            .map_err(|e| ApiError::internal(e.to_string()))?
            .len();
        if offset >= file_len {
            return Ok(Vec::new());
        }
        let to_read = ((file_len - offset) as usize).min(length);
        let mut buf = vec![0u8; to_read];
        file.read_exact_at(&mut buf, offset).map_err(|e| {
            ApiError::internal(format!(
                "pread remote object {} at offset {offset} len {to_read}: {e}",
                path.display()
            ))
        })?;
        Ok(buf)
    }

    fn put_object(&self, key: &str, data: &[u8]) -> ApiResult<()> {
        let path = self.resolve_key(key)?;
        let parent = path
            .parent()
            .ok_or_else(|| ApiError::internal("missing parent for remote key"))?;
        fs::create_dir_all(parent)
            .map_err(|e| ApiError::internal(format!("mkdir {}: {e}", parent.display())))?;

        let tmp = parent.join(format!(
            ".{}.tmp.{}",
            path.file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| "obj".into()),
            Uuid::new_v4().simple()
        ));
        fs::write(&tmp, data)
            .map_err(|e| ApiError::internal(format!("write {}: {e}", tmp.display())))?;
        fs::rename(&tmp, &path).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            ApiError::internal(format!(
                "rename {} -> {}: {e}",
                tmp.display(),
                path.display()
            ))
        })
    }

    fn put_file(&self, key: &str, src_path: &Path) -> ApiResult<u64> {
        let dst_path = self.resolve_key(key)?;
        let parent = dst_path
            .parent()
            .ok_or_else(|| ApiError::internal("missing parent for remote key"))?;
        fs::create_dir_all(parent)
            .map_err(|e| ApiError::internal(format!("mkdir {}: {e}", parent.display())))?;

        let tmp = parent.join(format!(
            ".{}.tmp.{}",
            dst_path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| "obj".into()),
            Uuid::new_v4().simple()
        ));
        let copied = fs::copy(src_path, &tmp).map_err(|e| {
            ApiError::internal(format!(
                "copy {} -> {}: {e}",
                src_path.display(),
                tmp.display()
            ))
        })?;
        fs::rename(&tmp, &dst_path).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            ApiError::internal(format!(
                "rename {} -> {}: {e}",
                tmp.display(),
                dst_path.display()
            ))
        })?;
        Ok(copied)
    }

    fn put_object_if_absent(&self, key: &str, data: &[u8]) -> ApiResult<bool> {
        let path = self.resolve_key(key)?;
        if path.exists() {
            return Ok(false);
        }
        let parent = path
            .parent()
            .ok_or_else(|| ApiError::internal("missing parent for remote key"))?;
        fs::create_dir_all(parent)
            .map_err(|e| ApiError::internal(format!("mkdir {}: {e}", parent.display())))?;

        let tmp = parent.join(format!(
            ".{}.if_absent.{}",
            path.file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| "obj".into()),
            Uuid::new_v4().simple()
        ));
        {
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp)
                .map_err(|e| ApiError::internal(format!("create temp {}: {e}", tmp.display())))?;
            f.write_all(data)
                .map_err(|e| ApiError::internal(format!("write temp {}: {e}", tmp.display())))?;
            f.sync_data()
                .map_err(|e| ApiError::internal(format!("sync temp {}: {e}", tmp.display())))?;
        }

        // `hard_link(tmp, path)` fails atomically with `AlreadyExists` if another node/process
        // created `path` first, never overwriting an existing file.
        let res = match fs::hard_link(&tmp, &path) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
            Err(e) => Err(ApiError::internal(format!(
                "atomic link {} -> {}: {e}",
                tmp.display(),
                path.display()
            ))),
        };
        let _ = fs::remove_file(&tmp);
        res
    }

    fn publish_blob_file(
        &self,
        blob_slug: &str,
        blob_id: &str,
        blob_path: &Path,
    ) -> ApiResult<ChunkedBlobManifest> {
        if self.contiguous_blobs {
            self.publish_blob_file_contiguous(blob_slug, blob_id, blob_path)
        } else {
            self.publish_blob_file_chunked(blob_slug, blob_id, blob_path)
        }
    }

    fn publish_blob_chunks(
        &self,
        blob_slug: &str,
        blob_id: &str,
        chunks: &[Vec<u8>],
    ) -> ApiResult<ChunkedBlobManifest> {
        if self.contiguous_blobs {
            self.publish_blob_chunks_contiguous(blob_slug, blob_id, chunks)
        } else {
            self.publish_blob_chunks_chunked(blob_slug, blob_id, chunks)
        }
    }

    fn fetch_blob_chunk(
        &self,
        blob_slug: &str,
        blob_id: &str,
        chunk_idx: u32,
        expected_len: Option<usize>,
    ) -> ApiResult<Vec<u8>> {
        self.fetch_blob_chunk_impl(blob_slug, blob_id, chunk_idx, expected_len)
    }
}
