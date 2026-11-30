//! FUSE virtual `--blobdev` file handler and RAII lifecycle owner for `ChunkedBackingStore`.

use super::core::{BackingStoreCore, ChunkedLayerManifest};
use crate::fs_util::remove_any_entry;
use crate::fuse_dev::{FuseServer, FuseVirtualFile};
use parking_lot::Mutex;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use stratabox_proto::constants::ON_DEMAND_CHUNK_BYTES;
use stratabox_proto::error::ApiResult;
use uuid::Uuid;

/// Prepared local paths for mounting a multi-device EROFS layer (`meta.erofs` + live FUSE `--blobdev`).
#[derive(Debug, Clone)]
pub struct PrefetchedMultiDevLayer {
    pub manifest: ChunkedLayerManifest,
    pub local_meta_erofs: PathBuf,
    /// Path to the live FUSE virtual `--blobdev` file serving 256 KiB chunks on demand to kernel EROFS.
    pub local_sparse_blob: PathBuf,
}

/// Read-only virtual `--blobdev` file served via `/dev/fuse` (`FOPEN_DIRECT_IO` enabled).
pub(super) struct ChunkedFuseBlob {
    pub(super) core: Arc<BackingStoreCore>,
    pub(super) blob_id: String,
    pub(super) total_bytes: u64,
}

impl FuseVirtualFile for ChunkedFuseBlob {
    fn size_bytes(&self) -> u64 {
        self.total_bytes
    }

    fn is_writable(&self) -> bool {
        false
    }

    fn direct_io(&self) -> bool {
        true
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, i32> {
        if offset >= self.total_bytes || buf.is_empty() {
            return Ok(0);
        }
        let end = offset
            .saturating_add(buf.len() as u64)
            .min(self.total_bytes);
        let want = (end - offset) as usize;

        let first_chunk = (offset / (ON_DEMAND_CHUNK_BYTES as u64)) as u32;
        let last_chunk = ((end - 1) / (ON_DEMAND_CHUNK_BYTES as u64)) as u32;

        let mut cursor = 0usize;
        for chunk_idx in first_chunk..=last_chunk {
            let chunk_start = u64::from(chunk_idx) * (ON_DEMAND_CHUNK_BYTES as u64);
            let chunk_end = (chunk_start + (ON_DEMAND_CHUNK_BYTES as u64)).min(self.total_bytes);
            let ov_start = offset.max(chunk_start);
            let ov_end = end.min(chunk_end);
            if ov_start >= ov_end {
                continue;
            }
            let in_chunk_off = (ov_start - chunk_start) as usize;
            let slice_len = (ov_end - ov_start) as usize;
            let dst = &mut buf[cursor..cursor + slice_len];

            let got = self
                .core
                .read_chunk_subrange(&self.blob_id, chunk_idx, in_chunk_off, dst)
                .map_err(|_| libc::EIO)?;
            if got < slice_len {
                dst[got..].fill(0);
            }
            cursor += slice_len;
        }

        debug_assert_eq!(cursor, want);
        Ok(cursor)
    }
}

/// RAII owner of `ChunkedBackingStore`'s lazily-started `FuseServer`.
///
/// Kept separate from `BackingStoreCore` so `ChunkedFuseBlob -> Arc<BackingStoreCore>` never forms
/// an `Arc` reference cycle; dropping all external `ChunkedBackingStore` handles unmounts FUSE and
/// joins worker threads deterministically.
pub(super) struct BackingFuseLifecycle {
    fuse_base_dir: PathBuf,
    server: Mutex<Option<Arc<FuseServer>>>,
}

impl BackingFuseLifecycle {
    pub(super) fn new(ext4_mount_cache_dir: &Path) -> Self {
        let fuse_base_dir = ext4_mount_cache_dir.join(format!("fuse-{}", Uuid::new_v4().simple()));
        Self {
            fuse_base_dir,
            server: Mutex::new(None),
        }
    }

    pub(super) fn ensure_server(&self) -> ApiResult<Arc<FuseServer>> {
        let mut guard = self.server.lock();
        if let Some(existing) = guard.as_ref() {
            return Ok(Arc::clone(existing));
        }
        let srv = FuseServer::mount(&self.fuse_base_dir, true)?;
        *guard = Some(Arc::clone(&srv));
        Ok(srv)
    }

    pub(super) fn unregister_file(&self, name: &str) {
        if let Some(srv) = self.server.lock().as_ref() {
            srv.unregister_file(name);
        }
    }

    pub(super) fn shutdown_if_idle(&self) -> bool {
        let mut guard = self.server.lock();
        if let Some(srv) = guard.as_ref() {
            if srv.try_shutdown_if_idle() {
                *guard = None;
                return true;
            }
            false
        } else {
            true
        }
    }

    pub(super) fn shutdown_force(&self) {
        if let Some(srv) = self.server.lock().take() {
            srv.shutdown();
        }
        let _ = remove_any_entry(&self.fuse_base_dir);
    }
}

impl Drop for BackingFuseLifecycle {
    fn drop(&mut self) {
        if let Some(srv) = self.server.lock().take() {
            srv.shutdown();
        }
        let _ = remove_any_entry(&self.fuse_base_dir);
    }
}
