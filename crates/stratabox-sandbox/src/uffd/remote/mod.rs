//! Cross-node 256 KiB chunked snapshot store (`SharedDir`, native S3 HTTP `Range` with shared
//! `stratabox_proto::sigv4` AWS SigV4 signing, and zero-config Peer-Edge HTTP `Range` fallback),
//! sparse chunk exporter/materializer, and [`RemoteChunkedBacking`] for lazy `UffdServer` paging.

mod materialize;
mod s3_client;
mod transport;
#[cfg(test)]
mod tests;

pub use materialize::{
    export_disk_to_chunk_manifest, export_sparse_file_to_blob, materialize_sparse_file_from_chunks,
};
pub use s3_client::S3SnapshotClient;
pub use transport::RemoteSnapshotBackend;

use crate::common::proc_fs::sibling_temp_path;
use dashmap::DashMap;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc, OnceLock};
use stratabox_proto::crypto::sha256_hex;
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::models::{SnapshotChunkEntry, SnapshotChunkManifest};
use stratabox_proto::traits::RemoteChunkFetcher;

fn fallback_uffd_tokio_handle() -> &'static tokio::runtime::Handle {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .thread_name("stratabox-uffd-fetch")
            .build()
            .expect("build background Tokio runtime for UFFD chunk fetching")
    })
    .handle()
}

/// On-demand 256 KiB remote chunk backing with local chunk caching and singleflight deduplication
/// for [`crate::uffd::UffdServer`].
pub struct RemoteChunkedBacking {
    snapshot_id: String,
    logical_bytes: u64,
    chunk_size: u64,
    verify_sha256: bool,
    chunks_by_idx: HashMap<u64, SnapshotChunkEntry>,
    mem_cache: DashMap<u64, Arc<Vec<u8>>>,
    inflight: DashMap<u64, Arc<Mutex<()>>>,
    local_cache_dir: Option<PathBuf>,
    fetcher: Arc<dyn RemoteChunkFetcher>,
    rt_handle: tokio::runtime::Handle,
    pub remote_chunks_fetched: AtomicU64,
    pub cache_hits: AtomicU64,
    pub bytes_fetched: AtomicU64,
}

impl std::fmt::Debug for RemoteChunkedBacking {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteChunkedBacking")
            .field("snapshot_id", &self.snapshot_id)
            .field("logical_bytes", &self.logical_bytes)
            .field("chunk_size", &self.chunk_size)
            .field("populated_chunks", &self.chunks_by_idx.len())
            .finish()
    }
}

impl RemoteChunkedBacking {
    pub fn new(
        manifest: &SnapshotChunkManifest,
        fetcher: Arc<dyn RemoteChunkFetcher>,
        local_cache_dir: Option<PathBuf>,
        verify_sha256: bool,
    ) -> ApiResult<Self> {
        let chunk_size = u64::from(manifest.chunk_size.max(4096));
        if let Some(ref dir) = local_cache_dir {
            fs::create_dir_all(dir).map_err(|e| {
                ApiError::internal(format!(
                    "failed creating UFFD chunk cache dir {}: {e}",
                    dir.display()
                ))
            })?;
        }
        let mut chunks_by_idx = HashMap::with_capacity(manifest.chunks.len());
        for c in &manifest.chunks {
            chunks_by_idx.insert(c.chunk_index, c.clone());
        }
        let rt_handle = tokio::runtime::Handle::try_current()
            .unwrap_or_else(|_| fallback_uffd_tokio_handle().clone());

        Ok(Self {
            snapshot_id: manifest.info.snapshot_id.clone(),
            logical_bytes: manifest.info.mem_size_bytes,
            chunk_size,
            verify_sha256,
            chunks_by_idx,
            mem_cache: DashMap::new(),
            inflight: DashMap::new(),
            local_cache_dir,
            fetcher,
            rt_handle,
            remote_chunks_fetched: AtomicU64::new(0),
            cache_hits: AtomicU64::new(0),
            bytes_fetched: AtomicU64::new(0),
        })
    }

    #[inline]
    pub fn logical_bytes(&self) -> u64 {
        self.logical_bytes
    }

    #[inline]
    pub fn chunk_size(&self) -> u64 {
        self.chunk_size
    }

    #[inline]
    pub fn chunk_entry(&self, chunk_idx: u64) -> Option<&SnapshotChunkEntry> {
        self.chunks_by_idx.get(&chunk_idx)
    }

    /// Synchronously resolve a 256 KiB chunk for the `UffdServer` fault loop:
    /// - Returns `Ok(None)` immediately if `chunk_idx` is a sparse hole (zero network RTT).
    /// - Returns cached `Arc<Vec<u8>>` on L1 memory or L2 disk chunk cache hit.
    /// - Coalesces concurrent faults on the same `chunk_idx` via singleflight mutex and fetches
    ///   `Range: bytes=blob_offset..blob_offset+len-1` once over `fetcher`.
    pub fn get_or_fetch_chunk_sync(&self, chunk_idx: u64) -> ApiResult<Option<Arc<Vec<u8>>>> {
        let Some(entry) = self.chunks_by_idx.get(&chunk_idx) else {
            return Ok(None);
        };

        if let Some(hit) = self.mem_cache.get(&chunk_idx) {
            self.cache_hits.fetch_add(1, Ordering::Relaxed);
            return Ok(Some(Arc::clone(hit.value())));
        }

        let lock = self
            .inflight
            .entry(chunk_idx)
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone();
        let _sf_guard = lock.lock();

        if let Some(hit) = self.mem_cache.get(&chunk_idx) {
            self.cache_hits.fetch_add(1, Ordering::Relaxed);
            return Ok(Some(Arc::clone(hit.value())));
        }

        if let Some(ref dir) = self.local_cache_dir {
            let disk_path = dir.join(format!("chunk-{chunk_idx:08}.bin"));
            if let Ok(bytes) = fs::read(&disk_path) {
                if bytes.len() == entry.len as usize {
                    let arc = Arc::new(bytes);
                    self.mem_cache.insert(chunk_idx, Arc::clone(&arc));
                    self.cache_hits.fetch_add(1, Ordering::Relaxed);
                    return Ok(Some(arc));
                }
            }
        }

        let fetcher = Arc::clone(&self.fetcher);
        let snap_id = self.snapshot_id.clone();
        let blob_off = entry.blob_offset;
        let want_len = u64::from(entry.len);
        let (tx, rx) = mpsc::sync_channel::<ApiResult<Vec<u8>>>(1);

        self.rt_handle.spawn(async move {
            let res = fetcher
                .fetch_range(&snap_id, "mem.blob", blob_off, want_len)
                .await;
            let _ = tx.send(res);
        });

        let data = rx
            .recv()
            .map_err(|_| ApiError::internal("UFFD remote chunk fetch task cancelled"))??;

        if data.len() != entry.len as usize {
            return Err(ApiError::internal(format!(
                "short UFFD chunk read (idx={chunk_idx}): expected {}, got {}",
                entry.len,
                data.len()
            )));
        }

        if self.verify_sha256 {
            let got_sha = sha256_hex(&data);
            if got_sha != entry.sha256 {
                return Err(ApiError::internal(format!(
                    "SHA-256 mismatch on UFFD chunk {chunk_idx}: expected {}, got {got_sha}",
                    entry.sha256
                )));
            }
        }

        if let Some(ref dir) = self.local_cache_dir {
            let disk_path = dir.join(format!("chunk-{chunk_idx:08}.bin"));
            let tmp = sibling_temp_path(&disk_path, "uchk");
            if fs::write(&tmp, &data).is_ok() {
                let _ = fs::rename(&tmp, &disk_path);
            } else {
                let _ = fs::remove_file(&tmp);
            }
        }

        self.remote_chunks_fetched.fetch_add(1, Ordering::Relaxed);
        self.bytes_fetched
            .fetch_add(data.len() as u64, Ordering::Relaxed);

        let arc = Arc::new(data);
        self.mem_cache.insert(chunk_idx, Arc::clone(&arc));
        Ok(Some(arc))
    }
}
