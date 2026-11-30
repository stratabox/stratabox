//! Lock-free atomic storage telemetry counters for on-demand chunk loading, L2 cache hits,
//! metadata prefetches, and local write volume.

use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering};
use stratabox_proto::traits::StorageStats;

/// Rich point-in-time snapshot of `stratabox-storage` I/O & lifecycle counters.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetailedStorageStats {
    /// Total bytes read from simulated remote 3FS storage (`StorageStats::bytes_fetched_remote`).
    pub remote_bytes_read: u64,
    /// Number of 256 KiB data chunks fetched from remote storage (`StorageStats::chunks_fetched`).
    pub chunks_fetched: u64,
    /// Node-local L2 chunk cache & shared layer mount hits (`StorageStats::cache_hits`).
    pub l2_cache_hits: u64,
    /// Total bytes written to node-local disk/cache (`StorageStats::bytes_written_local`).
    pub local_bytes_written: u64,
    /// Number of compact layer metadata manifests / EROFS headers prefetched locally.
    pub metadata_prefetches: u64,
    /// Number of distinct kernel EROFS/layer mounts executed on this node.
    pub layers_mounted: u64,
    /// Number of offline layer compaction runs completed.
    pub compactions_run: u64,
    /// Number of `pack_diff` checkpoints packaged.
    pub pack_diffs_run: u64,
    /// Number of unpinned cold 256 KiB chunks evicted from node-local L2 cache.
    #[serde(default)]
    pub l2_chunks_evicted: u64,
    /// Total bytes reclaimed from node-local L2 chunk cache via watermark LRU eviction.
    #[serde(default)]
    pub l2_bytes_evicted: u64,
}

impl DetailedStorageStats {
    /// Convert into the canonical wire/trait `StorageStats` expected by `stratabox-proto`.
    pub fn to_proto_stats(&self) -> StorageStats {
        StorageStats {
            bytes_fetched_remote: self.remote_bytes_read,
            chunks_fetched: self.chunks_fetched,
            cache_hits: self.l2_cache_hits,
            bytes_written_local: self.local_bytes_written,
        }
    }
}

/// Lock-free atomic metrics shared between `LinuxStorageProvider` and `ChunkedBackingStore`.
#[derive(Debug, Default)]
pub struct StorageMetrics {
    remote_bytes_read: AtomicU64,
    chunks_fetched: AtomicU64,
    l2_cache_hits: AtomicU64,
    local_bytes_written: AtomicU64,
    metadata_prefetches: AtomicU64,
    layers_mounted: AtomicU64,
    compactions_run: AtomicU64,
    pack_diffs_run: AtomicU64,
    l2_chunks_evicted: AtomicU64,
    l2_bytes_evicted: AtomicU64,
}

impl StorageMetrics {
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub fn record_remote_fetch(&self, bytes: u64, chunks: u64) {
        self.remote_bytes_read.fetch_add(bytes, Ordering::Relaxed);
        if chunks > 0 {
            self.chunks_fetched.fetch_add(chunks, Ordering::Relaxed);
        }
    }

    #[inline]
    pub fn record_l2_cache_hit(&self, count: u64) {
        self.l2_cache_hits.fetch_add(count, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_local_write(&self, bytes: u64) {
        self.local_bytes_written.fetch_add(bytes, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_metadata_prefetch(&self, meta_bytes: u64) {
        self.metadata_prefetches.fetch_add(1, Ordering::Relaxed);
        self.remote_bytes_read
            .fetch_add(meta_bytes, Ordering::Relaxed);
        self.local_bytes_written
            .fetch_add(meta_bytes, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_layer_mounted(&self) {
        self.layers_mounted.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_compaction(&self) {
        self.compactions_run.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_pack_diff(&self, image_bytes: u64) {
        self.pack_diffs_run.fetch_add(1, Ordering::Relaxed);
        self.local_bytes_written
            .fetch_add(image_bytes, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_l2_eviction(&self, chunks: u64, bytes: u64) {
        if chunks > 0 {
            self.l2_chunks_evicted.fetch_add(chunks, Ordering::Relaxed);
        }
        if bytes > 0 {
            self.l2_bytes_evicted.fetch_add(bytes, Ordering::Relaxed);
        }
    }

    /// Snapshot into `stratabox_proto::traits::StorageStats`.
    pub fn snapshot_proto(&self) -> StorageStats {
        StorageStats {
            bytes_fetched_remote: self.remote_bytes_read.load(Ordering::Relaxed),
            chunks_fetched: self.chunks_fetched.load(Ordering::Relaxed),
            cache_hits: self.l2_cache_hits.load(Ordering::Relaxed),
            bytes_written_local: self.local_bytes_written.load(Ordering::Relaxed),
        }
    }

    /// Snapshot into `DetailedStorageStats` including metadata prefetch & mount counts.
    pub fn snapshot_detailed(&self) -> DetailedStorageStats {
        DetailedStorageStats {
            remote_bytes_read: self.remote_bytes_read.load(Ordering::Relaxed),
            chunks_fetched: self.chunks_fetched.load(Ordering::Relaxed),
            l2_cache_hits: self.l2_cache_hits.load(Ordering::Relaxed),
            local_bytes_written: self.local_bytes_written.load(Ordering::Relaxed),
            metadata_prefetches: self.metadata_prefetches.load(Ordering::Relaxed),
            layers_mounted: self.layers_mounted.load(Ordering::Relaxed),
            compactions_run: self.compactions_run.load(Ordering::Relaxed),
            pack_diffs_run: self.pack_diffs_run.load(Ordering::Relaxed),
            l2_chunks_evicted: self.l2_chunks_evicted.load(Ordering::Relaxed),
            l2_bytes_evicted: self.l2_bytes_evicted.load(Ordering::Relaxed),
        }
    }

    /// Reset all counters to zero (useful between benchmark phases).
    pub fn reset(&self) {
        self.remote_bytes_read.store(0, Ordering::Relaxed);
        self.chunks_fetched.store(0, Ordering::Relaxed);
        self.l2_cache_hits.store(0, Ordering::Relaxed);
        self.local_bytes_written.store(0, Ordering::Relaxed);
        self.metadata_prefetches.store(0, Ordering::Relaxed);
        self.layers_mounted.store(0, Ordering::Relaxed);
        self.compactions_run.store(0, Ordering::Relaxed);
        self.pack_diffs_run.store(0, Ordering::Relaxed);
        self.l2_chunks_evicted.store(0, Ordering::Relaxed);
        self.l2_bytes_evicted.store(0, Ordering::Relaxed);
    }
}
