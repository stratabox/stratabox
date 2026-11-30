//! 256 KiB on-demand chunked backing store, pluggable `LocalDirBackend` / `S3RangeBackend`,
//! refcounted High/Low Watermark L2 LRU evictor, compact local metadata prefetch,
//! FUSE-backed multi-device EROFS (`--blobdev`), CoW virtual block devices, and eager baseline.
//!
//! Design invariants:
//! 1. Runtime writes stay in node-local `upperdir` or CoW dirty-chunk slots without mutating shared blobs.
//! 2. Kernel reads over mounted multi-device EROFS or CoW `/dev/loopN` devices are served via
//!    `/dev/fuse` (`FuseServer`), fetching only touched 256 KiB chunks under per-chunk singleflight locks.
//! 3. `stat()` and directory traversal operate strictly against compact local metadata
//!    (`meta.erofs` + `ChunkedLayerManifest`) with zero remote data chunk reads.
//! 4. Local L2 chunks (`local_l2_dir/chunks`) are protected while mounted (`refcount > 0`) via RAII
//!    [`LayerPinGuard`] handles and evicted in strict LRU order between High (`85%`) and Low (`70%`) watermarks.

mod baseline;
mod core;
pub mod evictor;
mod fuse_blob;
mod indexer;
mod layer_ops;
pub mod remote;
pub mod s3;

pub use baseline::{EagerBaselineReport, EagerTarGzBaseline};
pub(crate) use core::BackingStoreCore;
pub use core::{
    ChunkDescriptor, ChunkedBlobManifest, ChunkedLayerManifest, FileChunkSpan, LayerEntryMeta,
};
pub use evictor::{
    sample_filesystem_usage_statvfs, DiskSpaceProbe, EvictionPassReport, FilesystemUsage,
    L2ChunkEvictor, L2EvictorSnapshot, L2WatermarkConfig, LayerPinGuard,
    DEFAULT_L2_HIGH_WATERMARK_PCT, DEFAULT_L2_LOW_WATERMARK_PCT,
};
pub use fuse_blob::PrefetchedMultiDevLayer;
pub use layer_ops::ChunkedBlobReader;
pub use remote::{LocalDirBackend, RemoteChunkBackend};
pub use s3::{
    aws_uri_encode, format_amz_datetime, hmac_sha256, parse_s3_endpoint_url, sha256_base64,
    sha256_hex, sign_s3_v4_request, ParsedEndpointUrl, S3BackendConfig, S3RangeBackend,
    SigV4Params, SignedHeaders, EMPTY_PAYLOAD_SHA256, UNSIGNED_PAYLOAD,
};

use crate::cow_block::{format_ext4_image, BlockSnapshotManifest, CowBlockDevice, CowBlockEngine};
use crate::fs_util::{is_on_tmpfs, remove_any_entry, safe_layer_slug, writable_fallback_base_dir};
use crate::stats::{DetailedStorageStats, StorageMetrics};
use dashmap::DashMap;
use fuse_blob::BackingFuseLifecycle;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::traits::StorageStats;
use uuid::Uuid;

/// Remote-to-node-local 256 KiB chunked backing store with persistent refcounted LRU L2 cache,
/// local/3FS or S3 HTTP Range remote backend, FUSE `--blobdev` kernel I/O interception, and CoW block snapshots.
#[derive(Clone)]
pub struct ChunkedBackingStore {
    core: Arc<BackingStoreCore>,
    owns_ext4_cache_dir: bool,
    fuse_lifecycle: Arc<BackingFuseLifecycle>,
    prefetched_layers: Arc<DashMap<String, PrefetchedMultiDevLayer>>,
}

impl ChunkedBackingStore {
    /// Create or reopen a `ChunkedBackingStore` backed by `remote_dir` (`LocalDirBackend`) and persistent `local_l2_dir`.
    pub fn new(
        remote_dir: impl Into<PathBuf>,
        local_l2_dir: impl Into<PathBuf>,
    ) -> ApiResult<Self> {
        Self::with_metrics(remote_dir, local_l2_dir, Arc::new(StorageMetrics::new()))
    }

    /// Create or reopen a `ChunkedBackingStore` backed by `remote_dir` sharing `metrics`.
    pub fn with_metrics(
        remote_dir: impl Into<PathBuf>,
        local_l2_dir: impl Into<PathBuf>,
        metrics: Arc<StorageMetrics>,
    ) -> ApiResult<Self> {
        let backend = Arc::new(LocalDirBackend::new(remote_dir)?);
        Self::with_backend(backend, local_l2_dir, L2WatermarkConfig::default(), metrics)
    }

    /// Create or reopen a `ChunkedBackingStore` backed by `remote_dir` with explicit [`L2WatermarkConfig`].
    pub fn with_watermarks(
        remote_dir: impl Into<PathBuf>,
        local_l2_dir: impl Into<PathBuf>,
        watermarks: L2WatermarkConfig,
    ) -> ApiResult<Self> {
        let backend = Arc::new(LocalDirBackend::new(remote_dir)?);
        Self::with_backend(
            backend,
            local_l2_dir,
            watermarks,
            Arc::new(StorageMetrics::new()),
        )
    }

    /// Create a `ChunkedBackingStore` backed by S3 / MinIO / OSS / GCS HTTP Range (`S3RangeBackend`).
    pub fn with_s3(
        s3_config: S3BackendConfig,
        local_l2_dir: impl Into<PathBuf>,
    ) -> ApiResult<Self> {
        Self::with_s3_and_watermarks(
            s3_config,
            local_l2_dir,
            L2WatermarkConfig::default(),
            Arc::new(StorageMetrics::new()),
        )
    }

    /// Create a `ChunkedBackingStore` backed by [`S3RangeBackend`] with custom L2 watermarks and metrics.
    pub fn with_s3_and_watermarks(
        s3_config: S3BackendConfig,
        local_l2_dir: impl Into<PathBuf>,
        watermarks: L2WatermarkConfig,
        metrics: Arc<StorageMetrics>,
    ) -> ApiResult<Self> {
        let backend = Arc::new(S3RangeBackend::new(s3_config)?);
        Self::with_backend(backend, local_l2_dir, watermarks, metrics)
    }

    /// Create a `ChunkedBackingStore` from a remote URI (`"s3://..."`, `"hf://..."`,
    /// `"https://..."`, or `"http://..."`) or a local/3FS directory path.
    pub fn from_uri_or_path(
        remote_spec: &str,
        local_l2_dir: impl Into<PathBuf>,
    ) -> ApiResult<Self> {
        let trimmed = remote_spec.trim();
        if S3BackendConfig::is_supported_uri(trimmed) {
            let s3_cfg = S3BackendConfig::from_uri(trimmed)?;
            Self::with_s3(s3_cfg, local_l2_dir)
        } else {
            Self::new(PathBuf::from(trimmed), local_l2_dir)
        }
    }

    /// Create a `ChunkedBackingStore` over any [`RemoteChunkBackend`] implementation.
    pub fn with_backend(
        remote: Arc<dyn RemoteChunkBackend>,
        local_l2_dir: impl Into<PathBuf>,
        watermarks: L2WatermarkConfig,
        metrics: Arc<StorageMetrics>,
    ) -> ApiResult<Self> {
        let local_l2_dir = local_l2_dir.into();
        for sub in ["chunks", "layers", "blobs", "block_snapshots"] {
            fs::create_dir_all(local_l2_dir.join(sub))
                .map_err(|e| ApiError::internal(format!("mkdir local_l2 {sub}: {e}")))?;
        }

        let (ext4_mount_cache_dir, owns_ext4_cache_dir) = if is_on_tmpfs(&local_l2_dir) {
            let mut h = Sha256::new();
            h.update(local_l2_dir.to_string_lossy().as_bytes());
            let tag = &hex::encode(h.finalize())[..16];
            let p = writable_fallback_base_dir().join(format!("stratabox-l2-ext4-{tag}"));
            fs::create_dir_all(&p)
                .map_err(|e| ApiError::internal(format!("mkdir {}: {e}", p.display())))?;
            (p, true)
        } else {
            let p = local_l2_dir.join("erofs_dev");
            fs::create_dir_all(&p)
                .map_err(|e| ApiError::internal(format!("mkdir {}: {e}", p.display())))?;
            (p, false)
        };

        let evictor = Arc::new(L2ChunkEvictor::new(
            &local_l2_dir,
            watermarks,
            Arc::clone(&metrics),
        ));
        let fuse_lifecycle = Arc::new(BackingFuseLifecycle::new(&ext4_mount_cache_dir));
        let core = Arc::new(BackingStoreCore {
            remote,
            local_l2_dir,
            ext4_mount_cache_dir,
            metrics,
            evictor,
            chunk_locks: DashMap::new(),
            layer_locks: DashMap::new(),
            blob_manifests: DashMap::new(),
            blob_sizes: DashMap::new(),
            block_snapshots: DashMap::new(),
        });

        Ok(Self {
            core,
            owns_ext4_cache_dir,
            fuse_lifecycle,
            prefetched_layers: Arc::new(DashMap::new()),
        })
    }

    pub(crate) fn core(&self) -> &Arc<BackingStoreCore> {
        &self.core
    }

    /// Access the underlying [`RemoteChunkBackend`] (`LocalDirBackend` or `S3RangeBackend`).
    pub fn remote_backend(&self) -> &Arc<dyn RemoteChunkBackend> {
        &self.core.remote
    }

    /// Access the node-local refcounted High/Low Watermark LRU evictor.
    pub fn evictor(&self) -> &Arc<L2ChunkEvictor> {
        &self.core.evictor
    }

    /// Pin `layer_id` against L2 chunk eviction, returning an RAII [`LayerPinGuard`].
    pub fn pin_layer(&self, layer_id: impl Into<String>) -> LayerPinGuard {
        self.core.evictor.pin_layer(layer_id)
    }

    /// Pin `blob_id` against L2 chunk eviction, returning an RAII [`LayerPinGuard`].
    pub fn pin_blob(&self, blob_id: impl Into<String>) -> LayerPinGuard {
        self.core.evictor.pin_blob(blob_id)
    }

    /// Active sandbox mount reference count for `layer_id`.
    pub fn layer_refcount(&self, layer_id: &str) -> usize {
        self.core.evictor.layer_refcount(layer_id)
    }

    /// Evict a deleted layer's prefetched metadata entry and unregister its FUSE `--blobdev` file.
    pub(crate) fn evict_prefetched_layer(&self, layer_id: &str) {
        self.prefetched_layers.remove(layer_id);
        let slug = safe_layer_slug(layer_id);
        let virtual_blob_name = format!("{slug}.data.blob");
        self.fuse_lifecycle.unregister_file(&virtual_blob_name);
    }

    pub fn metrics(&self) -> &Arc<StorageMetrics> {
        &self.core.metrics
    }

    pub fn stats(&self) -> StorageStats {
        self.core.metrics.snapshot_proto()
    }

    pub fn detailed_stats(&self) -> DetailedStorageStats {
        self.core.metrics.snapshot_detailed()
    }

    /// Underlying filesystem directory when backed by [`LocalDirBackend`] (empty `Path` for S3).
    pub fn remote_dir(&self) -> &Path {
        self.core
            .remote
            .local_dir()
            .unwrap_or_else(|| Path::new(""))
    }

    /// Underlying filesystem directory when backed by [`LocalDirBackend`], or `None` for S3.
    pub fn remote_local_dir(&self) -> Option<&Path> {
        self.core.remote.local_dir()
    }

    pub fn local_l2_dir(&self) -> &Path {
        &self.core.local_l2_dir
    }

    /// Clear in-memory metadata caches while preserving persistent on-disk L2 chunks.
    pub fn drop_in_memory_caches(&self) {
        self.prefetched_layers.clear();
        self.core.blob_manifests.clear();
        self.core.blob_sizes.clear();
        self.core.block_snapshots.clear();
    }

    /// Shut down idle FUSE mount and remove temporary `/var/tmp/stratabox-l2-ext4-*` staging files
    /// if `local_l2_dir` was on `tmpfs`.
    pub fn cleanup_temp_ext4_cache(&self) {
        if self.fuse_lifecycle.shutdown_if_idle() {
            self.prefetched_layers.clear();
            if self.owns_ext4_cache_dir {
                let _ = remove_any_entry(&self.core.ext4_mount_cache_dir);
            }
        }
    }

    /// Force-unmount this store's FUSE server and clean temporary ext4 staging during synchronous teardown.
    pub fn shutdown_blocking_cleanup(&self) {
        self.fuse_lifecycle.shutdown_force();
        self.prefetched_layers.clear();
        if self.owns_ext4_cache_dir {
            let _ = remove_any_entry(&self.core.ext4_mount_cache_dir);
        }
    }

    /// Split a raw binary image/blob into `ON_DEMAND_CHUNK_BYTES` (256 KiB) chunks on remote storage.
    pub fn publish_raw_blob(
        &self,
        blob_id: impl Into<String>,
        blob_path: &Path,
    ) -> ApiResult<ChunkedBlobManifest> {
        let blob_id = blob_id.into();
        self.core.publish_raw_blob(&blob_id, blob_path)
    }

    /// Returns `true` if raw 256 KiB chunked blob `blob_id` exists in local L2 or remote storage.
    pub fn has_raw_blob(&self, blob_id: &str) -> bool {
        self.core.has_raw_blob(blob_id)
    }

    /// Publish an existing raw `ext4` disk image into 256 KiB chunks for CoW VM boots.
    pub fn publish_vm_base_disk(
        &self,
        blob_id: impl Into<String>,
        ext4_image_path: &Path,
    ) -> ApiResult<ChunkedBlobManifest> {
        self.publish_raw_blob(blob_id, ext4_image_path)
    }

    /// Format a populated `ext4` image from `source_dir` (`mkfs.ext4 -d`) and publish it
    /// as 256 KiB chunks in `ChunkedBackingStore` for lazy CoW VM mounting.
    pub fn publish_vm_base_dir(
        &self,
        blob_id: impl Into<String>,
        source_dir: &Path,
        size_mb: u64,
    ) -> ApiResult<ChunkedBlobManifest> {
        let blob_id = blob_id.into();
        let tmp_img = self
            .core
            .ext4_mount_cache_dir
            .join(format!(".vm-base-build-{}.ext4", Uuid::new_v4().simple()));
        let res = (|| -> ApiResult<ChunkedBlobManifest> {
            format_ext4_image(&tmp_img, size_mb, Some(source_dir))?;
            self.core.publish_raw_blob(&blob_id, &tmp_img)
        })();
        let _ = fs::remove_file(&tmp_img);
        res
    }

    /// Returns `true` if incremental block snapshot `snapshot_id` exists in local L2 or remote storage.
    pub fn has_block_snapshot(&self, snapshot_id: &str) -> bool {
        self.core.has_block_snapshot(snapshot_id)
    }

    /// Load compact `BlockSnapshotManifest` metadata without fetching remote data chunks.
    pub fn get_block_snapshot(&self, snapshot_id: &str) -> ApiResult<BlockSnapshotManifest> {
        self.core.load_block_snapshot(snapshot_id)
    }

    /// Provision a live 256 KiB CoW `/dev/loopN` block device backed by `base_blob_id` and/or
    /// `snapshot_id`, storing local dirty chunks inside `work_dir`.
    pub fn open_cow_block_device(
        &self,
        base_blob_id: Option<&str>,
        snapshot_id: Option<&str>,
        disk_size_bytes: Option<u64>,
        work_dir: &Path,
    ) -> ApiResult<CowBlockDevice> {
        let (source, total_bytes) =
            self.core
                .resolve_cow_source(base_blob_id, snapshot_id, disk_size_bytes)?;
        let overlay_path = work_dir.join(format!("cow_dirty_{}.bin", Uuid::new_v4().simple()));
        let engine = CowBlockEngine::new(
            source,
            total_bytes,
            overlay_path,
            Arc::clone(&self.core.metrics),
        )?;
        let fuse_srv = self.fuse_lifecycle.ensure_server()?;
        CowBlockDevice::attach(fuse_srv, engine, Some(Arc::clone(&self.core)))
    }
}
