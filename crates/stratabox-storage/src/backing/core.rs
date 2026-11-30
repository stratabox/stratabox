//! Core 256 KiB chunked blob/snapshot state, pluggable remote backend, and singleflight L2 chunk fetcher.

use super::evictor::L2ChunkEvictor;
use super::remote::RemoteChunkBackend;
use crate::cow_block::{BlockSnapshotManifest, CowBaseSource, ResolvedSnapshotLayer};
use crate::fs_util::{safe_layer_slug, with_keyed_lock};
use crate::stats::StorageMetrics;
use dashmap::DashMap;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use stratabox_proto::constants::ON_DEMAND_CHUNK_BYTES;
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::models::{LayerKind, OciRuntimeConfig};
use uuid::Uuid;

/// Descriptor for a single 256 KiB (`ON_DEMAND_CHUNK_BYTES`) chunk in a remote blob.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChunkDescriptor {
    pub index: u32,
    pub offset: u64,
    pub length: u32,
    pub sha256: String,
}

/// One slice of a regular file mapped onto a 4 KiB-aligned span inside a multi-device EROFS `--blobdev`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileChunkSpan {
    pub file_offset: u64,
    pub length: u64,
    pub blob_offset: u64,
    pub padded_length: u64,
}

/// Compact per-entry metadata prefetched locally so `stat()`/readdir incurs zero remote chunk reads.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LayerEntryMeta {
    pub rel_path: String,
    pub is_dir: bool,
    pub is_file: bool,
    pub is_symlink: bool,
    pub symlink_target: Option<String>,
    pub size_bytes: u64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    /// Present when a tiny file (`<= 4 KiB`) was inlined directly into `meta.erofs` rather than `data.blob`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inline_bytes_hex: Option<String>,
    /// Exact locations of this file's chunks inside the layer's `erofs.blob`.
    #[serde(default)]
    pub spans: Vec<FileChunkSpan>,
}

/// Manifest of a 256 KiB chunk-split raw blob (`OverlayBD`-style virtual disk or EROFS `--blobdev`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChunkedBlobManifest {
    pub blob_id: String,
    pub total_bytes: u64,
    pub chunk_size_bytes: usize,
    pub chunks: Vec<ChunkDescriptor>,
}

/// Manifest of a multi-device EROFS layer stored in `ChunkedBackingStore`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChunkedLayerManifest {
    pub layer_id: String,
    pub kind: LayerKind,
    pub blob_id: String,
    pub meta_erofs_bytes: u64,
    pub blob_total_bytes: u64,
    pub chunk_size_bytes: usize,
    pub entries: BTreeMap<String, LayerEntryMeta>,
    /// Optional OCI image runtime config (`Env`, `WorkingDir`, `User`, `Entrypoint`, `Cmd`)
    /// preserved across nodes when auto-converting OCI images into remote EROFS cache.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oci_config: Option<OciRuntimeConfig>,
}

/// Keyed by `(blob_slug, chunk_idx)` for singleflight cold chunk deduplication and eviction safety.
pub(crate) type ChunkLockMap = DashMap<(String, u32), Arc<Mutex<()>>>;
pub(crate) type LayerLockMap = DashMap<String, Arc<Mutex<()>>>;

/// Cycle-free core storage state shared with FUSE virtual file handlers (`ChunkedFuseBlob` and `CowBlockEngine`).
pub(crate) struct BackingStoreCore {
    pub(crate) remote: Arc<dyn RemoteChunkBackend>,
    pub(crate) local_l2_dir: PathBuf,
    pub(crate) ext4_mount_cache_dir: PathBuf,
    pub(crate) metrics: Arc<StorageMetrics>,
    pub(crate) evictor: Arc<L2ChunkEvictor>,
    pub(crate) chunk_locks: ChunkLockMap,
    pub(crate) layer_locks: LayerLockMap,
    pub(crate) blob_manifests: DashMap<String, ChunkedBlobManifest>,
    pub(crate) blob_sizes: DashMap<String, u64>,
    pub(crate) block_snapshots: DashMap<String, BlockSnapshotManifest>,
}

impl BackingStoreCore {
    fn expected_chunk_len(&self, blob_id: &str, chunk_idx: u32) -> Option<usize> {
        if let Some(m) = self.blob_manifests.get(blob_id) {
            return m
                .chunks
                .get(chunk_idx as usize)
                .map(|c| c.length as usize)
                .or(Some(0));
        }
        if let Some(total) = self.blob_sizes.get(blob_id).map(|v| *v) {
            let start = u64::from(chunk_idx) * (ON_DEMAND_CHUNK_BYTES as u64);
            if start >= total {
                return Some(0);
            }
            return Some(((total - start).min(ON_DEMAND_CHUNK_BYTES as u64)) as usize);
        }
        None
    }

    pub(crate) fn fetch_chunk(&self, blob_id: &str, chunk_idx: u32) -> ApiResult<Vec<u8>> {
        let blob_slug = safe_layer_slug(blob_id);
        with_keyed_lock(&self.chunk_locks, (blob_slug.clone(), chunk_idx), || {
            let l2_chunk_dir = self.local_l2_dir.join("chunks").join(&blob_slug);
            let l2_chunk_path = l2_chunk_dir.join(format!("chunk_{chunk_idx:06}.bin"));

            if l2_chunk_path.exists() {
                if let Ok(data) = fs::read(&l2_chunk_path) {
                    self.evictor.record_cache_hit(&blob_slug, chunk_idx);
                    self.metrics.record_l2_cache_hit(1);
                    return Ok(data);
                }
            }

            let expected_len = self.expected_chunk_len(blob_id, chunk_idx);
            let data =
                self.remote
                    .fetch_blob_chunk(&blob_slug, blob_id, chunk_idx, expected_len)?;

            fs::create_dir_all(&l2_chunk_dir).map_err(|e| {
                ApiError::internal(format!("mkdir {}: {e}", l2_chunk_dir.display()))
            })?;

            // Write via temp sibling + atomic rename so concurrent lock-free L2 readers never see torn chunks.
            let tmp_path = l2_chunk_dir.join(format!(
                ".chunk_{chunk_idx:06}.{}.tmp",
                Uuid::new_v4().simple()
            ));
            fs::write(&tmp_path, &data)
                .map_err(|e| ApiError::internal(format!("write {}: {e}", tmp_path.display())))?;
            fs::rename(&tmp_path, &l2_chunk_path).map_err(|e| {
                let _ = fs::remove_file(&tmp_path);
                ApiError::internal(format!(
                    "rename {} -> {}: {e}",
                    tmp_path.display(),
                    l2_chunk_path.display()
                ))
            })?;

            let len = data.len() as u64;
            self.metrics.record_remote_fetch(len, 1);
            self.metrics.record_local_write(len);

            let in_flight_check =
                |slug: &str, idx: u32| self.chunk_locks.contains_key(&(slug.to_string(), idx));
            self.evictor.record_insert_and_maybe_evict(
                &blob_slug,
                chunk_idx,
                len,
                Some(&in_flight_check),
            );

            Ok(data)
        })
    }

    /// Read `[in_chunk_offset .. in_chunk_offset + dst.len())` from `chunk_idx` of `blob_id`.
    ///
    /// Fast path: if `chunk_{chunk_idx:06}.bin` is already persisted in `local_l2_dir/chunks`,
    /// performs a lock-free `pread` directly into `dst` without allocating a 256 KiB buffer.
    /// Cold miss path: delegates to singleflight `fetch_chunk` so concurrent callers fetch once.
    pub(crate) fn read_chunk_subrange(
        &self,
        blob_id: &str,
        chunk_idx: u32,
        in_chunk_offset: usize,
        dst: &mut [u8],
    ) -> ApiResult<usize> {
        if dst.is_empty() {
            return Ok(0);
        }

        let blob_slug = safe_layer_slug(blob_id);
        let l2_chunk_path = self
            .local_l2_dir
            .join("chunks")
            .join(&blob_slug)
            .join(format!("chunk_{chunk_idx:06}.bin"));

        if let Ok(file) = File::open(&l2_chunk_path) {
            let file_len = file.metadata().map(|m| m.len() as usize).unwrap_or(0);
            if in_chunk_offset >= file_len {
                self.evictor.record_cache_hit(&blob_slug, chunk_idx);
                self.metrics.record_l2_cache_hit(1);
                return Ok(0);
            }
            let avail = (file_len - in_chunk_offset).min(dst.len());
            file.read_exact_at(&mut dst[..avail], in_chunk_offset as u64)
                .map_err(|e| {
                    ApiError::internal(format!(
                        "pread cached L2 chunk {}: {e}",
                        l2_chunk_path.display()
                    ))
                })?;
            self.evictor.record_cache_hit(&blob_slug, chunk_idx);
            self.metrics.record_l2_cache_hit(1);
            return Ok(avail);
        }

        let chunk = self.fetch_chunk(blob_id, chunk_idx)?;
        if in_chunk_offset >= chunk.len() {
            return Ok(0);
        }
        let avail = (chunk.len() - in_chunk_offset).min(dst.len());
        dst[..avail].copy_from_slice(&chunk[in_chunk_offset..in_chunk_offset + avail]);
        Ok(avail)
    }

    pub(crate) fn publish_raw_blob(
        &self,
        blob_id: &str,
        blob_path: &Path,
    ) -> ApiResult<ChunkedBlobManifest> {
        let slug = safe_layer_slug(blob_id);
        let manifest = self.remote.publish_blob_file(&slug, blob_id, blob_path)?;
        self.blob_sizes
            .insert(blob_id.to_string(), manifest.total_bytes);
        self.blob_manifests
            .insert(blob_id.to_string(), manifest.clone());
        Ok(manifest)
    }

    pub(crate) fn has_raw_blob(&self, blob_id: &str) -> bool {
        if self.blob_manifests.contains_key(blob_id) {
            return true;
        }
        let slug = safe_layer_slug(blob_id);
        if self
            .local_l2_dir
            .join("blobs")
            .join(&slug)
            .join("blob_manifest.json")
            .exists()
        {
            return true;
        }
        self.remote
            .head_object(&format!("blobs/{slug}/blob_manifest.json"))
            .ok()
            .flatten()
            .is_some()
    }

    pub(crate) fn load_blob_manifest(&self, blob_id: &str) -> ApiResult<ChunkedBlobManifest> {
        if let Some(m) = self.blob_manifests.get(blob_id) {
            return Ok(m.clone());
        }
        let lock_key = format!("blob_manifest:{blob_id}");
        with_keyed_lock(&self.layer_locks, lock_key, || {
            if let Some(m) = self.blob_manifests.get(blob_id) {
                return Ok(m.clone());
            }

            let slug = safe_layer_slug(blob_id);
            let local_path = self
                .local_l2_dir
                .join("blobs")
                .join(&slug)
                .join("blob_manifest.json");
            if local_path.exists() {
                let bytes = fs::read(&local_path).map_err(|e| ApiError::internal(e.to_string()))?;
                let parsed: ChunkedBlobManifest = serde_json::from_slice(&bytes)
                    .map_err(|e| ApiError::internal(format!("invalid local blob manifest: {e}")))?;
                self.metrics.record_l2_cache_hit(1);
                self.blob_sizes
                    .insert(blob_id.to_string(), parsed.total_bytes);
                self.blob_manifests
                    .insert(blob_id.to_string(), parsed.clone());
                return Ok(parsed);
            }

            let remote_key = format!("blobs/{slug}/blob_manifest.json");
            let bytes = self.remote.get_object(&remote_key).map_err(|e| {
                ApiError::not_found(format!(
                    "blob manifest for {blob_id:?} not found at {remote_key}: {e}"
                ))
            })?;
            let parsed: ChunkedBlobManifest = serde_json::from_slice(&bytes)
                .map_err(|e| ApiError::internal(format!("invalid blob manifest: {e}")))?;

            if let Some(parent) = local_path.parent() {
                let _ = fs::create_dir_all(parent);
                let tmp = parent.join(format!(".blob_manifest.tmp.{}", Uuid::new_v4().simple()));
                if fs::write(&tmp, &bytes).is_ok() {
                    let _ = fs::rename(&tmp, &local_path);
                }
            }

            self.blob_sizes
                .insert(blob_id.to_string(), parsed.total_bytes);
            self.blob_manifests
                .insert(blob_id.to_string(), parsed.clone());
            self.metrics.record_metadata_prefetch(bytes.len() as u64);
            Ok(parsed)
        })
    }

    pub(crate) fn has_block_snapshot(&self, snapshot_id: &str) -> bool {
        if self.block_snapshots.contains_key(snapshot_id) {
            return true;
        }
        let slug = safe_layer_slug(snapshot_id);
        if self
            .local_l2_dir
            .join("block_snapshots")
            .join(&slug)
            .join("snapshot_manifest.json")
            .exists()
        {
            return true;
        }
        self.remote
            .head_object(&format!("block_snapshots/{slug}/snapshot_manifest.json"))
            .ok()
            .flatten()
            .is_some()
    }

    pub(crate) fn persist_block_snapshot_manifest(
        &self,
        manifest: &BlockSnapshotManifest,
    ) -> ApiResult<()> {
        let slug = safe_layer_slug(&manifest.snapshot_id);
        let local_snap_dir = self.local_l2_dir.join("block_snapshots").join(&slug);
        fs::create_dir_all(&local_snap_dir)
            .map_err(|e| ApiError::internal(format!("mkdir {}: {e}", local_snap_dir.display())))?;

        let json = serde_json::to_vec_pretty(manifest)
            .map_err(|e| ApiError::internal(format!("serialize block snapshot: {e}")))?;

        self.remote.put_object(
            &format!("block_snapshots/{slug}/snapshot_manifest.json"),
            &json,
        )?;

        let tmp_local = local_snap_dir.join(format!(
            ".snapshot_manifest.tmp.{}",
            Uuid::new_v4().simple()
        ));
        fs::write(&tmp_local, &json)
            .map_err(|e| ApiError::internal(format!("write {}: {e}", tmp_local.display())))?;
        fs::rename(&tmp_local, local_snap_dir.join("snapshot_manifest.json"))
            .map_err(|e| ApiError::internal(format!("rename local snapshot manifest: {e}")))?;

        self.block_snapshots
            .insert(manifest.snapshot_id.clone(), manifest.clone());
        Ok(())
    }

    pub(crate) fn load_block_snapshot(
        &self,
        snapshot_id: &str,
    ) -> ApiResult<BlockSnapshotManifest> {
        if let Some(s) = self.block_snapshots.get(snapshot_id) {
            return Ok(s.clone());
        }
        let lock_key = format!("block_snap:{snapshot_id}");
        with_keyed_lock(&self.layer_locks, lock_key, || {
            if let Some(s) = self.block_snapshots.get(snapshot_id) {
                return Ok(s.clone());
            }

            let slug = safe_layer_slug(snapshot_id);
            let local_path = self
                .local_l2_dir
                .join("block_snapshots")
                .join(&slug)
                .join("snapshot_manifest.json");
            if local_path.exists() {
                let bytes = fs::read(&local_path).map_err(|e| ApiError::internal(e.to_string()))?;
                let parsed: BlockSnapshotManifest =
                    serde_json::from_slice(&bytes).map_err(|e| {
                        ApiError::internal(format!("invalid local block snapshot: {e}"))
                    })?;
                self.metrics.record_l2_cache_hit(1);
                self.block_snapshots
                    .insert(snapshot_id.to_string(), parsed.clone());
                return Ok(parsed);
            }

            let remote_key = format!("block_snapshots/{slug}/snapshot_manifest.json");
            let bytes = self.remote.get_object(&remote_key).map_err(|e| {
                ApiError::not_found(format!(
                    "block snapshot {snapshot_id:?} not found at {remote_key}: {e}"
                ))
            })?;
            let parsed: BlockSnapshotManifest = serde_json::from_slice(&bytes)
                .map_err(|e| ApiError::internal(format!("invalid remote block snapshot: {e}")))?;

            if let Some(parent) = local_path.parent() {
                let _ = fs::create_dir_all(parent);
                let tmp = parent.join(format!(
                    ".snapshot_manifest.tmp.{}",
                    Uuid::new_v4().simple()
                ));
                if fs::write(&tmp, &bytes).is_ok() {
                    let _ = fs::rename(&tmp, &local_path);
                }
            }

            self.block_snapshots
                .insert(snapshot_id.to_string(), parsed.clone());
            self.metrics.record_metadata_prefetch(bytes.len() as u64);
            Ok(parsed)
        })
    }

    pub(crate) fn resolve_cow_source(
        self: &Arc<Self>,
        base_blob_id: Option<&str>,
        snapshot_id: Option<&str>,
        override_size_bytes: Option<u64>,
    ) -> ApiResult<(CowBaseSource, u64)> {
        let mut oldest_first_ids: Vec<String> = Vec::new();
        let mut effective_base_blob = base_blob_id.map(ToOwned::to_owned);
        let mut natural_bytes = 0u64;

        if let Some(snap_id) = snapshot_id {
            let top = self.load_block_snapshot(snap_id)?;
            natural_bytes = natural_bytes.max(top.total_disk_bytes);
            if effective_base_blob.is_none() {
                effective_base_blob = top.base_blob_id.clone();
            }
            for anc in &top.parent_snapshots {
                if !oldest_first_ids.contains(anc) {
                    oldest_first_ids.push(anc.clone());
                }
            }
            if !oldest_first_ids.iter().any(|x| x == snap_id) {
                oldest_first_ids.push(snap_id.to_string());
            }
        }

        let mut resolved_oldest_first = Vec::with_capacity(oldest_first_ids.len());
        for sid in &oldest_first_ids {
            let sm = self.load_block_snapshot(sid)?;
            natural_bytes = natural_bytes.max(sm.total_disk_bytes);
            if effective_base_blob.is_none() {
                effective_base_blob = sm.base_blob_id.clone();
            }
            let mut chunk_map = HashMap::with_capacity(sm.dirty_chunks.len());
            for cr in &sm.dirty_chunks {
                chunk_map.insert(cr.logical_chunk_index, cr.delta_chunk_index);
            }
            resolved_oldest_first.push(ResolvedSnapshotLayer {
                delta_blob_id: sm.delta_blob_id,
                chunk_map,
            });
        }
        resolved_oldest_first.reverse();
        let newest_first_snapshots = resolved_oldest_first;

        let base_num_chunks = if let Some(bid) = &effective_base_blob {
            let bm = self.load_blob_manifest(bid)?;
            natural_bytes = natural_bytes.max(bm.total_bytes);
            bm.chunks.len() as u32
        } else {
            0
        };

        let raw_total = override_size_bytes
            .unwrap_or(natural_bytes)
            .max(natural_bytes);
        if raw_total == 0 {
            return Err(ApiError::invalid_argument(
                "CoW block device requires either a non-empty base/snapshot or explicit disk_size_bytes",
            ));
        }
        let aligned_total = raw_total.div_ceil(4096) * 4096;

        Ok((
            CowBaseSource::Chunked {
                core: Arc::clone(self),
                base_blob_id: effective_base_blob,
                base_num_chunks,
                newest_first_snapshots,
                oldest_first_snapshot_ids: oldest_first_ids,
            },
            aligned_total,
        ))
    }
}

pub(super) fn read_full_or_eof(reader: &mut impl Read, buf: &mut [u8]) -> ApiResult<usize> {
    let mut total = 0usize;
    while total < buf.len() {
        let n = reader
            .read(&mut buf[total..])
            .map_err(|e| ApiError::internal(format!("blob read failed: {e}")))?;
        if n == 0 {
            break;
        }
        total += n;
    }
    Ok(total)
}
