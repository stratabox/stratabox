//! In-process 256 KiB Copy-on-Write block engine and incremental block snapshot manifests.

use crate::backing::BackingStoreCore;
use crate::fs_util::{safe_layer_slug, with_keyed_lock};
use crate::fuse_dev::FuseVirtualFile;
use crate::stats::StorageMetrics;
use dashmap::DashMap;
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File, OpenOptions};
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use stratabox_proto::constants::ON_DEMAND_CHUNK_BYTES;
use stratabox_proto::error::{ApiError, ApiResult};
use uuid::Uuid;

/// Mapping entry for one modified 256 KiB chunk inside an incremental [`BlockSnapshotManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockSnapshotChunkRef {
    /// Logical 256 KiB chunk index (`byte_offset / ON_DEMAND_CHUNK_BYTES`) on the virtual disk.
    pub logical_chunk_index: u32,
    /// Dense index (`0..dirty_chunks.len()`) inside `delta_blob_id`.
    pub delta_chunk_index: u32,
    /// Valid byte length of this chunk (`<= ON_DEMAND_CHUNK_BYTES`).
    pub length: u32,
    /// Hex SHA-256 digest of the dirty chunk payload.
    pub sha256: String,
}

/// Compact manifest describing an incremental 256 KiB block snapshot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockSnapshotManifest {
    pub snapshot_id: String,
    /// Optional base raw disk blob ID (`ChunkedBlobManifest::blob_id`).
    pub base_blob_id: Option<String>,
    /// Ordered ancestor snapshot IDs from oldest to newest prior to this delta.
    #[serde(default)]
    pub parent_snapshots: Vec<String>,
    /// Blob ID in `ChunkedBackingStore` storing only the dirty 256 KiB chunks of this snapshot.
    pub delta_blob_id: String,
    /// Total logical size of the virtual block device in bytes.
    pub total_disk_bytes: u64,
    /// Chunk granularity (`ON_DEMAND_CHUNK_BYTES` = 256 KiB).
    pub chunk_size_bytes: usize,
    /// Sorted list of modified 256 KiB chunks captured in this incremental snapshot.
    pub dirty_chunks: Vec<BlockSnapshotChunkRef>,
}

#[derive(Debug, Clone)]
pub(crate) struct ResolvedSnapshotLayer {
    pub(crate) delta_blob_id: String,
    /// Maps `logical_chunk_index -> delta_chunk_index` inside `delta_blob_id`.
    pub(crate) chunk_map: HashMap<u32, u32>,
}

/// Read-only backing chain beneath a writable [`CowBlockEngine`].
pub(crate) enum CowBaseSource {
    /// Backed by a 256 KiB chunked base blob and/or incremental snapshot chain in `BackingStoreCore`.
    Chunked {
        core: Arc<BackingStoreCore>,
        base_blob_id: Option<String>,
        base_num_chunks: u32,
        /// Ordered newest to oldest so the most recent snapshot delta wins in O(1) per layer.
        newest_first_snapshots: Vec<ResolvedSnapshotLayer>,
        /// Ordered oldest to newest for recording `parent_snapshots` on subsequent snapshot export.
        oldest_first_snapshot_ids: Vec<String>,
    },
    /// Backed by a node-local read-only template image file (e.g. cached blank `ext4` image).
    LocalTemplate {
        template_file: File,
        template_bytes: u64,
        template_path: PathBuf,
    },
}

/// In-process 256 KiB Copy-on-Write block engine implementing [`FuseVirtualFile`].
pub struct CowBlockEngine {
    source: CowBaseSource,
    total_bytes: u64,
    overlay_path: PathBuf,
    overlay_file: File,
    /// Maps `logical_chunk_index -> byte_offset_in_overlay_file`.
    dirty_slots: RwLock<BTreeMap<u32, u64>>,
    next_slot_offset: AtomicU64,
    chunk_locks: DashMap<u32, Arc<Mutex<()>>>,
    metrics: Arc<StorageMetrics>,
}

impl CowBlockEngine {
    pub(crate) fn new(
        source: CowBaseSource,
        total_bytes: u64,
        overlay_path: PathBuf,
        metrics: Arc<StorageMetrics>,
    ) -> ApiResult<Arc<Self>> {
        if total_bytes == 0 || !total_bytes.is_multiple_of(4096) {
            return Err(ApiError::invalid_argument(format!(
                "CoW block device size must be non-zero and 4 KiB aligned, got {total_bytes}"
            )));
        }
        if let Some(parent) = overlay_path.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                ApiError::internal(format!("mkdir CoW parent {}: {e}", parent.display()))
            })?;
        }
        let overlay_file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .mode(0o600)
            .open(&overlay_path)
            .map_err(|e| {
                ApiError::internal(format!(
                    "failed creating CoW dirty overlay {}: {e}",
                    overlay_path.display()
                ))
            })?;

        Ok(Arc::new(Self {
            source,
            total_bytes,
            overlay_path,
            overlay_file,
            dirty_slots: RwLock::new(BTreeMap::new()),
            next_slot_offset: AtomicU64::new(0),
            chunk_locks: DashMap::new(),
            metrics,
        }))
    }

    pub fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    /// Number of 256 KiB chunks dirtied by writes in this CoW session.
    pub fn dirty_chunk_count(&self) -> usize {
        self.dirty_slots.read().len()
    }

    /// Sorted list of logical 256 KiB chunk indices modified in this CoW session.
    pub fn dirty_chunk_indices(&self) -> Vec<u32> {
        self.dirty_slots.read().keys().copied().collect()
    }

    /// Path to the local CoW dirty-chunk file.
    pub fn overlay_path(&self) -> &Path {
        &self.overlay_path
    }

    fn chunk_valid_len(&self, chunk_idx: u32) -> usize {
        let chunk_start = u64::from(chunk_idx) * (ON_DEMAND_CHUNK_BYTES as u64);
        if chunk_start >= self.total_bytes {
            0
        } else {
            (self.total_bytes - chunk_start).min(ON_DEMAND_CHUNK_BYTES as u64) as usize
        }
    }

    fn read_backing_subrange(
        &self,
        chunk_idx: u32,
        in_chunk_off: usize,
        dst: &mut [u8],
    ) -> Result<(), i32> {
        if dst.is_empty() {
            return Ok(());
        }
        match &self.source {
            CowBaseSource::Chunked {
                core,
                base_blob_id,
                base_num_chunks,
                newest_first_snapshots,
                ..
            } => {
                for snap in newest_first_snapshots {
                    if let Some(&delta_idx) = snap.chunk_map.get(&chunk_idx) {
                        let got = core
                            .read_chunk_subrange(&snap.delta_blob_id, delta_idx, in_chunk_off, dst)
                            .map_err(|_| libc::EIO)?;
                        if got < dst.len() {
                            dst[got..].fill(0);
                        }
                        return Ok(());
                    }
                }
                if let Some(base_id) = base_blob_id {
                    if chunk_idx < *base_num_chunks {
                        let got = core
                            .read_chunk_subrange(base_id, chunk_idx, in_chunk_off, dst)
                            .map_err(|_| libc::EIO)?;
                        if got < dst.len() {
                            dst[got..].fill(0);
                        }
                        return Ok(());
                    }
                }
                dst.fill(0);
                Ok(())
            }
            CowBaseSource::LocalTemplate {
                template_file,
                template_bytes,
                ..
            } => {
                let abs_off =
                    u64::from(chunk_idx) * (ON_DEMAND_CHUNK_BYTES as u64) + (in_chunk_off as u64);
                if abs_off >= *template_bytes {
                    dst.fill(0);
                    return Ok(());
                }
                let avail = ((*template_bytes - abs_off) as usize).min(dst.len());
                template_file
                    .read_exact_at(&mut dst[..avail], abs_off)
                    .map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))?;
                if avail < dst.len() {
                    dst[avail..].fill(0);
                }
                Ok(())
            }
        }
    }

    /// Export dirty 256 KiB chunks written in this CoW session as an immutable
    /// [`BlockSnapshotManifest`] inside `target_core` without full-disk scanning or EROFS repacking.
    pub(crate) fn export_incremental_snapshot_to_core(
        &self,
        target_core: &Arc<BackingStoreCore>,
        snapshot_id: &str,
    ) -> ApiResult<BlockSnapshotManifest> {
        self.overlay_file
            .sync_data()
            .map_err(|e| ApiError::internal(format!("fdatasync CoW overlay: {e}")))?;

        let (base_blob_id, parent_snapshots) = match &self.source {
            CowBaseSource::Chunked {
                base_blob_id,
                oldest_first_snapshot_ids,
                ..
            } => (base_blob_id.clone(), oldest_first_snapshot_ids.clone()),
            CowBaseSource::LocalTemplate { template_path, .. } => {
                // Lazily publish local blank template once into `target_core` so restored VMs have a base blob.
                let tmpl_blob_id = format!(
                    "vm_template:{}",
                    template_path
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_else(|| "default".into())
                );
                if !target_core.has_raw_blob(&tmpl_blob_id) {
                    target_core.publish_raw_blob(&tmpl_blob_id, template_path)?;
                }
                (Some(tmpl_blob_id), Vec::new())
            }
        };

        let dirty_snapshot: Vec<(u32, u64)> = self
            .dirty_slots
            .read()
            .iter()
            .map(|(&c, &slot)| (c, slot))
            .collect();

        let delta_blob_id = format!("snap_blob:{snapshot_id}");
        let delta_slug = safe_layer_slug(&delta_blob_id);
        let l2_blob_dir = target_core.local_l2_dir.join("chunks").join(&delta_slug);
        fs::create_dir_all(&l2_blob_dir)
            .map_err(|e| ApiError::internal(format!("mkdir {}: {e}", l2_blob_dir.display())))?;

        let mut delta_chunks: Vec<Vec<u8>> = Vec::with_capacity(dirty_snapshot.len());
        let mut dirty_refs = Vec::with_capacity(dirty_snapshot.len());
        let mut buf = vec![0u8; ON_DEMAND_CHUNK_BYTES];

        for (dense_idx, (logical_idx, slot_off)) in dirty_snapshot.iter().enumerate() {
            let valid_len = self.chunk_valid_len(*logical_idx);
            let slice = &mut buf[..valid_len];
            self.overlay_file
                .read_exact_at(slice, *slot_off)
                .map_err(|e| {
                    ApiError::internal(format!("read dirty chunk {logical_idx} at {slot_off}: {e}"))
                })?;

            let mut hasher = Sha256::new();
            hasher.update(&*slice);
            let digest = hex::encode(hasher.finalize());

            let chunk_fname = format!("chunk_{dense_idx:06}.bin");
            // Seed node-local L2 cache atomically so immediate local restore incurs zero remote fetches.
            let tmp_l2 =
                l2_blob_dir.join(format!(".{chunk_fname}.{}.tmp", Uuid::new_v4().simple()));
            fs::write(&tmp_l2, &*slice)
                .map_err(|e| ApiError::internal(format!("write L2 delta chunk: {e}")))?;
            fs::rename(&tmp_l2, l2_blob_dir.join(&chunk_fname))
                .map_err(|e| ApiError::internal(format!("rename L2 delta chunk: {e}")))?;
            target_core.evictor.record_insert_and_maybe_evict(
                &delta_slug,
                dense_idx as u32,
                valid_len as u64,
                None,
            );

            delta_chunks.push(slice.to_vec());
            dirty_refs.push(BlockSnapshotChunkRef {
                logical_chunk_index: *logical_idx,
                delta_chunk_index: dense_idx as u32,
                length: valid_len as u32,
                sha256: digest,
            });
        }

        let delta_blob_manifest =
            target_core
                .remote
                .publish_blob_chunks(&delta_slug, &delta_blob_id, &delta_chunks)?;
        target_core
            .blob_sizes
            .insert(delta_blob_id.clone(), delta_blob_manifest.total_bytes);
        target_core
            .blob_manifests
            .insert(delta_blob_id.clone(), delta_blob_manifest);

        let snap_manifest = BlockSnapshotManifest {
            snapshot_id: snapshot_id.to_string(),
            base_blob_id,
            parent_snapshots,
            delta_blob_id,
            total_disk_bytes: self.total_bytes,
            chunk_size_bytes: ON_DEMAND_CHUNK_BYTES,
            dirty_chunks: dirty_refs,
        };
        target_core.persist_block_snapshot_manifest(&snap_manifest)?;

        Ok(snap_manifest)
    }
}

impl FuseVirtualFile for CowBlockEngine {
    fn size_bytes(&self) -> u64 {
        self.total_bytes
    }

    fn is_writable(&self) -> bool {
        true
    }

    fn direct_io(&self) -> bool {
        false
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

            let dirty_slot = self.dirty_slots.read().get(&chunk_idx).copied();
            if let Some(slot_off) = dirty_slot {
                self.overlay_file
                    .read_exact_at(dst, slot_off + (in_chunk_off as u64))
                    .map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))?;
            } else {
                self.read_backing_subrange(chunk_idx, in_chunk_off, dst)?;
            }
            cursor += slice_len;
        }

        debug_assert_eq!(cursor, want);
        Ok(cursor)
    }

    fn write_at(&self, offset: u64, data: &[u8]) -> Result<usize, i32> {
        if data.is_empty() {
            return Ok(0);
        }
        let end = offset.saturating_add(data.len() as u64);
        if end > self.total_bytes {
            return Err(libc::ENOSPC);
        }

        let first_chunk = (offset / (ON_DEMAND_CHUNK_BYTES as u64)) as u32;
        let last_chunk = ((end - 1) / (ON_DEMAND_CHUNK_BYTES as u64)) as u32;

        let mut cursor = 0usize;
        for chunk_idx in first_chunk..=last_chunk {
            let chunk_start = u64::from(chunk_idx) * (ON_DEMAND_CHUNK_BYTES as u64);
            let chunk_end = (chunk_start + (ON_DEMAND_CHUNK_BYTES as u64)).min(self.total_bytes);
            let ov_start = offset.max(chunk_start);
            let ov_end = end.min(chunk_end);
            let in_chunk_off = (ov_start - chunk_start) as usize;
            let slice_len = (ov_end - ov_start) as usize;
            let src = &data[cursor..cursor + slice_len];

            let existing_slot = self.dirty_slots.read().get(&chunk_idx).copied();
            if let Some(slot_off) = existing_slot {
                self.overlay_file
                    .write_all_at(src, slot_off + (in_chunk_off as u64))
                    .map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))?;
            } else {
                with_keyed_lock(&self.chunk_locks, chunk_idx, || -> Result<(), i32> {
                    let recheck = self.dirty_slots.read().get(&chunk_idx).copied();
                    if let Some(slot_off) = recheck {
                        self.overlay_file
                            .write_all_at(src, slot_off + (in_chunk_off as u64))
                            .map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))?;
                    } else {
                        let valid_len = self.chunk_valid_len(chunk_idx);
                        let slot_off = self
                            .next_slot_offset
                            .fetch_add(ON_DEMAND_CHUNK_BYTES as u64, Ordering::Relaxed);

                        if in_chunk_off == 0 && slice_len == valid_len {
                            self.overlay_file
                                .write_all_at(src, slot_off)
                                .map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))?;
                        } else {
                            // Partial chunk write: read-modify-write clean 256 KiB chunk into CoW slot.
                            let mut full = vec![0u8; valid_len];
                            self.read_backing_subrange(chunk_idx, 0, &mut full)?;
                            full[in_chunk_off..in_chunk_off + slice_len].copy_from_slice(src);
                            self.overlay_file
                                .write_all_at(&full, slot_off)
                                .map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))?;
                        }
                        self.dirty_slots.write().insert(chunk_idx, slot_off);
                    }
                    Ok(())
                })?;
            }

            cursor += slice_len;
        }

        self.metrics.record_local_write(data.len() as u64);
        Ok(cursor)
    }

    fn sync(&self) -> Result<(), i32> {
        self.overlay_file
            .sync_data()
            .map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))
    }
}
