//! Block-level immutable LSM-Tree extent and discard-tombstone index (`LsmBlockIndex`,
//! `LsmExtentEntry`, `OverlayBdLayerMeta`, `OverlayBdStack`) at 4 KiB granularity.

mod store_io;

pub use store_io::{
    has_overlaybd_layer_in_store, import_raw_disk_to_overlaybd_store,
    load_overlaybd_layer_from_store,
};
#[allow(unused_imports)]
pub(crate) use store_io::{
    has_overlaybd_layer_in_core, import_raw_disk_to_overlaybd_core,
    persist_overlaybd_layer_to_core, prefetch_overlaybd_layer_from_core,
    publish_zfile_blob_to_core,
};

use super::zfile::ZFileReader;
use crate::backing::{BackingStoreCore, ChunkedBackingStore};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use stratabox_proto::error::{ApiError, ApiResult};

/// Logical block granularity (4 KiB) for OverlayBD LSM-Tree extents and `ActiveRwLayer` slots.
pub const OVERLAYBD_BLOCK_SIZE: u64 = 4096;

/// On-disk schema version for [`LsmBlockIndex`].
pub const OVERLAYBD_LSM_FORMAT_VERSION: u32 = 1;

/// Mapping semantics of an [`LsmExtentEntry`] inside an [`LsmBlockIndex`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LsmExtentKind {
    /// Mapped to uncompressed logical offset `zfile_offset` inside this layer's `ZFile`.
    Data,
    /// Explicit zero tombstone masking any data at the same LBAs in lower layers.
    Discard,
}

/// Contiguous 4 KiB LBA extent entry inside an immutable [`LsmBlockIndex`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LsmExtentEntry {
    pub lba: u64,
    pub block_count: u32,
    pub kind: LsmExtentKind,
    #[serde(default)]
    pub zfile_offset: u64,
}

impl LsmExtentEntry {
    pub const fn data(lba: u64, block_count: u32, zfile_offset: u64) -> Self {
        Self {
            lba,
            block_count,
            kind: LsmExtentKind::Data,
            zfile_offset,
        }
    }

    pub const fn discard(lba: u64, block_count: u32) -> Self {
        Self {
            lba,
            block_count,
            kind: LsmExtentKind::Discard,
            zfile_offset: 0,
        }
    }

    pub const fn is_data(&self) -> bool {
        matches!(self.kind, LsmExtentKind::Data)
    }

    pub const fn is_discard(&self) -> bool {
        matches!(self.kind, LsmExtentKind::Discard)
    }

    pub const fn end_lba(&self) -> u64 {
        self.lba + (self.block_count as u64)
    }

    pub const fn byte_offset(&self) -> u64 {
        self.lba * OVERLAYBD_BLOCK_SIZE
    }

    pub const fn byte_len(&self) -> u64 {
        (self.block_count as u64) * OVERLAYBD_BLOCK_SIZE
    }
}

/// Sorted, non-overlapping 4 KiB block extent index for a single immutable OverlayBD layer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LsmBlockIndex {
    pub format_version: u32,
    pub block_size_bytes: u32,
    pub virtual_size_bytes: u64,
    pub extents: Vec<LsmExtentEntry>,
}

impl LsmBlockIndex {
    /// Validate, sort, and coalesce non-overlapping extents for a `virtual_size_bytes` volume.
    pub fn new(virtual_size_bytes: u64, mut extents: Vec<LsmExtentEntry>) -> ApiResult<Self> {
        if virtual_size_bytes == 0 || !virtual_size_bytes.is_multiple_of(OVERLAYBD_BLOCK_SIZE) {
            return Err(ApiError::invalid_argument(format!(
                "OverlayBD virtual_size_bytes must be non-zero and 4 KiB aligned, got {virtual_size_bytes}"
            )));
        }
        let total_blocks = virtual_size_bytes / OVERLAYBD_BLOCK_SIZE;
        extents.sort_by_key(|e| e.lba);

        let mut merged: Vec<LsmExtentEntry> = Vec::with_capacity(extents.len());
        for ext in extents {
            if ext.block_count == 0 {
                return Err(ApiError::invalid_argument(
                    "LsmExtentEntry block_count must be greater than zero",
                ));
            }
            if ext.end_lba() > total_blocks {
                return Err(ApiError::invalid_argument(format!(
                    "LsmExtentEntry LBA range {}..{} exceeds volume total_blocks {total_blocks}",
                    ext.lba,
                    ext.end_lba()
                )));
            }
            if ext.is_data() && !ext.zfile_offset.is_multiple_of(OVERLAYBD_BLOCK_SIZE) {
                return Err(ApiError::invalid_argument(format!(
                    "LsmExtentEntry zfile_offset {} is not 4 KiB aligned",
                    ext.zfile_offset
                )));
            }
            if let Some(prev) = merged.last_mut() {
                if ext.lba < prev.end_lba() {
                    return Err(ApiError::invalid_argument(format!(
                        "overlapping LsmExtentEntry at LBA {} (previous ends at {})",
                        ext.lba,
                        prev.end_lba()
                    )));
                }
                let contiguous_lba = prev.end_lba() == ext.lba;
                let compatible = match (prev.kind, ext.kind) {
                    (LsmExtentKind::Discard, LsmExtentKind::Discard) => true,
                    (LsmExtentKind::Data, LsmExtentKind::Data) => {
                        prev.zfile_offset + prev.byte_len() == ext.zfile_offset
                    }
                    _ => false,
                };
                if contiguous_lba && compatible {
                    if let Some(sum_blocks) = prev.block_count.checked_add(ext.block_count) {
                        prev.block_count = sum_blocks;
                        continue;
                    }
                }
            }
            merged.push(ext);
        }

        Ok(Self {
            format_version: OVERLAYBD_LSM_FORMAT_VERSION,
            block_size_bytes: OVERLAYBD_BLOCK_SIZE as u32,
            virtual_size_bytes,
            extents: merged,
        })
    }

    pub fn empty(virtual_size_bytes: u64) -> ApiResult<Self> {
        Self::new(virtual_size_bytes, Vec::new())
    }

    pub const fn total_blocks(&self) -> u64 {
        self.virtual_size_bytes / OVERLAYBD_BLOCK_SIZE
    }

    pub fn data_block_count(&self) -> u64 {
        self.extents
            .iter()
            .filter(|e| e.is_data())
            .map(|e| u64::from(e.block_count))
            .sum()
    }

    pub fn discard_block_count(&self) -> u64 {
        self.extents
            .iter()
            .filter(|e| e.is_discard())
            .map(|e| u64::from(e.block_count))
            .sum()
    }

    /// Return the index of the first extent whose `end_lba() > start_lba` in `O(log N)`.
    pub fn find_first_overlapping(&self, start_lba: u64) -> usize {
        self.extents.partition_point(|e| e.end_lba() <= start_lba)
    }
}

/// Persisted metadata manifest for a single OverlayBD (`ZFile` + `LsmBlockIndex`) layer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverlayBdLayerMeta {
    pub layer_id: String,
    /// Ordered ancestor layer IDs from bottom (oldest base) to immediate parent.
    #[serde(default)]
    pub parent_layers: Vec<String>,
    pub zfile_blob_id: String,
    pub virtual_size_bytes: u64,
    pub zfile_logical_bytes: u64,
    pub zfile_physical_bytes: u64,
    pub zfile_sha256: String,
    pub lsm_index: LsmBlockIndex,
}

struct StackLayer {
    meta: OverlayBdLayerMeta,
    reader: ZFileReader,
}

/// Immutable stacked OverlayBD read resolver (`top..bottom`) combining multiple `ZFile` +
/// [`LsmBlockIndex`] layers with zero remote data chunk fetches at open time.
pub struct OverlayBdStack {
    virtual_size_bytes: u64,
    layers_top_to_bottom: Vec<StackLayer>,
}

impl OverlayBdStack {
    /// Construct an empty read-as-zero stack of `virtual_size_bytes`.
    pub fn empty(virtual_size_bytes: u64) -> ApiResult<Self> {
        if virtual_size_bytes == 0 || !virtual_size_bytes.is_multiple_of(OVERLAYBD_BLOCK_SIZE) {
            return Err(ApiError::invalid_argument(format!(
                "OverlayBdStack virtual_size_bytes must be non-zero and 4 KiB aligned, got {virtual_size_bytes}"
            )));
        }
        Ok(Self {
            virtual_size_bytes,
            layers_top_to_bottom: Vec::new(),
        })
    }

    /// Construct a stack from pre-opened `(OverlayBdLayerMeta, ZFileReader)` pairs ordered bottom-to-top.
    pub fn from_layers(
        layers_bottom_to_top: Vec<(OverlayBdLayerMeta, ZFileReader)>,
    ) -> ApiResult<Self> {
        if layers_bottom_to_top.is_empty() {
            return Err(ApiError::invalid_argument(
                "OverlayBdStack::from_layers requires at least one layer",
            ));
        }
        let mut max_virtual = 0u64;
        let mut stack = Vec::with_capacity(layers_bottom_to_top.len());
        for (meta, reader) in layers_bottom_to_top {
            if meta.virtual_size_bytes == 0
                || !meta.virtual_size_bytes.is_multiple_of(OVERLAYBD_BLOCK_SIZE)
            {
                return Err(ApiError::invalid_argument(format!(
                    "layer {:?} has invalid virtual_size_bytes {}",
                    meta.layer_id, meta.virtual_size_bytes
                )));
            }
            max_virtual = max_virtual.max(meta.virtual_size_bytes);
            stack.push(StackLayer { meta, reader });
        }
        stack.reverse();
        Ok(Self {
            virtual_size_bytes: max_virtual,
            layers_top_to_bottom: stack,
        })
    }

    /// Open a multi-layer stack from `store` ordered bottom-to-top, expanding recorded
    /// `parent_layers` automatically and prefetching only compact metadata (`0` data chunk fetches).
    pub fn open_from_store(
        store: &ChunkedBackingStore,
        layer_ids_bottom_to_top: &[String],
    ) -> ApiResult<Self> {
        Self::open_from_core(store.core(), layer_ids_bottom_to_top)
    }

    pub(crate) fn open_from_core(
        core: &Arc<BackingStoreCore>,
        layer_ids_bottom_to_top: &[String],
    ) -> ApiResult<Self> {
        if layer_ids_bottom_to_top.is_empty() {
            return Err(ApiError::invalid_argument(
                "OverlayBdStack::open requires at least one layer_id",
            ));
        }

        let mut expanded_ids: Vec<String> = Vec::new();
        let mut prefetched: Vec<(String, OverlayBdLayerMeta, Vec<u8>)> = Vec::new();

        for lid in layer_ids_bottom_to_top {
            let (meta, toc) = prefetch_overlaybd_layer_from_core(core, lid)?;
            for anc in &meta.parent_layers {
                if !expanded_ids.iter().any(|x| x == anc) {
                    expanded_ids.push(anc.clone());
                }
            }
            if !expanded_ids.iter().any(|x| x == lid) {
                expanded_ids.push(lid.clone());
            }
            prefetched.push((lid.clone(), meta, toc));
        }

        let mut layers_bottom_to_top = Vec::with_capacity(expanded_ids.len());
        for eid in &expanded_ids {
            let (meta, toc) =
                if let Some((_, m, t)) = prefetched.iter().find(|(id, _, _)| id == eid) {
                    (m.clone(), t.clone())
                } else {
                    prefetch_overlaybd_layer_from_core(core, eid)?
                };
            let reader =
                ZFileReader::open_from_core_with_toc(Arc::clone(core), &meta.zfile_blob_id, &toc)?;
            layers_bottom_to_top.push((meta, reader));
        }

        Self::from_layers(layers_bottom_to_top)
    }

    pub const fn virtual_size_bytes(&self) -> u64 {
        self.virtual_size_bytes
    }

    pub fn is_empty(&self) -> bool {
        self.layers_top_to_bottom.is_empty()
    }

    pub fn layer_count(&self) -> usize {
        self.layers_top_to_bottom.len()
    }

    pub fn layers_bottom_to_top(&self) -> Vec<&OverlayBdLayerMeta> {
        self.layers_top_to_bottom
            .iter()
            .rev()
            .map(|l| &l.meta)
            .collect()
    }

    pub fn layer_ids_bottom_to_top(&self) -> Vec<String> {
        self.layers_top_to_bottom
            .iter()
            .rev()
            .map(|l| l.meta.layer_id.clone())
            .collect()
    }

    pub fn zfile_blob_ids(&self) -> Vec<String> {
        self.layers_top_to_bottom
            .iter()
            .map(|l| l.meta.zfile_blob_id.clone())
            .collect()
    }

    /// Resolve an arbitrary `[offset .. offset + buf.len())` read top-down (`top..bottom`),
    /// splitting across partially overlapping extents, honoring `Discard` tombstones, and
    /// zero-filling unmapped holes.
    pub fn read_at(&self, offset: u64, buf: &mut [u8]) -> ApiResult<usize> {
        if buf.is_empty() || offset >= self.virtual_size_bytes {
            return Ok(0);
        }
        let end = offset
            .saturating_add(buf.len() as u64)
            .min(self.virtual_size_bytes);
        let want = (end - offset) as usize;
        self.resolve_range(0, offset, &mut buf[..want])?;
        Ok(want)
    }

    fn resolve_range(&self, layer_idx: usize, byte_start: u64, dst: &mut [u8]) -> ApiResult<()> {
        if dst.is_empty() {
            return Ok(());
        }
        if layer_idx >= self.layers_top_to_bottom.len() {
            dst.fill(0);
            return Ok(());
        }

        let layer = &self.layers_top_to_bottom[layer_idx];
        let byte_end = byte_start + (dst.len() as u64);
        let start_lba = byte_start / OVERLAYBD_BLOCK_SIZE;
        let mut ext_idx = layer.meta.lsm_index.find_first_overlapping(start_lba);
        let mut cursor = byte_start;

        while cursor < byte_end {
            let Some(ext) = layer.meta.lsm_index.extents.get(ext_idx) else {
                let rel = (cursor - byte_start) as usize;
                self.resolve_range(layer_idx + 1, cursor, &mut dst[rel..])?;
                break;
            };

            let ext_start = ext.byte_offset();
            if ext_start >= byte_end {
                let rel = (cursor - byte_start) as usize;
                self.resolve_range(layer_idx + 1, cursor, &mut dst[rel..])?;
                break;
            }

            if ext_start > cursor {
                let gap_end = ext_start.min(byte_end);
                let rel_start = (cursor - byte_start) as usize;
                let rel_end = (gap_end - byte_start) as usize;
                self.resolve_range(layer_idx + 1, cursor, &mut dst[rel_start..rel_end])?;
                cursor = gap_end;
                continue;
            }

            let ext_end = ext_start + ext.byte_len();
            let seg_end = ext_end.min(byte_end);
            let rel_start = (cursor - byte_start) as usize;
            let rel_end = (seg_end - byte_start) as usize;

            match ext.kind {
                LsmExtentKind::Discard => {
                    dst[rel_start..rel_end].fill(0);
                }
                LsmExtentKind::Data => {
                    let zfile_pos = ext.zfile_offset + (cursor - ext_start);
                    let got = layer.reader.read_at(zfile_pos, &mut dst[rel_start..rel_end])?;
                    if got != rel_end - rel_start {
                        return Err(ApiError::internal(format!(
                            "short ZFile read in layer {:?} at zfile_offset {zfile_pos}",
                            layer.meta.layer_id
                        )));
                    }
                }
            }

            cursor = seg_end;
            if seg_end == ext_end {
                ext_idx += 1;
            }
        }
        Ok(())
    }
}
