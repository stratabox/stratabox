//! Composable Copy-on-Write `OverlayBdVolume` combining an immutable [`OverlayBdStack`] with an
//! optional crash-safe [`ActiveRwLayer`], implementing both [`BlockTargetOps`] and
//! [`FuseVirtualFile`] plus `O(dirty_blocks)` incremental layer commits.

use super::active_rw::{ActiveBlockState, ActiveRwLayer};
use super::lsm_tree::{
    persist_overlaybd_layer_to_core, publish_zfile_blob_to_core, LsmBlockIndex, LsmExtentEntry,
    OverlayBdLayerMeta, OverlayBdStack, OVERLAYBD_BLOCK_SIZE,
};
use super::zfile::ZFileBuilder;
use super::BlockTargetOps;
use crate::backing::{BackingStoreCore, ChunkedBackingStore};
use crate::fuse_dev::FuseVirtualFile;
use std::sync::Arc;
use stratabox_proto::error::{ApiError, ApiResult};

/// Unified CoW block volume serving reads across an immutable [`OverlayBdStack`] and capturing
/// runtime writes and `Discard` tombstones in an optional [`ActiveRwLayer`].
pub struct OverlayBdVolume {
    stack: OverlayBdStack,
    active_rw: Option<Arc<ActiveRwLayer>>,
    virtual_size_bytes: u64,
}

impl OverlayBdVolume {
    /// Construct a read-only volume backed exclusively by an immutable [`OverlayBdStack`].
    pub fn read_only(stack: OverlayBdStack) -> Self {
        let virtual_size_bytes = stack.virtual_size_bytes();
        Self {
            stack,
            active_rw: None,
            virtual_size_bytes,
        }
    }

    /// Construct a writable CoW volume layering `active_rw` over `stack`.
    pub fn writable(stack: OverlayBdStack, active_rw: Arc<ActiveRwLayer>) -> ApiResult<Self> {
        let rw_size = active_rw.virtual_size_bytes();
        if rw_size < stack.virtual_size_bytes() {
            return Err(ApiError::invalid_argument(format!(
                "ActiveRwLayer virtual_size_bytes ({rw_size}) cannot be smaller than OverlayBdStack ({})",
                stack.virtual_size_bytes()
            )));
        }
        Ok(Self {
            stack,
            active_rw: Some(active_rw),
            virtual_size_bytes: rw_size,
        })
    }

    /// Construct a blank writable volume backed only by `active_rw` (unmapped blocks read as `0`).
    pub fn standalone_writable(active_rw: Arc<ActiveRwLayer>) -> ApiResult<Self> {
        let stack = OverlayBdStack::empty(active_rw.virtual_size_bytes())?;
        Self::writable(stack, active_rw)
    }

    pub const fn virtual_size_bytes(&self) -> u64 {
        self.virtual_size_bytes
    }

    pub const fn stack(&self) -> &OverlayBdStack {
        &self.stack
    }

    pub const fn active_rw(&self) -> Option<&Arc<ActiveRwLayer>> {
        self.active_rw.as_ref()
    }

    /// Returns `true` when this volume has at least one lower [`OverlayBdStack`] layer.
    pub fn has_remote_backing(&self) -> bool {
        !self.stack.is_empty()
    }

    /// Sorted, merged `(byte_offset, byte_len)` modified intervals from [`ActiveRwLayer`].
    pub fn dirty_byte_ranges(&self) -> Vec<(u64, u64)> {
        self.active_rw
            .as_ref()
            .map(|rw| rw.dirty_byte_ranges())
            .unwrap_or_default()
    }

    /// Current physical dirty data byte usage in [`ActiveRwLayer`].
    pub fn dirty_data_bytes(&self) -> u64 {
        self.active_rw
            .as_ref()
            .map(|rw| rw.dirty_data_bytes())
            .unwrap_or(0)
    }

    pub const fn size_bytes(&self) -> u64 {
        self.virtual_size_bytes
    }

    pub const fn is_writable(&self) -> bool {
        self.active_rw.is_some()
    }

    pub fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, i32> {
        if buf.is_empty() || offset >= self.virtual_size_bytes {
            return Ok(0);
        }
        let end = offset
            .saturating_add(buf.len() as u64)
            .min(self.virtual_size_bytes);
        let want = (end - offset) as usize;

        match &self.active_rw {
            Some(rw) => rw.read_at_with_fallback(offset, &mut buf[..want], |sub_off, sub_dst| {
                self.read_lower_into(sub_off, sub_dst)
            }),
            None => self
                .stack
                .read_at(offset, &mut buf[..want])
                .map_err(|_| libc::EIO),
        }
    }

    pub fn write_at(&self, offset: u64, data: &[u8]) -> Result<usize, i32> {
        let Some(rw) = &self.active_rw else {
            return Err(libc::EROFS);
        };
        rw.write_at_with_fallback(offset, data, |blk_off, blk_dst| {
            self.read_lower_into(blk_off, blk_dst)
        })
    }

    pub fn flush(&self) -> Result<(), i32> {
        match &self.active_rw {
            Some(rw) => rw.flush(),
            None => Ok(()),
        }
    }

    pub fn discard(&self, offset: u64, len: u64) -> Result<(), i32> {
        let Some(rw) = &self.active_rw else {
            return Err(libc::EROFS);
        };
        rw.discard_with_fallback(offset, len, |blk_off, blk_dst| {
            self.read_lower_into(blk_off, blk_dst)
        })
    }

    fn read_lower_into(&self, sub_off: u64, sub_dst: &mut [u8]) -> Result<(), i32> {
        if sub_off >= self.stack.virtual_size_bytes() {
            sub_dst.fill(0);
            return Ok(());
        }
        let avail = (self.stack.virtual_size_bytes() - sub_off).min(sub_dst.len() as u64) as usize;
        let got = self
            .stack
            .read_at(sub_off, &mut sub_dst[..avail])
            .map_err(|_| libc::EIO)?;
        if got < sub_dst.len() {
            sub_dst[got..].fill(0);
        }
        Ok(())
    }

    /// Flush [`ActiveRwLayer`] and package strictly modified 4 KiB `Data` extents and `Discard`
    /// tombstones into a new compressed `ZFile` + [`LsmBlockIndex`] layer in `store`, seeding L2
    /// cache in `O(dirty_blocks)` without scanning untouched remote blocks.
    pub fn commit_incremental_layer_to_store(
        &self,
        store: &ChunkedBackingStore,
        layer_id: &str,
    ) -> ApiResult<OverlayBdLayerMeta> {
        self.commit_incremental_layer(store.core(), layer_id)
    }

    /// Internal `BackingStoreCore` entry point for `O(dirty_blocks)` incremental layer commit.
    pub(crate) fn commit_incremental_layer(
        &self,
        core: &Arc<BackingStoreCore>,
        layer_id: &str,
    ) -> ApiResult<OverlayBdLayerMeta> {
        let rw = self.active_rw.as_ref().ok_or_else(|| {
            ApiError::invalid_argument("cannot commit incremental layer from a read-only OverlayBdVolume")
        })?;
        if layer_id.trim().is_empty() {
            return Err(ApiError::invalid_argument(
                "OverlayBD incremental layer_id must not be empty",
            ));
        }

        rw.flush()
            .map_err(|code| ApiError::internal(format!("flush ActiveRwLayer failed: errno {code}")))?;

        let modified = rw.snapshot_modified_blocks();
        let mut zbuilder = ZFileBuilder::new();
        let mut extents: Vec<LsmExtentEntry> = Vec::with_capacity(modified.len());
        let mut blk_buf = [0u8; OVERLAYBD_BLOCK_SIZE as usize];
        let mut zfile_offset = 0u64;

        for (lba, state) in modified {
            match state {
                ActiveBlockState::Data(slot_off) => {
                    rw.read_slot_exact(slot_off, &mut blk_buf)?;
                    zbuilder.append(&blk_buf)?;
                    extents.push(LsmExtentEntry::data(lba, 1, zfile_offset));
                    zfile_offset += OVERLAYBD_BLOCK_SIZE;
                }
                ActiveBlockState::Discard => {
                    extents.push(LsmExtentEntry::discard(lba, 1));
                }
            }
        }

        let (zfile_bytes, zhdr, _) = zbuilder.finish_to_vec()?;
        let toc_bytes = zfile_bytes[..zhdr.data_offset as usize].to_vec();
        let zfile_blob_id = format!("obd_zfile:{layer_id}");

        // Publish compressed delta ZFile chunks to remote and seed node-local L2 cache atomically.
        publish_zfile_blob_to_core(core, &zfile_blob_id, &zfile_bytes, true)?;

        let lsm_index = LsmBlockIndex::new(self.virtual_size_bytes, extents)?;
        let meta = OverlayBdLayerMeta {
            layer_id: layer_id.to_string(),
            parent_layers: self.stack.layer_ids_bottom_to_top(),
            zfile_blob_id,
            virtual_size_bytes: self.virtual_size_bytes,
            zfile_logical_bytes: zhdr.logical_size_bytes,
            zfile_physical_bytes: zhdr.physical_size_bytes,
            zfile_sha256: zhdr.sha256,
            lsm_index,
        };
        persist_overlaybd_layer_to_core(core, &meta, &toc_bytes)?;
        core.metrics.record_pack_diff(zhdr.physical_size_bytes);
        Ok(meta)
    }
}

impl BlockTargetOps for OverlayBdVolume {
    fn size_bytes(&self) -> u64 {
        Self::size_bytes(self)
    }

    fn is_writable(&self) -> bool {
        Self::is_writable(self)
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, i32> {
        Self::read_at(self, offset, buf)
    }

    fn write_at(&self, offset: u64, data: &[u8]) -> Result<usize, i32> {
        Self::write_at(self, offset, data)
    }

    fn flush(&self) -> Result<(), i32> {
        Self::flush(self)
    }

    fn discard(&self, offset: u64, len: u64) -> Result<(), i32> {
        Self::discard(self, offset, len)
    }
}

impl FuseVirtualFile for OverlayBdVolume {
    fn size_bytes(&self) -> u64 {
        Self::size_bytes(self)
    }

    fn is_writable(&self) -> bool {
        Self::is_writable(self)
    }

    fn direct_io(&self) -> bool {
        false
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, i32> {
        Self::read_at(self, offset, buf)
    }

    fn write_at(&self, offset: u64, data: &[u8]) -> Result<usize, i32> {
        Self::write_at(self, offset, data)
    }

    fn sync(&self) -> Result<(), i32> {
        Self::flush(self)
    }
}
