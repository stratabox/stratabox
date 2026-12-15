//! Native OverlayBD block storage format (`ZFile` random-access compression, 4 KiB block LSM-Tree
//! extent and discard-tombstone index, crash-safe WAL-backed `ActiveRwLayer`, and composable
//! `OverlayBdVolume`).

pub mod active_rw;
pub mod lsm_tree;
pub mod volume;
pub mod zfile;

pub use active_rw::{ActiveRwLayer, ACTIVE_DATA_FILENAME, ACTIVE_WAL_FILENAME};
pub use lsm_tree::{
    has_overlaybd_layer_in_store, import_raw_disk_to_overlaybd_store,
    load_overlaybd_layer_from_store, LsmBlockIndex, LsmExtentEntry, LsmExtentKind,
    OverlayBdLayerMeta, OverlayBdStack, OVERLAYBD_BLOCK_SIZE, OVERLAYBD_LSM_FORMAT_VERSION,
};
pub use volume::OverlayBdVolume;
pub use zfile::{
    decode_toc_bytes, encode_toc_bytes, ZFileBuilder, ZFileFrameEntry, ZFileHeader, ZFileReader,
    DEFAULT_ZFILE_FRAME_BYTES, DEFAULT_ZFILE_ZSTD_LEVEL, ZFILE_FLAG_RAW, ZFILE_FLAG_ZERO,
    ZFILE_FLAG_ZSTD, ZFILE_HEADER_BYTES, ZFILE_MAGIC, ZFILE_VERSION,
};

/// Synchronous random-access block device target interface implemented by [`OverlayBdVolume`]
/// for userspace block drivers (`ublk` and `/dev/loop` FUSE adapters).
pub trait BlockTargetOps: Send + Sync + 'static {
    /// Logical virtual block device capacity in bytes (4 KiB aligned).
    fn size_bytes(&self) -> u64;

    /// Whether write, flush, and discard operations are permitted on this target.
    fn is_writable(&self) -> bool;

    /// Read `[offset .. offset + buf.len())` into `buf`, returning bytes copied or a positive `errno`.
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, i32>;

    /// Write `data` at `offset`, returning bytes written or a positive `errno`.
    fn write_at(&self, offset: u64, data: &[u8]) -> Result<usize, i32> {
        let _ = (offset, data);
        Err(libc::EROFS)
    }

    /// Flush dirty data and metadata buffers to durable storage, returning `Ok(())` or a positive `errno`.
    fn flush(&self) -> Result<(), i32> {
        Ok(())
    }

    /// Discard `[offset .. offset + len)` so subsequent reads return zeroed bytes without
    /// falling through to lower CoW layers.
    fn discard(&self, offset: u64, len: u64) -> Result<(), i32> {
        let _ = (offset, len);
        if self.is_writable() {
            Ok(())
        } else {
            Err(libc::EROFS)
        }
    }

    /// Record a transport-level request rejection detected prior to target I/O dispatch.
    fn record_driver_error(&self) {}
}
