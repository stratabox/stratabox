//! Pure-Rust Linux `ublk` (`io_uring` `IORING_OP_URING_CMD`) userspace block driver with
//! transparent `/dev/loopN` + [`FuseServer`] fallback.

pub mod abi;
pub(super) mod ctrl;
pub mod device;
pub(super) mod loop_fuse;
pub mod queue;
pub mod uring;

pub use device::{
    gc_stale_ublk_devices, probe_ublk_available, LoopFuseBlockDevice, UblkDevice,
};
pub use queue::execute_ublk_io_op;

use abi::UBLK_LOGICAL_BLOCK_SIZE;
use crate::fuse_dev::FuseServer;
use std::path::Path;
use std::sync::Arc;
use stratabox_proto::error::{ApiError, ApiResult};

/// Storage target trait exposed as a Linux block device via [`UblkDevice`] or [`LoopFuseBlockDevice`].
pub trait UblkBlockTarget: Send + Sync + 'static {
    /// Logical capacity in bytes (non-zero multiple of 4096).
    fn size_bytes(&self) -> u64;

    /// Whether write and discard commands are permitted on this target.
    fn is_writable(&self) -> bool;

    /// Read bytes starting at `offset` into `buf`, returning bytes copied or a positive `errno`.
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, i32>;

    /// Write `data` starting at `offset`, returning bytes written or a positive `errno`.
    fn write_at(&self, offset: u64, data: &[u8]) -> Result<usize, i32> {
        let _ = (offset, data);
        Err(libc::EROFS)
    }

    /// Flush durable state to backing storage (`REQ_OP_FLUSH` / `fsync`).
    fn flush(&self) -> Result<(), i32> {
        Ok(())
    }

    /// Punch hole or record a zeroed discard tombstone across `[offset, offset + len)`.
    fn discard(&self, offset: u64, len: u64) -> Result<(), i32> {
        let _ = (offset, len);
        if self.is_writable() {
            Ok(())
        } else {
            Err(libc::EROFS)
        }
    }
}

/// Kernel block attachment preference for [`ManagedBlockDevice::attach`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BlockBackendMode {
    /// Prefer `ublk` (`/dev/ublkbN`) when `/dev/ublk-control` is available, otherwise fall back
    /// seamlessly to `/dev/loopN` + [`FuseServer`].
    #[default]
    Auto,
    /// Require `ublk` (`/dev/ublkbN`) without falling back.
    UblkOnly,
    /// Force `/dev/loopN` + [`FuseServer`] even if `ublk` is available.
    LoopFuseOnly,
}

/// Unified RAII handle for a kernel block device backed by [`UblkBlockTarget`].
pub enum ManagedBlockDevice {
    Ublk(UblkDevice),
    LoopFuse(LoopFuseBlockDevice),
}

impl ManagedBlockDevice {
    /// Attach `target` as a kernel block device according to `mode`.
    ///
    /// When falling back to `LoopFuse`, reuses `fallback_fuse` if `Some`, or mounts a dedicated
    /// temporary [`FuseServer`] torn down automatically on [`Self::detach`] / `Drop` if `None`.
    pub fn attach(
        mode: BlockBackendMode,
        target: Arc<dyn UblkBlockTarget>,
        fallback_fuse: Option<Arc<FuseServer>>,
    ) -> ApiResult<Self> {
        let size = target.size_bytes();
        if size == 0 || !size.is_multiple_of(UBLK_LOGICAL_BLOCK_SIZE) {
            return Err(ApiError::invalid_argument(format!(
                "managed block target size must be non-zero and 4 KiB-aligned, got {size}"
            )));
        }

        match mode {
            BlockBackendMode::UblkOnly => UblkDevice::attach(target).map(Self::Ublk),
            BlockBackendMode::LoopFuseOnly => {
                LoopFuseBlockDevice::attach(target, fallback_fuse).map(Self::LoopFuse)
            }
            BlockBackendMode::Auto => {
                if probe_ublk_available() {
                    match UblkDevice::attach(Arc::clone(&target)) {
                        Ok(dev) => return Ok(Self::Ublk(dev)),
                        Err(err) => {
                            tracing::warn!(
                                error = %err,
                                "ublk attach failed in Auto mode; falling back to loop_fuse"
                            );
                        }
                    }
                }
                LoopFuseBlockDevice::attach(target, fallback_fuse).map(Self::LoopFuse)
            }
        }
    }

    /// Reattach a quiesced `/dev/ublkb{dev_id}` after a daemon hot-upgrade.
    pub fn recover_ublk(dev_id: u32, target: Arc<dyn UblkBlockTarget>) -> ApiResult<Self> {
        UblkDevice::recover_existing(dev_id, target).map(Self::Ublk)
    }

    /// Kernel block device node path (`/dev/ublkbN` or `/dev/loopN`).
    pub fn device_path(&self) -> &Path {
        match self {
            Self::Ublk(d) => d.device_path(),
            Self::LoopFuse(d) => d.device_path(),
        }
    }

    /// Driver backend identifier (`"ublk"` or `"loop_fuse"`).
    pub fn backend_kind(&self) -> &'static str {
        match self {
            Self::Ublk(_) => "ublk",
            Self::LoopFuse(_) => "loop_fuse",
        }
    }

    /// Kernel `ublk` device ID when backed by `ublk`, or `None` for `loop_fuse`.
    pub fn ublk_dev_id(&self) -> Option<u32> {
        match self {
            Self::Ublk(d) => Some(d.dev_id()),
            Self::LoopFuse(_) => None,
        }
    }

    /// Underlying [`UblkBlockTarget`].
    pub fn target(&self) -> &Arc<dyn UblkBlockTarget> {
        match self {
            Self::Ublk(d) => d.target(),
            Self::LoopFuse(d) => d.target(),
        }
    }

    pub fn size_bytes(&self) -> u64 {
        match self {
            Self::Ublk(d) => d.size_bytes(),
            Self::LoopFuse(d) => d.size_bytes(),
        }
    }

    pub fn is_writable(&self) -> bool {
        match self {
            Self::Ublk(d) => d.is_writable(),
            Self::LoopFuse(d) => d.is_writable(),
        }
    }

    /// Flush both the kernel block device buffer cache and the underlying target.
    pub fn sync(&self) -> ApiResult<()> {
        match self {
            Self::Ublk(d) => d.sync(),
            Self::LoopFuse(d) => d.sync(),
        }
    }

    /// Quiesce the userspace driver for a zero-downtime daemon hot-upgrade without deleting the device.
    pub fn quiesce_for_hot_upgrade(&self) -> ApiResult<()> {
        match self {
            Self::Ublk(d) => d.quiesce_for_hot_upgrade(),
            Self::LoopFuse(d) => d.quiesce_for_hot_upgrade(),
        }
    }

    /// Deterministically stop and detach the kernel block device.
    pub fn detach(&self) -> ApiResult<()> {
        match self {
            Self::Ublk(d) => d.detach(),
            Self::LoopFuse(d) => d.detach(),
        }
    }
}
