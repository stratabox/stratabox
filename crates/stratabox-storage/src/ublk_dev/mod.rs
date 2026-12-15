//! Pure-Rust Linux `ublk` (`io_uring` `IORING_OP_URING_CMD`) userspace block driver with
//! transparent `/dev/loopN` + [`FuseServer`] fallback.

pub mod abi;
pub(super) mod ctrl;
pub mod device;
pub(super) mod loop_fuse;
pub mod queue;
pub mod uring;

pub use crate::overlaybd::BlockTargetOps as UblkBlockTarget;
pub use device::{
    detach_ublk_device_by_id, detach_ublk_device_by_path, gc_stale_ublk_devices,
    probe_ublk_available, LoopFuseBlockDevice, UblkDevice,
};
pub use queue::execute_ublk_io_op;

use abi::UBLK_LOGICAL_BLOCK_SIZE;
use crate::block_metrics::{BlockDeviceBackend, BlockIoMetrics, MeteredBlockTarget};
use crate::fuse_dev::FuseServer;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use stratabox_proto::error::{ApiError, ApiResult};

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
        Self::attach_opt_metrics(mode, target, fallback_fuse, None)
    }

    /// Attach `target` as a kernel block device while recording block I/O operations, durations,
    /// errors, and active `ublk` / `loop_fuse` device gauges into `metrics`.
    pub fn attach_with_metrics(
        mode: BlockBackendMode,
        target: Arc<dyn UblkBlockTarget>,
        fallback_fuse: Option<Arc<FuseServer>>,
        metrics: Arc<BlockIoMetrics>,
    ) -> ApiResult<Self> {
        Self::attach_opt_metrics(mode, target, fallback_fuse, Some(metrics))
    }

    fn attach_opt_metrics(
        mode: BlockBackendMode,
        target: Arc<dyn UblkBlockTarget>,
        fallback_fuse: Option<Arc<FuseServer>>,
        metrics: Option<Arc<BlockIoMetrics>>,
    ) -> ApiResult<Self> {
        let size = target.size_bytes();
        if size == 0 || !size.is_multiple_of(UBLK_LOGICAL_BLOCK_SIZE) {
            return Err(ApiError::invalid_argument(format!(
                "managed block target size must be non-zero and 4 KiB-aligned, got {size}"
            )));
        }

        let effective_target: Arc<dyn UblkBlockTarget> = match &metrics {
            Some(m) => Arc::new(MeteredBlockTarget::new(target, Arc::clone(m))),
            None => target,
        };

        let mut dev = match mode {
            BlockBackendMode::UblkOnly => UblkDevice::attach(effective_target).map(Self::Ublk)?,
            BlockBackendMode::LoopFuseOnly => {
                LoopFuseBlockDevice::attach(effective_target, fallback_fuse).map(Self::LoopFuse)?
            }
            BlockBackendMode::Auto => {
                if probe_ublk_available() {
                    match UblkDevice::attach(Arc::clone(&effective_target)) {
                        Ok(mut dev) => {
                            if let Some(m) = &metrics {
                                dev.set_gauge_guard(m.register_device(BlockDeviceBackend::Ublk));
                            }
                            let managed = Self::Ublk(dev);
                            disable_block_device_readahead(managed.device_path());
                            return Ok(managed);
                        }
                        Err(err) => {
                            tracing::warn!(
                                error = %err,
                                "ublk attach failed in Auto mode; falling back to loop_fuse"
                            );
                        }
                    }
                }
                LoopFuseBlockDevice::attach(effective_target, fallback_fuse).map(Self::LoopFuse)?
            }
        };
        if let Some(m) = &metrics {
            match &mut dev {
                Self::Ublk(d) => d.set_gauge_guard(m.register_device(BlockDeviceBackend::Ublk)),
                Self::LoopFuse(d) => {
                    d.set_gauge_guard(m.register_device(BlockDeviceBackend::LoopFuse))
                }
            }
        }
        disable_block_device_readahead(dev.device_path());
        Ok(dev)
    }

    /// Reattach a quiesced `/dev/ublkb{dev_id}` after a daemon hot-upgrade.
    pub fn recover_ublk(dev_id: u32, target: Arc<dyn UblkBlockTarget>) -> ApiResult<Self> {
        Self::recover_ublk_opt_metrics(dev_id, target, None)
    }

    /// Reattach a quiesced `/dev/ublkb{dev_id}` after a daemon hot-upgrade while wiring `metrics`.
    pub fn recover_ublk_with_metrics(
        dev_id: u32,
        target: Arc<dyn UblkBlockTarget>,
        metrics: Arc<BlockIoMetrics>,
    ) -> ApiResult<Self> {
        Self::recover_ublk_opt_metrics(dev_id, target, Some(metrics))
    }

    fn recover_ublk_opt_metrics(
        dev_id: u32,
        target: Arc<dyn UblkBlockTarget>,
        metrics: Option<Arc<BlockIoMetrics>>,
    ) -> ApiResult<Self> {
        let effective_target: Arc<dyn UblkBlockTarget> = match &metrics {
            Some(m) => Arc::new(MeteredBlockTarget::new(target, Arc::clone(m))),
            None => target,
        };
        let mut dev = UblkDevice::recover_existing(dev_id, effective_target)?;
        if let Some(m) = &metrics {
            dev.set_gauge_guard(m.register_device(BlockDeviceBackend::Ublk));
        }
        let managed = Self::Ublk(dev);
        disable_block_device_readahead(managed.device_path());
        Ok(managed)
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

fn disable_block_device_readahead(dev_path: &Path) {
    if let Some(name) = dev_path.file_name().and_then(|n| n.to_str()) {
        let sysfs_ra = format!("/sys/block/{name}/queue/read_ahead_kb");
        let _ = fs::write(sysfs_ra, b"0\n");
    }
}
