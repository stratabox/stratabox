//! Pure-Rust Linux `ublk` (`/dev/ublkcN` + `/dev/ublkbN`) device lifecycle and hot-upgrade recovery.

pub use super::ctrl::{
    detach_ublk_device_by_id, detach_ublk_device_by_path, gc_stale_ublk_devices,
    probe_ublk_available,
};
pub use super::loop_fuse::LoopFuseBlockDevice;

use super::abi::{
    ublk_block_dev_path, ublk_char_dev_path, UblkParamBasic, UblkParamDiscard, UblkParams,
    UblksrvCtrlDevInfo, UBLK_ATTR_READ_ONLY, UBLK_CMD_DEL_DEV, UBLK_CMD_END_USER_RECOVERY,
    UBLK_CMD_START_DEV, UBLK_CMD_START_USER_RECOVERY, UBLK_CMD_STOP_DEV, UBLK_DEFAULT_MAX_IO_BYTES,
    UBLK_DEFAULT_QUEUE_DEPTH, UBLK_LOGICAL_BLOCK_SHIFT, UBLK_LOGICAL_BLOCK_SIZE, UBLK_OPT_IO_SHIFT,
    UBLK_PARAMS_V1_LEN, UBLK_PARAM_TYPE_BASIC, UBLK_PARAM_TYPE_DISCARD, UBLK_SECTOR_SIZE,
    UBLK_U_CMD_DEL_DEV, UBLK_U_CMD_END_USER_RECOVERY, UBLK_U_CMD_START_DEV,
    UBLK_U_CMD_START_USER_RECOVERY, UBLK_U_CMD_STOP_DEV,
};
use super::ctrl::{ensure_ublk_node, open_ublk_char, UblkCtrlClient};
use super::loop_fuse::sync_block_node;
use super::queue::{spawn_ublk_queue_worker, QueueStopHandle, QueueWorkerConfig};
use super::UblkBlockTarget;
use crate::block_metrics::BlockDeviceGaugeGuard;
use parking_lot::Mutex;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use stratabox_proto::error::{ApiError, ApiResult};

/// Live Linux `ublk` userspace block device (`/dev/ublkb{id}`) driven by `IORING_OP_URING_CMD`.
pub struct UblkDevice {
    dev_id: u32,
    ioctl_encode: bool,
    block_dev_path: PathBuf,
    char_dev_path: PathBuf,
    target: Arc<dyn UblkBlockTarget>,
    stop_handle: Arc<QueueStopHandle>,
    worker: Mutex<Option<JoinHandle<()>>>,
    gauge_guard: Option<BlockDeviceGaugeGuard>,
    quiesced: AtomicBool,
    detached: AtomicBool,
}

impl UblkDevice {
    /// Provision a new `/dev/ublkb{id}` block device backed by `target`.
    pub fn attach(target: Arc<dyn UblkBlockTarget>) -> ApiResult<Self> {
        let size_bytes = target.size_bytes();
        if size_bytes == 0 || !size_bytes.is_multiple_of(UBLK_LOGICAL_BLOCK_SIZE) {
            return Err(ApiError::invalid_argument(format!(
                "ublk target size must be non-zero and 4 KiB-aligned, got {size_bytes}"
            )));
        }

        let mut ctrl = UblkCtrlClient::open()?;
        // SAFETY: `getpid()` has no preconditions.
        let pid = unsafe { libc::getpid() };
        let req_info = UblksrvCtrlDevInfo {
            nr_hw_queues: 1,
            queue_depth: UBLK_DEFAULT_QUEUE_DEPTH,
            max_io_buf_bytes: UBLK_DEFAULT_MAX_IO_BYTES,
            dev_id: u32::MAX,
            ublksrv_pid: pid,
            ..UblksrvCtrlDevInfo::default()
        };
        let (dev_info, ioctl_encode) = ctrl.add_dev(req_info)?;
        let dev_id = dev_info.dev_id;

        let setup_res =
            (|| -> ApiResult<(Arc<QueueStopHandle>, JoinHandle<()>, PathBuf, PathBuf)> {
                let max_sectors = dev_info.max_io_buf_bytes / (UBLK_SECTOR_SIZE as u32);
                let writable = target.is_writable();
                let mut types = UBLK_PARAM_TYPE_BASIC;
                let mut attrs = 0u32;
                let mut discard = UblkParamDiscard::default();
                if writable {
                    types |= UBLK_PARAM_TYPE_DISCARD;
                    discard = UblkParamDiscard {
                        discard_alignment: UBLK_LOGICAL_BLOCK_SIZE as u32,
                        discard_granularity: UBLK_LOGICAL_BLOCK_SIZE as u32,
                        max_discard_sectors: max_sectors,
                        max_write_zeroes_sectors: max_sectors,
                        max_discard_segments: 1,
                        reserved0: 0,
                    };
                } else {
                    attrs |= UBLK_ATTR_READ_ONLY;
                }
                let params = UblkParams {
                    len: UBLK_PARAMS_V1_LEN as u32,
                    types,
                    basic: UblkParamBasic {
                        attrs,
                        logical_bs_shift: UBLK_LOGICAL_BLOCK_SHIFT,
                        physical_bs_shift: UBLK_LOGICAL_BLOCK_SHIFT,
                        io_opt_shift: UBLK_OPT_IO_SHIFT,
                        io_min_shift: UBLK_LOGICAL_BLOCK_SHIFT,
                        max_sectors,
                        chunk_sectors: 0,
                        dev_sectors: size_bytes / UBLK_SECTOR_SIZE,
                        virt_boundary_mask: 0,
                    },
                    discard,
                    ..UblkParams::default()
                };
                ctrl.set_params(dev_id, ioctl_encode, &params)?;

                let char_path = ublk_char_dev_path(dev_id);
                ensure_ublk_node(&mut ctrl, dev_id, ioctl_encode, &char_path, false)?;
                let ublkc_fd = open_ublk_char(&char_path)?;

                let stop_handle = QueueStopHandle::new()?;
                let worker = spawn_ublk_queue_worker(QueueWorkerConfig {
                    dev_id,
                    q_id: 0,
                    queue_depth: dev_info.queue_depth.max(1),
                    max_io_bytes: dev_info.max_io_buf_bytes.max(4096),
                    ioctl_encode,
                    ublkc_fd,
                    target: Arc::clone(&target),
                    stop_handle: Arc::clone(&stop_handle),
                })?;

                if let Err(err) = ctrl.simple_dev_cmd(
                    dev_id,
                    ioctl_encode,
                    UBLK_U_CMD_START_DEV,
                    UBLK_CMD_START_DEV,
                    pid as u64,
                    "START_DEV",
                ) {
                    stop_handle.trigger();
                    let _ = worker.join();
                    return Err(err);
                }

                let block_path = ublk_block_dev_path(dev_id);
                if let Err(err) =
                    ensure_ublk_node(&mut ctrl, dev_id, ioctl_encode, &block_path, true)
                {
                    let _ = ctrl.simple_dev_cmd(
                        dev_id,
                        ioctl_encode,
                        UBLK_U_CMD_STOP_DEV,
                        UBLK_CMD_STOP_DEV,
                        0,
                        "STOP_DEV",
                    );
                    stop_handle.trigger();
                    let _ = worker.join();
                    return Err(err);
                }
                Ok((stop_handle, worker, block_path, char_path))
            })();

        match setup_res {
            Ok((stop_handle, worker, block_dev_path, char_dev_path)) => Ok(Self {
                dev_id,
                ioctl_encode,
                block_dev_path,
                char_dev_path,
                target,
                stop_handle,
                worker: Mutex::new(Some(worker)),
                gauge_guard: None,
                quiesced: AtomicBool::new(false),
                detached: AtomicBool::new(false),
            }),
            Err(err) => {
                let _ = ctrl.simple_dev_cmd(
                    dev_id,
                    ioctl_encode,
                    UBLK_U_CMD_DEL_DEV,
                    UBLK_CMD_DEL_DEV,
                    0,
                    "DEL_DEV",
                );
                Err(err)
            }
        }
    }

    /// Reattach a quiesced `/dev/ublkb{dev_id}` across a daemon hot-upgrade via
    /// `START_USER_RECOVERY` -> queue thread `FETCH_REQ` -> `END_USER_RECOVERY`.
    pub fn recover_existing(dev_id: u32, target: Arc<dyn UblkBlockTarget>) -> ApiResult<Self> {
        let mut ctrl = UblkCtrlClient::open()?;
        let (info, ioctl_encode) = ctrl.get_dev_info(dev_id)?;
        ctrl.simple_dev_cmd(
            dev_id,
            ioctl_encode,
            UBLK_U_CMD_START_USER_RECOVERY,
            UBLK_CMD_START_USER_RECOVERY,
            0,
            "START_USER_RECOVERY",
        )?;

        let char_dev_path = ublk_char_dev_path(dev_id);
        ensure_ublk_node(&mut ctrl, dev_id, ioctl_encode, &char_dev_path, false)?;
        let ublkc_fd = open_ublk_char(&char_dev_path)?;
        let stop_handle = QueueStopHandle::new()?;
        let worker = spawn_ublk_queue_worker(QueueWorkerConfig {
            dev_id,
            q_id: 0,
            queue_depth: info.queue_depth.max(1),
            max_io_bytes: info.max_io_buf_bytes.max(4096),
            ioctl_encode,
            ublkc_fd,
            target: Arc::clone(&target),
            stop_handle: Arc::clone(&stop_handle),
        })?;

        // SAFETY: `getpid()` has no preconditions.
        let pid = unsafe { libc::getpid() };
        if let Err(err) = ctrl.simple_dev_cmd(
            dev_id,
            ioctl_encode,
            UBLK_U_CMD_END_USER_RECOVERY,
            UBLK_CMD_END_USER_RECOVERY,
            pid as u64,
            "END_USER_RECOVERY",
        ) {
            stop_handle.trigger();
            let _ = worker.join();
            return Err(err);
        }

        let block_dev_path = ublk_block_dev_path(dev_id);
        Ok(Self {
            dev_id,
            ioctl_encode,
            block_dev_path,
            char_dev_path,
            target,
            stop_handle,
            worker: Mutex::new(Some(worker)),
            gauge_guard: None,
            quiesced: AtomicBool::new(false),
            detached: AtomicBool::new(false),
        })
    }

    pub(super) fn set_gauge_guard(&mut self, guard: BlockDeviceGaugeGuard) {
        self.gauge_guard = Some(guard);
    }

    pub fn dev_id(&self) -> u32 {
        self.dev_id
    }

    pub fn device_path(&self) -> &Path {
        &self.block_dev_path
    }

    pub fn char_device_path(&self) -> &Path {
        &self.char_dev_path
    }

    pub fn target(&self) -> &Arc<dyn UblkBlockTarget> {
        &self.target
    }

    pub fn size_bytes(&self) -> u64 {
        self.target.size_bytes()
    }

    pub fn is_writable(&self) -> bool {
        self.target.is_writable()
    }

    pub fn sync(&self) -> ApiResult<()> {
        if !self.detached.load(Ordering::Acquire) && !self.quiesced.load(Ordering::Acquire) {
            sync_block_node(&self.block_dev_path);
        }
        self.target
            .flush()
            .map_err(|code| ApiError::internal(format!("ublk target flush failed: errno {code}")))
    }

    /// Close `/dev/ublkc{id}` and join the queue worker without issuing `STOP_DEV` or `DEL_DEV`,
    /// transitioning `/dev/ublkb{id}` into `UBLK_S_DEV_QUIESCED` for [`Self::recover_existing`].
    pub fn quiesce_for_hot_upgrade(&self) -> ApiResult<()> {
        if self.detached.load(Ordering::Acquire) {
            return Err(ApiError::invalid_argument(
                "ublk device is already detached",
            ));
        }
        if self.quiesced.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        let _ = self.target.flush();
        self.stop_handle.trigger();
        if let Some(handle) = self.worker.lock().take() {
            let _ = handle.join();
        }
        if let Some(guard) = &self.gauge_guard {
            guard.release();
        }
        Ok(())
    }

    /// Stop `/dev/ublkb{id}`, join the queue worker, and delete the kernel `ublk` device slot.
    pub fn detach(&self) -> ApiResult<()> {
        if self.detached.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        let ctrl_res = (|| -> ApiResult<()> {
            let mut ctrl = UblkCtrlClient::open()?;
            let stop_res = ctrl.simple_dev_cmd(
                self.dev_id,
                self.ioctl_encode,
                UBLK_U_CMD_STOP_DEV,
                UBLK_CMD_STOP_DEV,
                0,
                "STOP_DEV",
            );
            self.stop_handle.trigger();
            if let Some(handle) = self.worker.lock().take() {
                let _ = handle.join();
            }
            let del_res = ctrl.simple_dev_cmd(
                self.dev_id,
                self.ioctl_encode,
                UBLK_U_CMD_DEL_DEV,
                UBLK_CMD_DEL_DEV,
                0,
                "DEL_DEV",
            );
            stop_res.and(del_res)
        })();
        if let Some(guard) = &self.gauge_guard {
            guard.release();
        }
        ctrl_res
    }
}

impl Drop for UblkDevice {
    fn drop(&mut self) {
        if !self.quiesced.load(Ordering::Acquire) && !self.detached.load(Ordering::Acquire) {
            let _ = self.detach();
        }
    }
}
