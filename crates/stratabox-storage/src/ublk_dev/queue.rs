//! Dedicated `ublk` per-queue `io_uring` worker thread and block opcode dispatcher.

use super::abi::{
    select_ublk_opcode, UblksrvIoCmd, UblksrvIoDesc, UBLKSRV_CMD_BUF_OFFSET,
    UBLK_IO_COMMIT_AND_FETCH_REQ, UBLK_IO_FETCH_REQ, UBLK_IO_OP_DISCARD, UBLK_IO_OP_FLUSH,
    UBLK_IO_OP_READ, UBLK_IO_OP_WRITE, UBLK_IO_OP_WRITE_ZEROES, UBLK_IO_RES_ABORT,
    UBLK_MAX_QUEUE_DEPTH, UBLK_SECTOR_SIZE, UBLK_U_IO_COMMIT_AND_FETCH_REQ, UBLK_U_IO_FETCH_REQ,
};
use super::uring::{AlignedIoBuffer, MmapRegion, Uring128};
use super::UblkBlockTarget;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::thread::{self, JoinHandle};
use stratabox_proto::error::{ApiError, ApiResult};

const WAKE_EVENT_USER_DATA: u64 = u64::MAX;
const UBLK_IO_FLAG_FUA_RAW: u32 = 1 << 13;

/// Shared wakeup handle allowing `quiesce_for_hot_upgrade()` or `detach()` to interrupt
/// a queue worker blocked in `io_uring_enter` without issuing extra block I/O.
pub(super) struct QueueStopHandle {
    stop_requested: AtomicBool,
    wake_efd: OwnedFd,
}

impl QueueStopHandle {
    pub(super) fn new() -> ApiResult<Arc<Self>> {
        // SAFETY: `eventfd` with valid flags returns a new file descriptor or `-1`.
        let raw_efd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
        if raw_efd < 0 {
            let err = std::io::Error::last_os_error();
            return Err(ApiError::internal(format!("eventfd() failed: {err}")));
        }
        // SAFETY: `raw_efd >= 0` is owned exclusively here.
        let wake_efd = unsafe { OwnedFd::from_raw_fd(raw_efd) };
        Ok(Arc::new(Self {
            stop_requested: AtomicBool::new(false),
            wake_efd,
        }))
    }

    pub(super) fn trigger(&self) {
        self.stop_requested.store(true, Ordering::SeqCst);
        let inc: u64 = 1;
        // SAFETY: `wake_efd` is valid; writing an 8-byte `u64` wakes any registered `POLLIN` waiter.
        unsafe {
            let _ = libc::write(
                self.wake_efd.as_raw_fd(),
                &inc as *const u64 as *const libc::c_void,
                std::mem::size_of::<u64>(),
            );
        }
    }

    #[inline]
    pub(super) fn is_stopped(&self) -> bool {
        self.stop_requested.load(Ordering::Acquire)
    }
}

#[inline]
fn normalize_errno(code: i32) -> i32 {
    let abs = code.unsigned_abs() as i32;
    if abs == 0 {
        libc::EIO
    } else {
        abs
    }
}

#[inline]
fn page_align_up(bytes: usize) -> usize {
    let page_sz = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    let align = if page_sz > 0 { page_sz as usize } else { 4096 };
    (bytes + align - 1) & !(align - 1)
}

/// Execute one `UblksrvIoDesc` against `target` using `slot` in `bounce`, returning the signed
/// result value expected in `UblksrvIoCmd::result` (`>= 0` byte count or `0` on success, `-errno` on failure).
pub fn execute_ublk_io_op(
    target: &dyn UblkBlockTarget,
    iod: &UblksrvIoDesc,
    bounce: &mut AlignedIoBuffer,
    slot: usize,
) -> i32 {
    match iod.op() {
        UBLK_IO_OP_FLUSH => match target.flush() {
            Ok(()) => 0,
            Err(code) => -normalize_errno(code),
        },

        UBLK_IO_OP_DISCARD | UBLK_IO_OP_WRITE_ZEROES => {
            if !target.is_writable() {
                target.record_driver_error();
                return -libc::EROFS;
            }
            let Some(offset) = iod.start_sector.checked_mul(UBLK_SECTOR_SIZE) else {
                target.record_driver_error();
                return -libc::EINVAL;
            };
            let byte_len = u64::from(iod.nr_sectors) * UBLK_SECTOR_SIZE;
            if byte_len == 0 {
                return 0;
            }
            if offset.saturating_add(byte_len) > target.size_bytes() {
                target.record_driver_error();
                return -libc::ENOSPC;
            }
            match target.discard(offset, byte_len) {
                Ok(()) => 0,
                Err(code) => -normalize_errno(code),
            }
        }

        UBLK_IO_OP_READ => {
            let Some(offset) = iod.start_sector.checked_mul(UBLK_SECTOR_SIZE) else {
                target.record_driver_error();
                return -libc::EINVAL;
            };
            let Some(byte_len) = (iod.nr_sectors as usize).checked_mul(UBLK_SECTOR_SIZE as usize)
            else {
                target.record_driver_error();
                return -libc::EINVAL;
            };
            if byte_len == 0 {
                return 0;
            }
            let Ok(buf) = bounce.slot_slice_mut(slot, byte_len) else {
                target.record_driver_error();
                return -libc::EINVAL;
            };
            match target.read_at(offset, buf) {
                Ok(n) => {
                    if n < byte_len {
                        buf[n..byte_len].fill(0);
                    }
                    byte_len as i32
                }
                Err(code) => -normalize_errno(code),
            }
        }

        UBLK_IO_OP_WRITE => {
            if !target.is_writable() {
                target.record_driver_error();
                return -libc::EROFS;
            }
            let Some(offset) = iod.start_sector.checked_mul(UBLK_SECTOR_SIZE) else {
                target.record_driver_error();
                return -libc::EINVAL;
            };
            let Some(byte_len) = (iod.nr_sectors as usize).checked_mul(UBLK_SECTOR_SIZE as usize)
            else {
                target.record_driver_error();
                return -libc::EINVAL;
            };
            if byte_len == 0 {
                return 0;
            }
            if offset.saturating_add(byte_len as u64) > target.size_bytes() {
                target.record_driver_error();
                return -libc::ENOSPC;
            }
            let Ok(data) = bounce.slot_slice(slot, byte_len) else {
                target.record_driver_error();
                return -libc::EINVAL;
            };

            let mut cursor = 0usize;
            while cursor < byte_len {
                match target.write_at(offset + (cursor as u64), &data[cursor..]) {
                    Ok(0) => {
                        target.record_driver_error();
                        return -libc::EIO;
                    }
                    Ok(n) => cursor = cursor.saturating_add(n),
                    Err(code) => return -normalize_errno(code),
                }
            }
            if (iod.op_flags & UBLK_IO_FLAG_FUA_RAW) != 0 {
                if let Err(code) = target.flush() {
                    return -normalize_errno(code);
                }
            }
            byte_len as i32
        }

        _ => {
            target.record_driver_error();
            -libc::EOPNOTSUPP
        }
    }
}

pub(super) struct QueueWorkerConfig {
    pub(super) dev_id: u32,
    pub(super) q_id: u16,
    pub(super) queue_depth: u16,
    pub(super) max_io_bytes: u32,
    pub(super) ioctl_encode: bool,
    pub(super) ublkc_fd: OwnedFd,
    pub(super) target: Arc<dyn UblkBlockTarget>,
    pub(super) stop_handle: Arc<QueueStopHandle>,
}

/// Spawn a dedicated queue thread that arms all `FETCH_REQ` tags on `/dev/ublkc{dev_id}` before
/// signaling readiness to the caller (required prior to `START_DEV` or `END_USER_RECOVERY`).
pub(super) fn spawn_ublk_queue_worker(cfg: QueueWorkerConfig) -> ApiResult<JoinHandle<()>> {
    let (ready_tx, ready_rx) = mpsc::sync_channel::<ApiResult<()>>(1);
    let thread_name = format!("stratabox-ublk-q{}-{}", cfg.q_id, cfg.dev_id);

    let handle = thread::Builder::new()
        .name(thread_name)
        .spawn(move || run_queue_loop(cfg, ready_tx))
        .map_err(|e| ApiError::internal(format!("spawn ublk queue worker failed: {e}")))?;

    match ready_rx.recv() {
        Ok(Ok(())) => Ok(handle),
        Ok(Err(err)) => {
            let _ = handle.join();
            Err(err)
        }
        Err(_) => {
            let _ = handle.join();
            Err(ApiError::internal(
                "ublk queue worker exited before completing FETCH_REQ handshake",
            ))
        }
    }
}

fn run_queue_loop(cfg: QueueWorkerConfig, ready_tx: mpsc::SyncSender<ApiResult<()>>) {
    let init = (|| -> ApiResult<(Uring128, MmapRegion, AlignedIoBuffer)> {
        let ring_entries = u32::from(cfg.queue_depth).saturating_mul(2).saturating_add(4);
        let mut ring = Uring128::new(ring_entries)?;

        let desc_bytes = page_align_up(
            (cfg.queue_depth as usize) * std::mem::size_of::<UblksrvIoDesc>(),
        );
        let per_queue_stride = page_align_up(
            (UBLK_MAX_QUEUE_DEPTH as usize) * std::mem::size_of::<UblksrvIoDesc>(),
        );
        let mmap_offset =
            UBLKSRV_CMD_BUF_OFFSET + (cfg.q_id as libc::off_t) * (per_queue_stride as libc::off_t);
        let desc_mmap = MmapRegion::map(
            cfg.ublkc_fd.as_raw_fd(),
            desc_bytes,
            libc::PROT_READ,
            libc::MAP_SHARED | libc::MAP_POPULATE,
            mmap_offset,
        )?;

        let bounce = AlignedIoBuffer::new(cfg.queue_depth as usize, cfg.max_io_bytes as usize)?;
        ring.push_poll_add(
            cfg.stop_handle.wake_efd.as_raw_fd(),
            libc::POLLIN as u32,
            WAKE_EVENT_USER_DATA,
        )?;

        let fetch_op = select_ublk_opcode(cfg.ioctl_encode, UBLK_U_IO_FETCH_REQ, UBLK_IO_FETCH_REQ);
        for tag in 0..cfg.queue_depth {
            let cmd = UblksrvIoCmd {
                q_id: cfg.q_id,
                tag,
                result: 0,
                addr: bounce.slot_addr(tag as usize)?,
            };
            ring.push_uring_cmd(cfg.ublkc_fd.as_raw_fd(), fetch_op, u64::from(tag), &cmd)?;
        }
        ring.submit()?;
        Ok((ring, desc_mmap, bounce))
    })();

    let (mut ring, desc_mmap, mut bounce) = match init {
        Ok(parts) => {
            let _ = ready_tx.send(Ok(()));
            parts
        }
        Err(err) => {
            let _ = ready_tx.send(Err(err));
            return;
        }
    };

    let commit_op = select_ublk_opcode(
        cfg.ioctl_encode,
        UBLK_U_IO_COMMIT_AND_FETCH_REQ,
        UBLK_IO_COMMIT_AND_FETCH_REQ,
    );
    let desc_base = desc_mmap.as_ptr() as *const UblksrvIoDesc;
    let mut inflight_tags = cfg.queue_depth as usize;

    while inflight_tags > 0 && !cfg.stop_handle.is_stopped() {
        if ring.submit_and_wait(1).is_err() {
            break;
        }
        while let Some(cqe) = ring.try_pop_cqe() {
            if cqe.user_data == WAKE_EVENT_USER_DATA {
                inflight_tags = 0;
                break;
            }
            if cqe.res == UBLK_IO_RES_ABORT || cqe.res < 0 {
                inflight_tags = inflight_tags.saturating_sub(1);
                continue;
            }
            let tag = cqe.user_data as u16;
            if tag >= cfg.queue_depth {
                continue;
            }
            // SAFETY: `tag < cfg.queue_depth` and `desc_mmap` spans `cfg.queue_depth` descriptors.
            let iod = unsafe { std::ptr::read_volatile(desc_base.add(tag as usize)) };
            let io_res = execute_ublk_io_op(cfg.target.as_ref(), &iod, &mut bounce, tag as usize);
            let Ok(slot_addr) = bounce.slot_addr(tag as usize) else {
                inflight_tags = inflight_tags.saturating_sub(1);
                continue;
            };
            let commit_cmd = UblksrvIoCmd {
                q_id: cfg.q_id,
                tag,
                result: io_res,
                addr: slot_addr,
            };
            if ring
                .push_uring_cmd(cfg.ublkc_fd.as_raw_fd(), commit_op, u64::from(tag), &commit_cmd)
                .is_err()
            {
                inflight_tags = inflight_tags.saturating_sub(1);
            }
        }
    }
}
