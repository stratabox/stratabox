//! RAII `io_uring` wrapper configured with `IORING_SETUP_SQE128 | IORING_SETUP_CQE32` and
//! page-aligned bounce buffers for `ublk` `IORING_OP_URING_CMD` control and queue rings.

use super::abi::{
    IoUringCqe32, IoUringParams, IoUringSqe128, UblksrvCtrlCmd, IORING_CQE_F_SKIP,
    IORING_ENTER_GETEVENTS, IORING_FEAT_SINGLE_MMAP, IORING_OFF_CQ_RING, IORING_OFF_SQES,
    IORING_OFF_SQ_RING, IORING_OP_POLL_ADD, IORING_OP_URING_CMD, IORING_SETUP_CQE32,
    IORING_SETUP_SQE128, SYS_io_uring_enter, SYS_io_uring_setup,
};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU32, Ordering};
use stratabox_proto::error::{ApiError, ApiResult};

const PAGE_ALIGN_BYTES: usize = 4096;

/// RAII `mmap(2)` region unmapped deterministically on `Drop`.
pub struct MmapRegion {
    ptr: NonNull<u8>,
    len: usize,
}

// SAFETY: `MmapRegion` owns an independent kernel virtual memory mapping until `Drop`.
unsafe impl Send for MmapRegion {}
// SAFETY: Shared ring accesses synchronize via atomic `Acquire`/`Release` head/tail cursors.
unsafe impl Sync for MmapRegion {}

impl MmapRegion {
    /// Map `len` bytes from `fd` at `offset` with `prot` and `flags`.
    pub fn map(
        fd: RawFd,
        len: usize,
        prot: libc::c_int,
        flags: libc::c_int,
        offset: libc::off_t,
    ) -> ApiResult<Self> {
        if len == 0 {
            return Err(ApiError::invalid_argument("mmap length cannot be zero"));
        }
        // SAFETY: Kernel validates `fd`, `len`, `prot`, `flags`, and `offset`; return value is
        // checked against `MAP_FAILED` before constructing `NonNull`.
        let raw = unsafe { libc::mmap(std::ptr::null_mut(), len, prot, flags, fd, offset) };
        if raw == libc::MAP_FAILED || raw.is_null() {
            let err = std::io::Error::last_os_error();
            return Err(ApiError::internal(format!(
                "mmap(len={len}, off=0x{offset:x}) failed: {err}"
            )));
        }
        let ptr = NonNull::new(raw as *mut u8)
            .ok_or_else(|| ApiError::internal("mmap returned null pointer"))?;
        Ok(Self { ptr, len })
    }

    #[inline]
    pub fn as_ptr(&self) -> *mut u8 {
        self.ptr.as_ptr()
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl Drop for MmapRegion {
    fn drop(&mut self) {
        // SAFETY: `self.ptr` and `self.len` come from a successful `libc::mmap` owned solely here.
        unsafe {
            let _ = libc::munmap(self.ptr.as_ptr() as *mut libc::c_void, self.len);
        }
    }
}

/// Page-aligned (`posix_memalign(4096, ...)`) I/O bounce buffer table indexed by `ublk` queue tag.
pub struct AlignedIoBuffer {
    ptr: NonNull<u8>,
    slot_bytes: usize,
    num_slots: usize,
    total_bytes: usize,
}

// SAFETY: `AlignedIoBuffer` exclusively owns its heap allocation freed on `Drop`.
unsafe impl Send for AlignedIoBuffer {}
// SAFETY: Concurrent access is partitioned by tag or externally synchronized.
unsafe impl Sync for AlignedIoBuffer {}

impl AlignedIoBuffer {
    /// Allocate `num_slots` contiguous 4 KiB-aligned bounce buffers of `slot_bytes` each.
    pub fn new(num_slots: usize, slot_bytes: usize) -> ApiResult<Self> {
        if num_slots == 0 || slot_bytes == 0 || !slot_bytes.is_multiple_of(PAGE_ALIGN_BYTES) {
            return Err(ApiError::invalid_argument(format!(
                "AlignedIoBuffer requires non-zero 4 KiB-aligned slot_bytes, got slots={num_slots}, slot_bytes={slot_bytes}"
            )));
        }
        let total_bytes = num_slots
            .checked_mul(slot_bytes)
            .ok_or_else(|| ApiError::invalid_argument("AlignedIoBuffer total size overflow"))?;

        let mut raw_ptr: *mut libc::c_void = std::ptr::null_mut();
        // SAFETY: `PAGE_ALIGN_BYTES` (4096) is a power-of-two multiple of `sizeof(void*)`.
        let rc = unsafe { libc::posix_memalign(&mut raw_ptr, PAGE_ALIGN_BYTES, total_bytes) };
        if rc != 0 || raw_ptr.is_null() {
            return Err(ApiError::internal(format!(
                "posix_memalign(4096, {total_bytes}) failed: errno {rc}"
            )));
        }
        // SAFETY: `raw_ptr` points to `total_bytes` of freshly allocated writable memory.
        unsafe {
            std::ptr::write_bytes(raw_ptr as *mut u8, 0, total_bytes);
        }
        let ptr = NonNull::new(raw_ptr as *mut u8)
            .ok_or_else(|| ApiError::internal("posix_memalign returned null pointer"))?;
        Ok(Self {
            ptr,
            slot_bytes,
            num_slots,
            total_bytes,
        })
    }

    #[inline]
    pub fn slot_bytes(&self) -> usize {
        self.slot_bytes
    }

    #[inline]
    pub fn num_slots(&self) -> usize {
        self.num_slots
    }

    #[inline]
    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    /// Userspace virtual address of `slot` suitable for `UblksrvIoCmd::addr`.
    #[inline]
    pub fn slot_addr(&self, slot: usize) -> ApiResult<u64> {
        if slot >= self.num_slots {
            return Err(ApiError::invalid_argument(format!(
                "bounce slot {slot} out of bounds ({})",
                self.num_slots
            )));
        }
        // SAFETY: `slot < self.num_slots` and `num_slots * slot_bytes == total_bytes`.
        let p = unsafe { self.ptr.as_ptr().add(slot * self.slot_bytes) };
        Ok(p as usize as u64)
    }

    /// Read slice `[0..len)` inside bounce `slot`.
    #[inline]
    pub fn slot_slice(&self, slot: usize, len: usize) -> ApiResult<&[u8]> {
        if slot >= self.num_slots || len > self.slot_bytes {
            return Err(ApiError::invalid_argument(format!(
                "bounce slice out of bounds: slot={slot}/{}, len={len}/{}",
                self.num_slots, self.slot_bytes
            )));
        }
        // SAFETY: `slot * slot_bytes + len <= total_bytes` within our owned allocation.
        let slice = unsafe {
            std::slice::from_raw_parts(self.ptr.as_ptr().add(slot * self.slot_bytes), len)
        };
        Ok(slice)
    }

    /// Mutable slice `[0..len)` inside bounce `slot`.
    #[inline]
    pub fn slot_slice_mut(&mut self, slot: usize, len: usize) -> ApiResult<&mut [u8]> {
        if slot >= self.num_slots || len > self.slot_bytes {
            return Err(ApiError::invalid_argument(format!(
                "bounce mut slice out of bounds: slot={slot}/{}, len={len}/{}",
                self.num_slots, self.slot_bytes
            )));
        }
        // SAFETY: `&mut self` guarantees exclusive access; bounds checked above.
        let slice = unsafe {
            std::slice::from_raw_parts_mut(self.ptr.as_ptr().add(slot * self.slot_bytes), len)
        };
        Ok(slice)
    }
}

impl Drop for AlignedIoBuffer {
    fn drop(&mut self) {
        // SAFETY: `self.ptr` was allocated by `libc::posix_memalign` and is freed once here.
        unsafe {
            libc::free(self.ptr.as_ptr() as *mut libc::c_void);
        }
    }
}

/// Single-issuer RAII `io_uring` ring configured with 128-byte SQEs and 32-byte CQEs.
pub struct Uring128 {
    sq_head: *const AtomicU32,
    sq_tail: *const AtomicU32,
    sq_ring_mask: u32,
    sq_entries: u32,
    sq_array: *mut u32,
    sqes: *mut IoUringSqe128,
    sq_tail_local: u32,

    cq_head: *const AtomicU32,
    cq_tail: *const AtomicU32,
    cq_ring_mask: u32,
    cqes: *const IoUringCqe32,

    // Declare mmaps before `ring_fd` so Rust drops (`munmap`s) rings before closing `ring_fd`.
    _sqes_mmap: MmapRegion,
    _cq_mmap: Option<MmapRegion>,
    _sq_mmap: MmapRegion,
    ring_fd: OwnedFd,
}

// SAFETY: `Uring128` owns its kernel `ring_fd` and mmaps; moving ownership across threads is safe.
unsafe impl Send for Uring128 {}

impl Uring128 {
    /// Setup a new `IORING_SETUP_SQE128 | IORING_SETUP_CQE32` ring with at least `entries` SQEs.
    pub fn new(entries: u32) -> ApiResult<Self> {
        let entries = entries.max(2).next_power_of_two();
        let mut params = IoUringParams {
            flags: IORING_SETUP_SQE128 | IORING_SETUP_CQE32,
            ..IoUringParams::default()
        };

        // SAFETY: `params` points to a valid `#[repr(C)]` `IoUringParams` structure.
        let raw_fd = unsafe {
            libc::syscall(
                SYS_io_uring_setup,
                entries as libc::c_uint,
                &mut params as *mut IoUringParams,
            )
        };
        if raw_fd < 0 {
            let err = std::io::Error::last_os_error();
            return Err(ApiError::internal(format!(
                "io_uring_setup(entries={entries}, SQE128|CQE32) failed: {err}"
            )));
        }
        // SAFETY: `raw_fd >= 0` is a fresh `io_uring` descriptor owned here.
        let ring_fd = unsafe { OwnedFd::from_raw_fd(raw_fd as RawFd) };

        let sq_ring_bytes =
            (params.sq_off.array as usize) + (params.sq_entries as usize) * std::mem::size_of::<u32>();
        let cq_ring_bytes = (params.cq_off.cqes as usize)
            + (params.cq_entries as usize) * std::mem::size_of::<IoUringCqe32>();
        let single_mmap = (params.features & IORING_FEAT_SINGLE_MMAP) != 0;

        let map_prot = libc::PROT_READ | libc::PROT_WRITE;
        let map_flags = libc::MAP_SHARED | libc::MAP_POPULATE;

        let sq_map_len = if single_mmap {
            sq_ring_bytes.max(cq_ring_bytes)
        } else {
            sq_ring_bytes
        };
        let sq_mmap = MmapRegion::map(
            ring_fd.as_raw_fd(),
            sq_map_len,
            map_prot,
            map_flags,
            IORING_OFF_SQ_RING,
        )?;
        let cq_mmap = if single_mmap {
            None
        } else {
            Some(MmapRegion::map(
                ring_fd.as_raw_fd(),
                cq_ring_bytes,
                map_prot,
                map_flags,
                IORING_OFF_CQ_RING,
            )?)
        };

        let sqes_bytes = (params.sq_entries as usize) * std::mem::size_of::<IoUringSqe128>();
        let sqes_mmap = MmapRegion::map(
            ring_fd.as_raw_fd(),
            sqes_bytes,
            map_prot,
            map_flags,
            IORING_OFF_SQES,
        )?;

        let sq_base = sq_mmap.as_ptr();
        let cq_base = cq_mmap.as_ref().map_or(sq_base, MmapRegion::as_ptr);

        // SAFETY: Offsets in `params.sq_off` and `params.cq_off` are populated by the kernel
        // within the mapped `sq_map_len` / `cq_ring_bytes` regions.
        unsafe {
            let sq_head = sq_base.add(params.sq_off.head as usize) as *const AtomicU32;
            let sq_tail = sq_base.add(params.sq_off.tail as usize) as *const AtomicU32;
            let sq_ring_mask = *(sq_base.add(params.sq_off.ring_mask as usize) as *const u32);
            let sq_array = sq_base.add(params.sq_off.array as usize) as *mut u32;
            for i in 0..(params.sq_entries as usize) {
                *sq_array.add(i) = i as u32;
            }
            let sq_tail_local = (*sq_tail).load(Ordering::Relaxed);

            let cq_head = cq_base.add(params.cq_off.head as usize) as *const AtomicU32;
            let cq_tail = cq_base.add(params.cq_off.tail as usize) as *const AtomicU32;
            let cq_ring_mask = *(cq_base.add(params.cq_off.ring_mask as usize) as *const u32);
            let cqes = cq_base.add(params.cq_off.cqes as usize) as *const IoUringCqe32;

            Ok(Self {
                sq_head,
                sq_tail,
                sq_ring_mask,
                sq_entries: params.sq_entries,
                sq_array,
                sqes: sqes_mmap.as_ptr() as *mut IoUringSqe128,
                sq_tail_local,
                cq_head,
                cq_tail,
                cq_ring_mask,
                cqes,
                _sqes_mmap: sqes_mmap,
                _cq_mmap: cq_mmap,
                _sq_mmap: sq_mmap,
                ring_fd,
            })
        }
    }

    #[inline]
    pub fn raw_fd(&self) -> RawFd {
        self.ring_fd.as_raw_fd()
    }

    fn alloc_sqe(&mut self) -> ApiResult<&mut IoUringSqe128> {
        // SAFETY: `self.sq_head` points into live `sq_mmap`.
        let mut head = unsafe { (*self.sq_head).load(Ordering::Acquire) };
        if self.sq_tail_local.wrapping_sub(head) >= self.sq_entries {
            self.submit()?;
            head = unsafe { (*self.sq_head).load(Ordering::Acquire) };
            if self.sq_tail_local.wrapping_sub(head) >= self.sq_entries {
                return Err(ApiError::internal("io_uring submission queue is full"));
            }
        }
        let slot = (self.sq_tail_local & self.sq_ring_mask) as usize;
        self.sq_tail_local = self.sq_tail_local.wrapping_add(1);
        // SAFETY: `slot < self.sq_entries` because `sq_ring_mask == sq_entries - 1`.
        unsafe {
            *self.sq_array.add(slot) = slot as u32;
            let sqe = &mut *self.sqes.add(slot);
            *sqe = IoUringSqe128::default();
            Ok(sqe)
        }
    }

    /// Enqueue an `IORING_OP_URING_CMD` SQE carrying an inline `<= 80`-byte command payload.
    pub fn push_uring_cmd<C: Copy>(
        &mut self,
        fd: RawFd,
        cmd_op: u32,
        user_data: u64,
        payload: &C,
    ) -> ApiResult<()> {
        let payload_len = std::mem::size_of::<C>();
        if payload_len > 80 {
            return Err(ApiError::invalid_argument(format!(
                "URING_CMD payload size {payload_len} exceeds 80-byte SQE128 inline cmd area"
            )));
        }
        let sqe = self.alloc_sqe()?;
        sqe.opcode = IORING_OP_URING_CMD;
        sqe.fd = fd;
        sqe.cmd_op = cmd_op;
        sqe.user_data = user_data;
        // SAFETY: `payload_len <= 80 == sqe.cmd.len()`, both pointers are valid and non-overlapping.
        unsafe {
            std::ptr::copy_nonoverlapping(
                payload as *const C as *const u8,
                sqe.cmd.as_mut_ptr(),
                payload_len,
            );
        }
        Ok(())
    }

    /// Enqueue an `IORING_OP_POLL_ADD` SQE (used to wake the queue loop via `eventfd`).
    pub fn push_poll_add(&mut self, fd: RawFd, poll_mask: u32, user_data: u64) -> ApiResult<()> {
        let sqe = self.alloc_sqe()?;
        sqe.opcode = IORING_OP_POLL_ADD;
        sqe.fd = fd;
        sqe.op_flags = poll_mask;
        sqe.user_data = user_data;
        Ok(())
    }

    /// Flush all queued SQEs to the kernel without blocking for completions.
    pub fn submit(&mut self) -> ApiResult<usize> {
        self.submit_and_wait(0)
    }

    /// Publish queued SQEs and optionally block until `min_complete` CQEs are ready.
    pub fn submit_and_wait(&mut self, min_complete: u32) -> ApiResult<usize> {
        // SAFETY: `self.sq_tail` points into live `sq_mmap`.
        let prev_published = unsafe { (*self.sq_tail).load(Ordering::Relaxed) };
        if self.sq_tail_local != prev_published {
            unsafe {
                (*self.sq_tail).store(self.sq_tail_local, Ordering::Release);
            }
        }

        loop {
            // Compute remaining unconsumed SQEs directly against kernel `sq_head` so `EINTR`
            // retries never resubmit already-consumed entries.
            let head = unsafe { (*self.sq_head).load(Ordering::Acquire) };
            let to_submit = self.sq_tail_local.wrapping_sub(head);
            if to_submit == 0 && min_complete == 0 {
                return Ok(0);
            }
            let enter_flags = if min_complete > 0 {
                IORING_ENTER_GETEVENTS
            } else {
                0
            };
            // SAFETY: `self.ring_fd` is valid; null sigset passes no signal mask change.
            let rc = unsafe {
                libc::syscall(
                    SYS_io_uring_enter,
                    self.ring_fd.as_raw_fd(),
                    to_submit,
                    min_complete,
                    enter_flags,
                    std::ptr::null::<libc::sigset_t>(),
                    std::mem::size_of::<libc::sigset_t>(),
                )
            };
            if rc >= 0 {
                return Ok(rc as usize);
            }
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(ApiError::internal(format!(
                "io_uring_enter(to_submit={to_submit}, min_complete={min_complete}) failed: {err}"
            )));
        }
    }

    /// Pop the next ready 32-byte CQE from the completion ring if available.
    pub fn try_pop_cqe(&mut self) -> Option<IoUringCqe32> {
        loop {
            // SAFETY: `cq_head`, `cq_tail`, and `cqes` reside inside live `cq_mmap` / `sq_mmap`.
            let head = unsafe { (*self.cq_head).load(Ordering::Relaxed) };
            let tail = unsafe { (*self.cq_tail).load(Ordering::Acquire) };
            if head == tail {
                return None;
            }
            let slot = (head & self.cq_ring_mask) as usize;
            let cqe = unsafe { *self.cqes.add(slot) };
            unsafe {
                (*self.cq_head).store(head.wrapping_add(1), Ordering::Release);
            }
            if (cqe.flags & IORING_CQE_F_SKIP) != 0 {
                continue;
            }
            return Some(cqe);
        }
    }

    /// Submit one synchronous control `URING_CMD` to `/dev/ublk-control` and return `cqe.res`
    /// (`Ok(res)` for `res >= 0`, `Err(errno)` for negative `-errno`).
    pub fn submit_ctrl_cmd_sync(
        &mut self,
        ctrl_fd: RawFd,
        cmd_op: u32,
        cmd: &UblksrvCtrlCmd,
    ) -> Result<i32, i32> {
        const CTRL_TAG: u64 = 0x5542_4c4b_4354_524c;
        self.push_uring_cmd(ctrl_fd, cmd_op, CTRL_TAG, cmd)
            .map_err(|_| libc::EIO)?;
        self.submit_and_wait(1).map_err(|_| libc::EIO)?;
        loop {
            if let Some(cqe) = self.try_pop_cqe() {
                if cqe.res < 0 {
                    return Err(-cqe.res);
                }
                return Ok(cqe.res);
            }
            self.submit_and_wait(1).map_err(|_| libc::EIO)?;
        }
    }
}
