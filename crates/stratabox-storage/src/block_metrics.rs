//! Lock-free block I/O telemetry counters, latency histograms, active device RAII gauge guards,
//! and [`BlockTargetOps`] decorator for `ublk` and `LoopFuse` block devices.

use crate::overlaybd::BlockTargetOps;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use stratabox_proto::metrics::LatencyHistogram;
use stratabox_proto::traits::BlockIoTelemetry;

/// Kernel block transport backend tracked by [`BlockIoMetrics`] active device gauges.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockDeviceBackend {
    Ublk,
    LoopFuse,
}

/// Idempotent RAII guard tracking a single active `ublk` or `loop_fuse` block device attachment.
///
/// Increments the corresponding gauge on construction and decrements it at most once across
/// explicit [`Self::release`] (`detach` or `quiesce_for_hot_upgrade`) and `Drop`.
#[derive(Debug)]
pub struct BlockDeviceGaugeGuard {
    metrics: Arc<BlockIoMetrics>,
    backend: BlockDeviceBackend,
    released: AtomicBool,
}

impl BlockDeviceGaugeGuard {
    /// Increment `backend`'s active gauge on `metrics` and return an armed RAII guard.
    pub fn new(metrics: Arc<BlockIoMetrics>, backend: BlockDeviceBackend) -> Self {
        metrics.increment_active_device(backend);
        Self {
            metrics,
            backend,
            released: AtomicBool::new(false),
        }
    }

    pub fn backend(&self) -> BlockDeviceBackend {
        self.backend
    }

    /// Release this device gauge slot immediately; subsequent calls and `Drop` become no-ops.
    pub fn release(&self) {
        if !self.released.swap(true, Ordering::AcqRel) {
            self.metrics.decrement_active_device(self.backend);
        }
    }
}

impl Drop for BlockDeviceGaugeGuard {
    fn drop(&mut self) {
        self.release();
    }
}

/// Lock-free atomic block I/O collector shared across `ManagedBlockDevice` instances on an Edge node.
#[derive(Debug)]
pub struct BlockIoMetrics {
    active_ublk_devices: AtomicU64,
    active_loop_fuse_devices: AtomicU64,
    read_ops_total: AtomicU64,
    write_ops_total: AtomicU64,
    flush_ops_total: AtomicU64,
    discard_ops_total: AtomicU64,
    read_bytes_total: AtomicU64,
    write_bytes_total: AtomicU64,
    io_errors_total: AtomicU64,
    read_duration: LatencyHistogram,
    write_duration: LatencyHistogram,
}

impl Default for BlockIoMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl BlockIoMetrics {
    /// Construct a zeroed block I/O collector initialized with default block-I/O latency buckets.
    pub fn new() -> Self {
        Self {
            active_ublk_devices: AtomicU64::new(0),
            active_loop_fuse_devices: AtomicU64::new(0),
            read_ops_total: AtomicU64::new(0),
            write_ops_total: AtomicU64::new(0),
            flush_ops_total: AtomicU64::new(0),
            discard_ops_total: AtomicU64::new(0),
            read_bytes_total: AtomicU64::new(0),
            write_bytes_total: AtomicU64::new(0),
            io_errors_total: AtomicU64::new(0),
            read_duration: LatencyHistogram::default_block_io(),
            write_duration: LatencyHistogram::default_block_io(),
        }
    }

    /// Register an attached `ublk` or `loop_fuse` device and return its RAII gauge guard.
    pub fn register_device(
        self: &Arc<Self>,
        backend: BlockDeviceBackend,
    ) -> BlockDeviceGaugeGuard {
        BlockDeviceGaugeGuard::new(Arc::clone(self), backend)
    }

    #[inline]
    pub fn active_ublk_devices(&self) -> u64 {
        self.active_ublk_devices.load(Ordering::Acquire)
    }

    #[inline]
    pub fn active_loop_fuse_devices(&self) -> u64 {
        self.active_loop_fuse_devices.load(Ordering::Acquire)
    }

    #[inline]
    pub fn record_read(&self, bytes: u64, duration: Duration) {
        self.read_ops_total.fetch_add(1, Ordering::Relaxed);
        if bytes > 0 {
            self.read_bytes_total.fetch_add(bytes, Ordering::Relaxed);
        }
        self.read_duration.observe_duration(duration);
    }

    #[inline]
    pub fn record_write(&self, bytes: u64, duration: Duration) {
        self.write_ops_total.fetch_add(1, Ordering::Relaxed);
        if bytes > 0 {
            self.write_bytes_total.fetch_add(bytes, Ordering::Relaxed);
        }
        self.write_duration.observe_duration(duration);
    }

    #[inline]
    pub fn record_flush(&self) {
        self.flush_ops_total.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_discard(&self) {
        self.discard_ops_total.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_io_error(&self) {
        self.io_errors_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Combine atomic block I/O counters, duration histograms, and active device gauges with live
    /// OverlayBD volume counts and dirty byte totals.
    pub fn snapshot(
        &self,
        active_overlaybd_volumes: u64,
        overlaybd_dirty_bytes: u64,
    ) -> BlockIoTelemetry {
        BlockIoTelemetry {
            active_ublk_devices: self.active_ublk_devices.load(Ordering::Acquire),
            active_loop_fuse_devices: self.active_loop_fuse_devices.load(Ordering::Acquire),
            active_overlaybd_volumes,
            overlaybd_dirty_bytes,
            read_ops_total: self.read_ops_total.load(Ordering::Relaxed),
            write_ops_total: self.write_ops_total.load(Ordering::Relaxed),
            flush_ops_total: self.flush_ops_total.load(Ordering::Relaxed),
            discard_ops_total: self.discard_ops_total.load(Ordering::Relaxed),
            read_bytes_total: self.read_bytes_total.load(Ordering::Relaxed),
            write_bytes_total: self.write_bytes_total.load(Ordering::Relaxed),
            io_errors_total: self.io_errors_total.load(Ordering::Relaxed),
            read_duration: self.read_duration.snapshot(),
            write_duration: self.write_duration.snapshot(),
        }
    }

    fn increment_active_device(&self, backend: BlockDeviceBackend) {
        match backend {
            BlockDeviceBackend::Ublk => {
                self.active_ublk_devices.fetch_add(1, Ordering::AcqRel);
            }
            BlockDeviceBackend::LoopFuse => {
                self.active_loop_fuse_devices.fetch_add(1, Ordering::AcqRel);
            }
        }
    }

    fn decrement_active_device(&self, backend: BlockDeviceBackend) {
        let slot = match backend {
            BlockDeviceBackend::Ublk => &self.active_ublk_devices,
            BlockDeviceBackend::LoopFuse => &self.active_loop_fuse_devices,
        };
        let mut cur = slot.load(Ordering::Acquire);
        while cur > 0 {
            match slot.compare_exchange_weak(cur, cur - 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
    }
}

/// [`BlockTargetOps`] wrapper recording per-operation counts, bytes, errors, and read/write
/// duration histograms into [`BlockIoMetrics`].
pub struct MeteredBlockTarget {
    inner: Arc<dyn BlockTargetOps>,
    metrics: Arc<BlockIoMetrics>,
}

impl MeteredBlockTarget {
    pub fn new(inner: Arc<dyn BlockTargetOps>, metrics: Arc<BlockIoMetrics>) -> Self {
        Self { inner, metrics }
    }

    pub fn inner(&self) -> &Arc<dyn BlockTargetOps> {
        &self.inner
    }

    pub fn metrics(&self) -> &Arc<BlockIoMetrics> {
        &self.metrics
    }
}

impl BlockTargetOps for MeteredBlockTarget {
    fn size_bytes(&self) -> u64 {
        self.inner.size_bytes()
    }

    fn is_writable(&self) -> bool {
        self.inner.is_writable()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, i32> {
        let start = Instant::now();
        match self.inner.read_at(offset, buf) {
            Ok(n) => {
                self.metrics.record_read(n as u64, start.elapsed());
                Ok(n)
            }
            Err(code) => {
                self.metrics.record_io_error();
                Err(code)
            }
        }
    }

    fn write_at(&self, offset: u64, data: &[u8]) -> Result<usize, i32> {
        if !self.inner.is_writable() {
            self.metrics.record_io_error();
            return Err(libc::EROFS);
        }
        if !data.is_empty() && offset.saturating_add(data.len() as u64) > self.inner.size_bytes() {
            self.metrics.record_io_error();
            return Err(libc::ENOSPC);
        }
        let start = Instant::now();
        match self.inner.write_at(offset, data) {
            Ok(n) => {
                self.metrics.record_write(n as u64, start.elapsed());
                Ok(n)
            }
            Err(code) => {
                self.metrics.record_io_error();
                Err(code)
            }
        }
    }

    fn flush(&self) -> Result<(), i32> {
        match self.inner.flush() {
            Ok(()) => {
                self.metrics.record_flush();
                Ok(())
            }
            Err(code) => {
                self.metrics.record_io_error();
                Err(code)
            }
        }
    }

    fn discard(&self, offset: u64, len: u64) -> Result<(), i32> {
        if !self.inner.is_writable() {
            self.metrics.record_io_error();
            return Err(libc::EROFS);
        }
        if len > 0 && offset.saturating_add(len) > self.inner.size_bytes() {
            self.metrics.record_io_error();
            return Err(libc::ENOSPC);
        }
        match self.inner.discard(offset, len) {
            Ok(()) => {
                self.metrics.record_discard();
                Ok(())
            }
            Err(code) => {
                self.metrics.record_io_error();
                Err(code)
            }
        }
    }

    fn record_driver_error(&self) {
        self.metrics.record_io_error();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    use stratabox_proto::metrics::DEFAULT_BLOCK_IO_LATENCY_BUCKETS;

    struct StubTarget {
        size: u64,
        writable: bool,
        fail_io: AtomicBool,
    }

    impl BlockTargetOps for StubTarget {
        fn size_bytes(&self) -> u64 {
            self.size
        }

        fn is_writable(&self) -> bool {
            self.writable
        }

        fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, i32> {
            if self.fail_io.load(Ordering::Acquire) {
                return Err(libc::EIO);
            }
            if offset >= self.size || buf.is_empty() {
                return Ok(0);
            }
            let n = ((self.size - offset) as usize).min(buf.len());
            buf[..n].fill(0xAB);
            Ok(n)
        }

        fn write_at(&self, _offset: u64, data: &[u8]) -> Result<usize, i32> {
            if self.fail_io.load(Ordering::Acquire) {
                return Err(libc::EIO);
            }
            Ok(data.len())
        }

        fn flush(&self) -> Result<(), i32> {
            if self.fail_io.load(Ordering::Acquire) {
                return Err(libc::EIO);
            }
            Ok(())
        }

        fn discard(&self, _offset: u64, _len: u64) -> Result<(), i32> {
            if self.fail_io.load(Ordering::Acquire) {
                return Err(libc::EIO);
            }
            Ok(())
        }
    }

    #[test]
    fn gauge_guard_increments_and_releases_at_most_once() {
        let metrics = Arc::new(BlockIoMetrics::new());
        let snap0 = metrics.snapshot(0, 0);
        assert_eq!(
            snap0.read_duration.buckets.len(),
            DEFAULT_BLOCK_IO_LATENCY_BUCKETS.len()
        );
        assert_eq!(
            snap0.write_duration.buckets.len(),
            DEFAULT_BLOCK_IO_LATENCY_BUCKETS.len()
        );

        let g_ublk = metrics.register_device(BlockDeviceBackend::Ublk);
        let g_loop1 = metrics.register_device(BlockDeviceBackend::LoopFuse);
        let g_loop2 = metrics.register_device(BlockDeviceBackend::LoopFuse);
        assert_eq!(g_ublk.backend(), BlockDeviceBackend::Ublk);
        assert_eq!(metrics.active_ublk_devices(), 1);
        assert_eq!(metrics.active_loop_fuse_devices(), 2);

        // Multiple explicit releases followed by Drop must decrement only once.
        g_ublk.release();
        g_ublk.release();
        assert_eq!(metrics.active_ublk_devices(), 0);
        drop(g_ublk);
        assert_eq!(metrics.active_ublk_devices(), 0);

        drop(g_loop1);
        assert_eq!(metrics.active_loop_fuse_devices(), 1);
        g_loop2.release();
        drop(g_loop2);
        assert_eq!(metrics.active_loop_fuse_devices(), 0);
    }

    #[test]
    fn metered_block_target_tracks_ops_bytes_histograms_and_errors() {
        let metrics = Arc::new(BlockIoMetrics::new());
        let inner = Arc::new(StubTarget {
            size: 16 * 1024,
            writable: true,
            fail_io: AtomicBool::new(false),
        });
        let metered = MeteredBlockTarget::new(
            Arc::clone(&inner) as Arc<dyn BlockTargetOps>,
            Arc::clone(&metrics),
        );

        let mut buf = [0u8; 4096];
        assert_eq!(metered.read_at(0, &mut buf).unwrap(), 4096);
        assert_eq!(metered.write_at(4096, &[0x55; 4096]).unwrap(), 4096);
        metered.flush().unwrap();
        metered.discard(8192, 4096).unwrap();

        // Out-of-bounds write and discard increment io_errors_total without incrementing ops_total.
        assert_eq!(metered.write_at(16 * 1024, &[1; 4096]), Err(libc::ENOSPC));
        assert_eq!(metered.discard(16 * 1024, 4096), Err(libc::ENOSPC));

        // Injected target I/O failures across read, write, flush, and discard.
        inner.fail_io.store(true, Ordering::Release);
        assert_eq!(metered.read_at(0, &mut buf), Err(libc::EIO));
        assert_eq!(metered.write_at(0, &[1; 512]), Err(libc::EIO));
        assert_eq!(metered.flush(), Err(libc::EIO));
        assert_eq!(metered.discard(0, 4096), Err(libc::EIO));

        // Read-only target rejects writes and discards with EROFS and records io_errors_total.
        let ro_metered = MeteredBlockTarget::new(
            Arc::new(StubTarget {
                size: 8192,
                writable: false,
                fail_io: AtomicBool::new(false),
            }),
            Arc::clone(&metrics),
        );
        assert_eq!(ro_metered.write_at(0, &[1; 512]), Err(libc::EROFS));
        assert_eq!(ro_metered.discard(0, 4096), Err(libc::EROFS));

        let snap = metrics.snapshot(2, 12_288);
        assert_eq!(snap.active_overlaybd_volumes, 2);
        assert_eq!(snap.overlaybd_dirty_bytes, 12_288);
        assert_eq!(snap.read_ops_total, 1);
        assert_eq!(snap.write_ops_total, 1);
        assert_eq!(snap.flush_ops_total, 1);
        assert_eq!(snap.discard_ops_total, 1);
        assert_eq!(snap.read_bytes_total, 4096);
        assert_eq!(snap.write_bytes_total, 4096);
        assert_eq!(snap.io_errors_total, 8);
        assert_eq!(snap.read_duration.count, 1);
        assert_eq!(snap.write_duration.count, 1);
    }
}
