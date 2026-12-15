//! Subsystem telemetry and lifecycle metric DTOs reported by [`super::StorageProvider`]
//! and [`super::SandboxRuntime`].

use crate::metrics::{LatencyHistogram, LatencyHistogramSnapshot};
use serde::{Deserialize, Serialize};

/// Cumulative remote chunk fetch and local L2 cache statistics reported by `StorageProvider`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageStats {
    pub bytes_fetched_remote: u64,
    pub chunks_fetched: u64,
    pub cache_hits: u64,
    pub bytes_written_local: u64,
}

/// Memory reclamation and snapshot metrics returned by `SandboxRuntime::pause`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PauseMetrics {
    /// Actual physical/cgroup memory reduction (`mem_before.saturating_sub(mem_after)`).
    pub reclaimed_bytes: u64,
    /// Explicit cgroup v2 `memory.current` (or VMM RSS) delta in bytes.
    #[serde(default)]
    pub cgroup_reclaimed_bytes: u64,
    /// Virtual address bytes scanned/advised via `process_madvise(MADV_PAGEOUT / MADV_COLD)`.
    #[serde(default)]
    pub advised_vma_bytes: u64,
    /// Optional VM snapshot kind (`"full"` or `"diff"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_kind: Option<String>,
    /// Logical snapshot memory size in bytes (for VM snapshots).
    #[serde(default)]
    pub snapshot_bytes: u64,
    /// Actual sparse dirty memory bytes captured in this snapshot (for VM snapshots).
    #[serde(default)]
    pub dirty_bytes: u64,
}

/// Prefetch and demand-paging metrics returned by `SandboxRuntime::resume`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResumeMetrics {
    pub prefetched_bytes: u64,
    pub duration_ms: u64,
    /// Optional VM memory restore mode (`"uffd"` or `"file"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restore_mode: Option<String>,
    /// Number of guest page faults lazily served via UFFD by the time resume completed.
    #[serde(default)]
    pub uffd_faults_served: u64,
}

/// Live and cumulative `FnCall` warm worker pool telemetry reported in `EdgeHeartbeatSnapshot`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FnCallPoolTelemetry {
    /// Total pre-warmed worker slots configured in this node's `FnCall` pool.
    pub warm_pool_slots: u64,
    /// Cumulative invocations served via a warm worker fast path (`warm_hit = true`).
    pub warm_hits: u64,
    /// Cumulative `FnCall` invocations handled by this runtime.
    pub total_invocations: u64,
    /// Cumulative compilation cache hits served by this node's `FnCall` compiler cache pool.
    #[serde(default)]
    pub compile_cache_hits: u64,
    /// Cumulative compilation cache misses recorded by this node's `FnCall` compiler cache pool.
    #[serde(default)]
    pub compile_cache_misses: u64,
}

/// Node-wide `userfaultfd` (UFFD) demand-paging gauge and monotonic cumulative counters
/// aggregated across active and retired VM restore sessions.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UffdTelemetry {
    pub active_sessions: u64,
    pub faults_served_total: u64,
    pub bytes_copied_total: u64,
    pub zero_pages_served_total: u64,
    pub diff_layer_hits_total: u64,
    pub base_layer_hits_total: u64,
    pub concurrent_eexist_total: u64,
    pub remove_events_total: u64,
    pub eagain_retries_total: u64,
    pub errors_total: u64,
}

/// Node-wide block device (`ublk` / `loop_fuse`) and OverlayBD volume gauges, cumulative I/O
/// counters, and read/write duration histograms reported by `StorageProvider`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BlockIoTelemetry {
    pub active_ublk_devices: u64,
    pub active_loop_fuse_devices: u64,
    pub active_overlaybd_volumes: u64,
    pub overlaybd_dirty_bytes: u64,
    pub read_ops_total: u64,
    pub write_ops_total: u64,
    pub flush_ops_total: u64,
    pub discard_ops_total: u64,
    pub read_bytes_total: u64,
    pub write_bytes_total: u64,
    pub io_errors_total: u64,
    pub read_duration: LatencyHistogramSnapshot,
    pub write_duration: LatencyHistogramSnapshot,
}

impl Default for BlockIoTelemetry {
    fn default() -> Self {
        let empty_hist = LatencyHistogram::default_block_io().snapshot();
        Self {
            active_ublk_devices: 0,
            active_loop_fuse_devices: 0,
            active_overlaybd_volumes: 0,
            overlaybd_dirty_bytes: 0,
            read_ops_total: 0,
            write_ops_total: 0,
            flush_ops_total: 0,
            discard_ops_total: 0,
            read_bytes_total: 0,
            write_bytes_total: 0,
            io_errors_total: 0,
            read_duration: empty_hist.clone(),
            write_duration: empty_hist,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metrics::DEFAULT_BLOCK_IO_LATENCY_BUCKETS;

    #[test]
    fn uffd_and_block_io_telemetry_defaults_and_serde() {
        let uffd = UffdTelemetry::default();
        assert_eq!(uffd.active_sessions, 0);
        assert_eq!(uffd.faults_served_total, 0);
        let uffd_json = serde_json::to_string(&uffd).unwrap();
        let uffd_back: UffdTelemetry = serde_json::from_str(&uffd_json).unwrap();
        assert_eq!(uffd_back, uffd);

        let block = BlockIoTelemetry::default();
        assert_eq!(block.active_ublk_devices, 0);
        assert_eq!(block.read_ops_total, 0);
        assert_eq!(
            block.read_duration.buckets.len(),
            DEFAULT_BLOCK_IO_LATENCY_BUCKETS.len()
        );
        assert_eq!(
            block.write_duration.buckets.len(),
            DEFAULT_BLOCK_IO_LATENCY_BUCKETS.len()
        );
        for ((le, count), &expected_le) in block
            .read_duration
            .buckets
            .iter()
            .zip(DEFAULT_BLOCK_IO_LATENCY_BUCKETS.iter())
        {
            assert_eq!(*le, expected_le);
            assert_eq!(*count, 0);
        }

        let block_json = serde_json::to_string(&block).unwrap();
        let block_back: BlockIoTelemetry = serde_json::from_str(&block_json).unwrap();
        assert_eq!(block_back, block);
    }
}
