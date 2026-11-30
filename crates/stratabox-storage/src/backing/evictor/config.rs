//! Watermark configuration, `statvfs` disk usage probe, and snapshot/report types for [`super::L2ChunkEvictor`].

use serde::{Deserialize, Serialize};
use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::Arc;

/// Default high watermark percentage (`85%`) triggering L2 chunk LRU eviction.
pub const DEFAULT_L2_HIGH_WATERMARK_PCT: u8 = 85;

/// Default low watermark percentage (`70%`) where L2 chunk LRU eviction stops.
pub const DEFAULT_L2_LOW_WATERMARK_PCT: u8 = 70;

/// Host filesystem capacity and usage snapshot sampled via `libc::statvfs`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct FilesystemUsage {
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub used_bytes: u64,
    pub used_pct: f64,
}

/// Custom filesystem space probe signature (used by tests to deterministically simulate disk pressure,
/// defaulting to [`sample_filesystem_usage_statvfs`] in production).
pub type DiskSpaceProbe = Arc<dyn Fn(&Path) -> Option<FilesystemUsage> + Send + Sync>;

/// Sample filesystem capacity and usage percentage for `path` directly via `libc::statvfs`.
pub fn sample_filesystem_usage_statvfs(path: &Path) -> Option<FilesystemUsage> {
    let mut cursor = Some(path);
    while let Some(candidate) = cursor {
        if let Ok(c_path) = CString::new(candidate.as_os_str().as_bytes()) {
            // SAFETY: `c_path` is a valid NUL-terminated path and `st` is zero-initialized POD.
            let rc = unsafe {
                let mut st: libc::statvfs = std::mem::zeroed();
                let rc = libc::statvfs(c_path.as_ptr(), &mut st);
                if rc == 0 && st.f_blocks > 0 {
                    let frsize = if st.f_frsize > 0 {
                        u128::from(st.f_frsize)
                    } else {
                        u128::from(st.f_bsize)
                    };
                    let total_128 = u128::from(st.f_blocks).saturating_mul(frsize);
                    let avail_128 = u128::from(st.f_bavail)
                        .min(u128::from(st.f_blocks))
                        .saturating_mul(frsize);
                    let used_128 = total_128.saturating_sub(avail_128);
                    let used_pct = if total_128 == 0 {
                        0.0
                    } else {
                        ((used_128 as f64) * 100.0 / (total_128 as f64)).clamp(0.0, 100.0)
                    };
                    return Some(FilesystemUsage {
                        total_bytes: u64::try_from(total_128).unwrap_or(u64::MAX),
                        available_bytes: u64::try_from(avail_128).unwrap_or(u64::MAX),
                        used_bytes: u64::try_from(used_128).unwrap_or(u64::MAX),
                        used_pct,
                    });
                }
                rc
            };
            if rc == 0 {
                return None;
            }
        }
        cursor = candidate.parent();
    }
    None
}

/// Watermark configuration for [`super::L2ChunkEvictor`].
#[derive(Clone)]
pub struct L2WatermarkConfig {
    /// Optional explicit byte cap on `local_l2_dir/chunks`.
    pub max_l2_bytes: Option<u64>,
    /// High watermark percentage (`1..=100`, default `85`).
    pub high_watermark_pct: u8,
    /// Low watermark target percentage (`0..=high_watermark_pct`, default `70`).
    pub low_watermark_pct: u8,
    /// Check host filesystem usage via `libc::statvfs` in addition to `max_l2_bytes`.
    pub enable_statvfs_watermark: bool,
    /// Optional custom filesystem usage probe overriding `libc::statvfs`.
    pub disk_probe: Option<DiskSpaceProbe>,
}

impl std::fmt::Debug for L2WatermarkConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("L2WatermarkConfig")
            .field("max_l2_bytes", &self.max_l2_bytes)
            .field("high_watermark_pct", &self.high_watermark_pct)
            .field("low_watermark_pct", &self.low_watermark_pct)
            .field("enable_statvfs_watermark", &self.enable_statvfs_watermark)
            .field("has_custom_disk_probe", &self.disk_probe.is_some())
            .finish()
    }
}

impl Default for L2WatermarkConfig {
    fn default() -> Self {
        Self {
            max_l2_bytes: None,
            high_watermark_pct: DEFAULT_L2_HIGH_WATERMARK_PCT,
            low_watermark_pct: DEFAULT_L2_LOW_WATERMARK_PCT,
            enable_statvfs_watermark: true,
            disk_probe: None,
        }
    }
}

impl L2WatermarkConfig {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_max_l2_bytes(mut self, max_l2_bytes: Option<u64>) -> Self {
        self.max_l2_bytes = max_l2_bytes;
        self
    }

    pub fn with_watermarks(mut self, high_pct: u8, low_pct: u8) -> Self {
        let clamped_high = high_pct.clamp(1, 100);
        let clamped_low = low_pct.min(clamped_high);
        self.high_watermark_pct = clamped_high;
        self.low_watermark_pct = clamped_low;
        self
    }

    pub fn with_statvfs_watermark(mut self, enabled: bool) -> Self {
        self.enable_statvfs_watermark = enabled;
        self
    }

    pub fn with_disk_probe(mut self, probe: DiskSpaceProbe) -> Self {
        self.disk_probe = Some(probe);
        self
    }

    pub(super) fn normalized(mut self) -> Self {
        self.high_watermark_pct = self.high_watermark_pct.clamp(1, 100);
        self.low_watermark_pct = self.low_watermark_pct.min(self.high_watermark_pct);
        self
    }
}

/// Point-in-time snapshot of [`super::L2ChunkEvictor`] state and counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct L2EvictorSnapshot {
    pub cached_chunks: usize,
    pub cached_bytes: u64,
    pub pinned_layers: usize,
    pub pinned_blobs: usize,
    pub evicted_chunks: u64,
    pub evicted_bytes: u64,
}

/// Summary returned from an explicit or automatic eviction check.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvictionPassReport {
    pub chunks_evicted: u64,
    pub bytes_evicted: u64,
    pub remaining_bytes: u64,
    pub remaining_chunks: usize,
}
