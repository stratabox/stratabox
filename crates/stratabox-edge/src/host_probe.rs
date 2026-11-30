//! Linux host resource telemetry probe (`/proc/stat`, `/proc/meminfo`, and native `statvfs(2)`
//! disk/inode stats) used for `EdgeHeartbeatSnapshot`, admission watermark checks, and `/metrics`.

use parking_lot::{Mutex, RwLock};
use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use stratabox_proto::HostResourceMetrics;

/// Injectable filesystem capacity & inode probe returning `(disk_available_mb, disk_total_mb, inode_free_pct)`.
///
/// `stratabox-daemon` injects `stratabox_storage::fs_util::disk_usage_stats` (backed by
/// `nix::sys::statvfs::statvfs`) via this callback; when omitted, `LinuxHostResourceProbe` calls
/// `libc::statvfs` directly with zero subprocess spawning.
pub type DiskStatFn = Arc<dyn Fn(&Path) -> Option<(u64, u64, f64)> + Send + Sync>;

/// Abstract host resource telemetry provider (trait-based for deterministic unit-test injection).
pub trait HostResourceProbe: Send + Sync {
    /// Sample current host CPU utilization, memory, swap, disk capacity, and inode availability.
    fn sample(&self) -> HostResourceMetrics;
}

/// Cumulative CPU tick counters parsed from the aggregate `cpu ` line of `/proc/stat`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcStatCpuSample {
    pub total: u64,
    pub idle: u64,
}

/// Parse the aggregate `cpu ` line from Linux `/proc/stat` into `(total, idle)` ticks.
///
/// Sums the standard 8 kernel tick columns (`user`, `nice`, `system`, `idle`, `iowait`, `irq`,
/// `softirq`, `steal`), excluding `guest`/`guest_nice` which are already included in `user`/`nice`.
/// Treats `idle + iowait` as idle ticks.
pub fn parse_proc_stat_cpu(content: &str) -> Option<ProcStatCpuSample> {
    for line in content.lines() {
        let mut parts = line.split_whitespace();
        if parts.next() != Some("cpu") {
            continue;
        }
        let mut fields = [0u64; 8];
        let mut count = 0usize;
        for token in parts.take(8) {
            let val = token.parse::<u64>().ok()?;
            fields[count] = val;
            count += 1;
        }
        // Require at least `user nice system idle`.
        if count < 4 {
            return None;
        }
        let idle = fields[3].saturating_add(if count >= 5 { fields[4] } else { 0 });
        let total = fields[..count]
            .iter()
            .fold(0u64, |acc, &v| acc.saturating_add(v));
        return Some(ProcStatCpuSample { total, idle });
    }
    None
}

/// Compute delta CPU utilization in `[0.0, 1.0]` between two `/proc/stat` samples.
///
/// Guards against zero delta (divide-by-zero) and counter regression/underflow.
pub fn compute_cpu_utilization(prev: ProcStatCpuSample, curr: ProcStatCpuSample) -> f64 {
    let total_delta = curr.total.saturating_sub(prev.total);
    if total_delta == 0 {
        return 0.0;
    }
    let idle_delta = curr.idle.saturating_sub(prev.idle);
    let busy_delta = total_delta.saturating_sub(idle_delta);
    (busy_delta as f64 / total_delta as f64).clamp(0.0, 1.0)
}

/// Memory and swap availability parsed from Linux `/proc/meminfo` (in MiB).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProcMemInfo {
    pub mem_available_mb: u64,
    pub mem_total_mb: u64,
    pub swap_free_mb: u64,
    pub swap_total_mb: u64,
}

/// Parse `MemTotal`, `MemAvailable`, `SwapTotal`, and `SwapFree` from Linux `/proc/meminfo`.
///
/// Values in `/proc/meminfo` are reported in KiB and converted to MiB (`kb / 1024`).
/// If `MemAvailable` is absent (older kernels), falls back to `MemFree + Buffers + Cached`.
pub fn parse_proc_meminfo(content: &str) -> ProcMemInfo {
    let mut mem_total_kb: u64 = 0;
    let mut mem_available_kb: Option<u64> = None;
    let mut mem_free_kb: u64 = 0;
    let mut buffers_kb: u64 = 0;
    let mut cached_kb: u64 = 0;
    let mut swap_total_kb: u64 = 0;
    let mut swap_free_kb: u64 = 0;

    for line in content.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        let Some(val) = rest
            .split_whitespace()
            .next()
            .and_then(|num| num.parse::<u64>().ok())
        else {
            continue;
        };
        match key.trim() {
            "MemTotal" => mem_total_kb = val,
            "MemAvailable" => mem_available_kb = Some(val),
            "MemFree" => mem_free_kb = val,
            "Buffers" => buffers_kb = val,
            "Cached" => cached_kb = val,
            "SwapTotal" => swap_total_kb = val,
            "SwapFree" => swap_free_kb = val,
            _ => {}
        }
    }

    let effective_avail_kb = mem_available_kb.unwrap_or_else(|| {
        mem_free_kb
            .saturating_add(buffers_kb)
            .saturating_add(cached_kb)
    });

    ProcMemInfo {
        mem_available_mb: effective_avail_kb / 1024,
        mem_total_mb: mem_total_kb / 1024,
        swap_free_mb: swap_free_kb / 1024,
        swap_total_mb: swap_total_kb / 1024,
    }
}

fn compute_fs_capacity(
    bavail: u128,
    btotal: u128,
    frsize: u128,
    ffree: u64,
    ftotal: u64,
) -> (u64, u64, f64) {
    const MIB: u128 = 1024 * 1024;
    let avail_mb = u64::try_from(bavail.saturating_mul(frsize) / MIB).unwrap_or(u64::MAX);
    let total_mb = u64::try_from(btotal.saturating_mul(frsize) / MIB).unwrap_or(u64::MAX);
    let inode_free_pct = if ftotal == 0 {
        100.0
    } else {
        ((ffree.min(ftotal) as f64 / ftotal as f64) * 100.0).clamp(0.0, 100.0)
    };
    (avail_mb, total_mb, inode_free_pct)
}

/// Parse space-separated `stat -f -c "%a %b %S %d %c"` output into
/// `(disk_available_mb, disk_total_mb, inode_free_pct)`.
pub fn parse_stat_fs_output(output: &str) -> Option<(u64, u64, f64)> {
    let mut parts = output.split_whitespace();
    let bavail: u128 = parts.next()?.parse().ok()?;
    let btotal: u128 = parts.next()?.parse().ok()?;
    let frsize: u128 = parts.next()?.parse().ok()?;
    let ffree: u64 = parts.next()?.parse().ok()?;
    let ftotal: u64 = parts.next()?.parse().ok()?;
    Some(compute_fs_capacity(bavail, btotal, frsize, ffree, ftotal))
}

fn resolve_existing_ancestor(path: &Path) -> PathBuf {
    let mut cur = Some(path);
    while let Some(p) = cur {
        if p.exists() {
            return p.to_path_buf();
        }
        cur = p.parent();
    }
    PathBuf::from("/")
}

/// Direct `statvfs(2)` syscall fallback avoiding `Command::new("stat")` subprocess forks.
fn native_statvfs_disk_stats(path: &Path) -> Option<(u64, u64, f64)> {
    let c_path = CString::new(path.as_os_str().as_bytes()).ok()?;
    // SAFETY: `c_path` is a valid NUL-terminated C string and `stat` is a stack-allocated
    // `libc::statvfs` out-parameter initialized before checking `rc == 0`.
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return None;
    }
    let frsize = if stat.f_frsize > 0 {
        u128::from(stat.f_frsize)
    } else {
        u128::from(stat.f_bsize)
    };
    Some(compute_fs_capacity(
        u128::from(stat.f_bavail),
        u128::from(stat.f_blocks),
        frsize,
        stat.f_ffree,
        stat.f_files,
    ))
}

struct ProbeState {
    prev_cpu: Option<ProcStatCpuSample>,
    prev_cpu_at: Instant,
    last_cpu_utilization: f64,
    cached: Option<(Instant, HostResourceMetrics)>,
}

/// Production Linux host telemetry probe sampling `/proc/stat`, `/proc/meminfo`, and filesystem stats.
///
/// Samples are cached for `refresh_interval` (default `1s`) and refreshes are serialized via
/// `refresh_lock` (singleflight) so high-QPS admission bursts never stampede `/proc` or `statvfs`.
pub struct LinuxHostResourceProbe {
    disk_path: PathBuf,
    proc_stat_path: PathBuf,
    proc_meminfo_path: PathBuf,
    disk_stat_fn: Option<DiskStatFn>,
    refresh_interval: Duration,
    /// Singleflight lock acquired before `state` on cache miss so concurrent callers coalesce.
    refresh_lock: Mutex<()>,
    state: Mutex<ProbeState>,
}

impl LinuxHostResourceProbe {
    /// Create a default Linux host probe targeting `disk_path` with a `1s` sample cache.
    pub fn new(disk_path: PathBuf) -> Self {
        Self::with_proc_paths(
            disk_path,
            PathBuf::from("/proc/stat"),
            PathBuf::from("/proc/meminfo"),
            None,
        )
    }

    /// Create a Linux host probe using an injected [`DiskStatFn`] (e.g. `nix::sys::statvfs`).
    pub fn with_disk_stat_fn(disk_path: PathBuf, disk_stat_fn: DiskStatFn) -> Self {
        Self::with_proc_paths(
            disk_path,
            PathBuf::from("/proc/stat"),
            PathBuf::from("/proc/meminfo"),
            Some(disk_stat_fn),
        )
    }

    /// Create a Linux host probe with custom `/proc/stat` and `/proc/meminfo` paths (for testing).
    pub fn with_proc_paths(
        disk_path: PathBuf,
        proc_stat_path: PathBuf,
        proc_meminfo_path: PathBuf,
        disk_stat_fn: Option<DiskStatFn>,
    ) -> Self {
        let initial_cpu = std::fs::read_to_string(&proc_stat_path)
            .ok()
            .and_then(|s| parse_proc_stat_cpu(&s));
        Self {
            disk_path,
            proc_stat_path,
            proc_meminfo_path,
            disk_stat_fn,
            refresh_interval: Duration::from_secs(1),
            refresh_lock: Mutex::new(()),
            state: Mutex::new(ProbeState {
                prev_cpu: initial_cpu,
                prev_cpu_at: Instant::now(),
                last_cpu_utilization: 0.0,
                cached: None,
            }),
        }
    }

    /// Override the minimum refresh interval (`Duration::ZERO` disables caching).
    pub fn with_refresh_interval(mut self, interval: Duration) -> Self {
        self.refresh_interval = interval;
        self
    }

    fn read_cpu_sample(&self) -> Option<ProcStatCpuSample> {
        let raw = std::fs::read_to_string(&self.proc_stat_path).ok()?;
        parse_proc_stat_cpu(&raw)
    }

    fn read_meminfo(&self) -> ProcMemInfo {
        std::fs::read_to_string(&self.proc_meminfo_path)
            .ok()
            .map(|raw| parse_proc_meminfo(&raw))
            .unwrap_or_default()
    }

    fn read_disk_stats(&self) -> (u64, u64, f64) {
        let target = resolve_existing_ancestor(&self.disk_path);
        let sampled = match &self.disk_stat_fn {
            Some(func) => func(&target),
            None => native_statvfs_disk_stats(&target),
        };
        sampled.unwrap_or((0, 0, 100.0))
    }
}

impl HostResourceProbe for LinuxHostResourceProbe {
    fn sample(&self) -> HostResourceMetrics {
        let now = Instant::now();
        if !self.refresh_interval.is_zero() {
            let guard = self.state.lock();
            if let Some((ts, ref cached)) = guard.cached {
                if now.saturating_duration_since(ts) < self.refresh_interval {
                    return cached.clone();
                }
            }
        }

        // Singleflight gate: only one thread refreshes `/proc` + `statvfs` per interval.
        let _refresh_guard = self.refresh_lock.lock();
        let now = Instant::now();
        if !self.refresh_interval.is_zero() {
            let guard = self.state.lock();
            if let Some((ts, ref cached)) = guard.cached {
                if now.saturating_duration_since(ts) < self.refresh_interval {
                    return cached.clone();
                }
            }
        }

        let cpu_sample = self.read_cpu_sample();
        let mem = self.read_meminfo();
        let (disk_available_mb, disk_total_mb, inode_free_pct) = self.read_disk_stats();

        let mut guard = self.state.lock();
        let cpu_window_ready = self.refresh_interval.is_zero()
            || now.saturating_duration_since(guard.prev_cpu_at) >= self.refresh_interval;
        let host_cpu_utilization = match (guard.prev_cpu, cpu_sample) {
            (Some(prev), Some(curr)) if cpu_window_ready => {
                if curr.total > prev.total {
                    let util = compute_cpu_utilization(prev, curr);
                    guard.prev_cpu = Some(curr);
                    guard.prev_cpu_at = now;
                    guard.last_cpu_utilization = util;
                    util
                } else {
                    guard.last_cpu_utilization
                }
            }
            (None, Some(curr)) => {
                guard.prev_cpu = Some(curr);
                guard.prev_cpu_at = now;
                guard.last_cpu_utilization
            }
            _ => guard.last_cpu_utilization,
        };

        let metrics = HostResourceMetrics {
            host_cpu_utilization,
            mem_available_mb: mem.mem_available_mb,
            mem_total_mb: mem.mem_total_mb,
            swap_free_mb: mem.swap_free_mb,
            swap_total_mb: mem.swap_total_mb,
            disk_available_mb,
            disk_total_mb,
            inode_free_pct: inode_free_pct.clamp(0.0, 100.0),
        };
        guard.cached = Some((now, metrics.clone()));
        metrics
    }
}

/// Deterministic in-memory [`HostResourceProbe`] for unit tests and simulations.
pub struct MockHostResourceProbe {
    metrics: RwLock<HostResourceMetrics>,
}

impl MockHostResourceProbe {
    pub fn new(metrics: HostResourceMetrics) -> Self {
        Self {
            metrics: RwLock::new(metrics),
        }
    }

    /// Construct a healthy mock host probe well within all default watermark thresholds.
    pub fn healthy() -> Self {
        Self::new(HostResourceMetrics {
            host_cpu_utilization: 0.25,
            mem_available_mb: 16 * 1024,
            mem_total_mb: 32 * 1024,
            swap_free_mb: 4 * 1024,
            swap_total_mb: 8 * 1024,
            disk_available_mb: 100 * 1024,
            disk_total_mb: 256 * 1024,
            inode_free_pct: 90.0,
        })
    }

    pub fn set(&self, metrics: HostResourceMetrics) {
        *self.metrics.write() = metrics;
    }

    pub fn update<F: FnOnce(&mut HostResourceMetrics)>(&self, f: F) {
        let mut guard = self.metrics.write();
        f(&mut guard);
    }
}

impl HostResourceProbe for MockHostResourceProbe {
    fn sample(&self) -> HostResourceMetrics {
        self.metrics.read().clone()
    }
}
