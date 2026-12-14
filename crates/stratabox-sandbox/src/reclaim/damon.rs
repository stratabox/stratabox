//! Linux DAMON sysfs configuration (`paddr` / `vaddr` + `damos` `pageout`),
//! `/proc/iomem` System RAM parsing, and host VMM `VmRSS` / `smaps` inspection.

use std::fs;
use std::io;
use std::path::Path;

/// Physical `System RAM` address range `[start, end)` (half-open byte offsets) parsed from `/proc/iomem`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SystemRamRegion {
    pub start: u64,
    pub end: u64,
}

impl SystemRamRegion {
    pub const fn len(&self) -> u64 {
        self.end.saturating_sub(self.start)
    }

    pub const fn is_empty(&self) -> bool {
        self.end <= self.start
    }
}

/// Parse top-level `System RAM` physical address ranges from `/proc/iomem` text.
///
/// `/proc/iomem` formats ranges as inclusive hex `start-end : System RAM`, whereas
/// Linux DAMON sysfs (`targets/0/regions/<i>/{start,end}`) expects half-open decimal `[start, end + 1)`.
/// Legacy BIOS real-mode ranges `< 1 MiB` (e.g. `00000000-0009fbff`) are filtered out when main
/// DRAM ranges (`>= 0x100000`) exist.
pub fn parse_iomem_system_ram(iomem_text: &str) -> Vec<SystemRamRegion> {
    let mut all_regions = Vec::new();
    for line in iomem_text.lines() {
        // Leading indentation indicates sub-ranges such as `Kernel code`.
        if line.starts_with(' ') || line.starts_with('\t') {
            continue;
        }
        let Some((range_part, label_part)) = line.split_once(':') else {
            continue;
        };
        if label_part.trim() != "System RAM" {
            continue;
        }
        let Some((s_hex, e_hex)) = range_part.trim().split_once('-') else {
            continue;
        };
        let (Ok(start), Ok(end_inclusive)) = (
            u64::from_str_radix(s_hex.trim(), 16),
            u64::from_str_radix(e_hex.trim(), 16),
        ) else {
            continue;
        };
        let Some(end) = end_inclusive.checked_add(1) else {
            continue;
        };
        if end > start {
            all_regions.push(SystemRamRegion { start, end });
        }
    }

    let main_dram: Vec<SystemRamRegion> = all_regions
        .iter()
        .copied()
        .filter(|r| r.len() >= 1024 * 1024)
        .collect();
    if main_dram.is_empty() {
        all_regions
    } else {
        main_dram
    }
}

/// Tunable parameters for in-guest Linux `DAMON` (`kdamond` + `damos` `pageout`) and
/// MGLRU/buddy-compaction Order-9 (`2 MiB`) `virtio-balloon` Free-Page Reporting.
#[derive(Debug, Clone)]
pub struct DamonReclaimConfig {
    /// DAMON sampling interval in microseconds (default `5_000` = 5 ms).
    pub sample_us: u64,
    /// DAMON aggregation interval in microseconds (default `100_000` = 100 ms).
    pub aggr_us: u64,
    /// DAMON virtual/physical operations update interval in microseconds (default `1_000_000` = 1 s).
    pub ops_update_us: u64,
    /// Minimum number of consecutive zero-access aggregation intervals before a region is
    /// classified as cold and eligible for `pageout` (default `8` = 800 ms at 100 ms `aggr_us`).
    pub min_age_aggr: u64,
    /// Maximum CPU time quota in milliseconds per `quota_reset_ms` window for DAMON `pageout`.
    pub quota_ms: u64,
    /// Maximum byte throughput quota per `quota_reset_ms` window for DAMON `pageout`.
    pub quota_bytes: u64,
    /// Quota window reset period in milliseconds (default `1_000` = 1 s).
    pub quota_reset_ms: u64,
    /// `vm.percpu_pagelist_high_fraction` sysctl so freed order-0 pages return quickly to buddy lists.
    pub percpu_pagelist_high_fraction: u32,
    /// `vm.compaction_proactiveness` sysctl (`0..=100`) to coalesce order-9 (2 MiB) blocks for FPR.
    pub compaction_proactiveness: u32,
    /// Minimum cold file-cache threshold in bytes before background proactive reclaim fires.
    pub cold_file_threshold_bytes: u64,
    /// Daemon monitoring loop sleep interval in seconds inside the guest.
    pub daemon_poll_secs: u32,
}

impl Default for DamonReclaimConfig {
    fn default() -> Self {
        Self {
            sample_us: 5_000,
            aggr_us: 100_000,
            ops_update_us: 1_000_000,
            min_age_aggr: 8,
            quota_ms: 50,
            quota_bytes: 128 * 1024 * 1024,
            quota_reset_ms: 1_000,
            percpu_pagelist_high_fraction: 8,
            compaction_proactiveness: 70,
            cold_file_threshold_bytes: 4 * 1024 * 1024,
            daemon_poll_secs: 1,
        }
    }
}

fn write_sysfs_attr(path: &Path, val: impl AsRef<str>) -> io::Result<()> {
    fs::write(path, format!("{}\n", val.as_ref()))
}

fn write_sysfs_attr_optional(path: &Path, val: impl AsRef<str>) {
    if path.exists() {
        let _ = fs::write(path, format!("{}\n", val.as_ref()));
    }
}

/// Program the Linux kernel `DAMON` sysfs admin hierarchy (`<damon_admin_dir>/kdamonds/...`)
/// with a `paddr` (or `vaddr` fallback) context monitoring `regions` (`System RAM`) and a
/// `damos` `pageout` scheme targeting cold (`nr_accesses == 0`, `age >= min_age_aggr`) pages.
pub fn configure_damon_sysfs(
    damon_admin_dir: &Path,
    regions: &[SystemRamRegion],
    cfg: &DamonReclaimConfig,
) -> io::Result<()> {
    let kdamonds = damon_admin_dir.join("kdamonds");
    if !kdamonds.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("DAMON sysfs directory {} not present", kdamonds.display()),
        ));
    }

    let kd0 = kdamonds.join("0");
    if kd0.join("state").is_file() {
        let _ = write_sysfs_attr(&kd0.join("state"), "off");
    }

    write_sysfs_attr(&kdamonds.join("nr_kdamonds"), "1")?;

    let contexts = kd0.join("contexts");
    write_sysfs_attr(&contexts.join("nr_contexts"), "1")?;

    let ctx0 = contexts.join("0");
    // Prefer physical address space (`paddr`) monitoring for whole-guest page-cache reclaim,
    // falling back to `vaddr` if `CONFIG_DAMON_PADDR` is unavailable.
    let mut use_paddr = true;
    if write_sysfs_attr(&ctx0.join("operations"), "paddr").is_err() {
        write_sysfs_attr(&ctx0.join("operations"), "vaddr")?;
        use_paddr = false;
    }

    let attrs = ctx0.join("monitoring_attrs");
    let intervals = attrs.join("intervals");
    write_sysfs_attr(&intervals.join("sample_us"), cfg.sample_us.to_string())?;
    write_sysfs_attr(&intervals.join("aggr_us"), cfg.aggr_us.to_string())?;
    write_sysfs_attr_optional(
        &intervals.join("ops_update_us"),
        cfg.ops_update_us.to_string(),
    );

    let nr_regions_attr = attrs.join("nr_regions");
    write_sysfs_attr_optional(&nr_regions_attr.join("min"), "10");
    write_sysfs_attr_optional(&nr_regions_attr.join("max"), "1000");

    let targets = ctx0.join("targets");
    write_sysfs_attr(&targets.join("nr_targets"), "1")?;
    let tgt0_regions = targets.join("0").join("regions");
    if use_paddr && !regions.is_empty() {
        write_sysfs_attr(&tgt0_regions.join("nr_regions"), regions.len().to_string())?;
        for (idx, reg) in regions.iter().enumerate() {
            let rdir = tgt0_regions.join(idx.to_string());
            write_sysfs_attr(&rdir.join("start"), reg.start.to_string())?;
            write_sysfs_attr(&rdir.join("end"), reg.end.to_string())?;
        }
    }

    let schemes = ctx0.join("schemes");
    write_sysfs_attr(&schemes.join("nr_schemes"), "1")?;
    let sch0 = schemes.join("0");
    let pattern = sch0.join("access_pattern");
    write_sysfs_attr(&pattern.join("sz").join("min"), "4096")?;
    write_sysfs_attr(&pattern.join("sz").join("max"), (1u64 << 40).to_string())?;
    write_sysfs_attr(&pattern.join("nr_accesses").join("min"), "0")?;
    write_sysfs_attr(&pattern.join("nr_accesses").join("max"), "0")?;
    write_sysfs_attr(
        &pattern.join("age").join("min"),
        cfg.min_age_aggr.to_string(),
    )?;
    write_sysfs_attr(&pattern.join("age").join("max"), u32::MAX.to_string())?;

    write_sysfs_attr(&sch0.join("action"), "pageout")?;
    write_sysfs_attr_optional(
        &sch0.join("apply_interval_us"),
        cfg.ops_update_us.to_string(),
    );

    let quotas = sch0.join("quotas");
    write_sysfs_attr_optional(&quotas.join("ms"), cfg.quota_ms.to_string());
    write_sysfs_attr_optional(&quotas.join("bytes"), cfg.quota_bytes.to_string());
    write_sysfs_attr_optional(
        &quotas.join("reset_interval_ms"),
        cfg.quota_reset_ms.to_string(),
    );

    write_sysfs_attr(&kd0.join("state"), "on")?;
    Ok(())
}

/// Read physical `VmRSS` in bytes of a host hypervisor process (`firecracker` or
/// `qemu-system-x86_64`) from `/proc/<pid>/status`.
pub fn read_vmm_vmrss_bytes(pid: u32) -> io::Result<u64> {
    let status = fs::read_to_string(format!("/proc/{pid}/status"))?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let kb = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            return Ok(kb.saturating_mul(1024));
        }
    }
    Ok(0)
}

/// Host `/proc/<pid>/smaps` page-cache sharing breakdown for a `virtio-pmem` backing file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PmemSmapsMetrics {
    pub mapped_size_bytes: u64,
    pub rss_bytes: u64,
    pub pss_bytes: u64,
    pub shared_clean_bytes: u64,
    pub private_clean_bytes: u64,
    pub private_dirty_bytes: u64,
    pub is_map_shared: bool,
}

/// Inspect `/proc/<pid>/smaps` for mappings of `backing_file` (matched by canonical path or
/// `dev:ino`) to measure `MAP_SHARED` (`r--s`) DAX page-cache sharing across VMs.
pub fn read_smaps_pmem_sharing(pid: u32, backing_file: &Path) -> io::Result<PmemSmapsMetrics> {
    use std::os::unix::fs::MetadataExt as _;
    let target_meta = fs::metadata(backing_file)?;
    let target_ino = target_meta.ino();
    let aligned_cache_ino = {
        let key = format!(
            "pmem-{:x}-{:x}-{:x}-{:x}.erofs",
            target_meta.dev(),
            target_meta.ino(),
            target_meta.mtime() as u64,
            target_meta.len()
        );
        let aligned_path = crate::common::proc_fs::writable_persistent_temp_root()
            .join("stratabox-pmem-aligned")
            .join(key);
        fs::metadata(aligned_path).ok().map(|m| m.ino())
    };
    let canon = fs::canonicalize(backing_file).unwrap_or_else(|_| backing_file.to_path_buf());
    let canon_str = canon.to_string_lossy();

    let smaps = fs::read_to_string(format!("/proc/{pid}/smaps"))?;
    let mut out = PmemSmapsMetrics::default();
    let mut in_matching_vma = false;

    for line in smaps.lines() {
        let is_header = line
            .as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_hexdigit())
            && line.contains('-');
        if is_header {
            let mut parts = line.split_whitespace();
            let _range = parts.next();
            let perms = parts.next().unwrap_or("");
            let _offset = parts.next();
            let _dev = parts.next();
            let ino = parts
                .next()
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            let path_tok = parts.next().unwrap_or("");

            in_matching_vma = (ino != 0 && (ino == target_ino || aligned_cache_ino == Some(ino)))
                || path_tok == canon_str.as_ref();
            if in_matching_vma && perms.ends_with('s') {
                out.is_map_shared = true;
            }
            continue;
        }

        if !in_matching_vma {
            continue;
        }

        let parse_kb = |val_part: &str| -> u64 {
            val_part
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0)
                .saturating_mul(1024)
        };

        if let Some(rest) = line.strip_prefix("Size:") {
            out.mapped_size_bytes = out.mapped_size_bytes.saturating_add(parse_kb(rest));
        } else if let Some(rest) = line.strip_prefix("Rss:") {
            out.rss_bytes = out.rss_bytes.saturating_add(parse_kb(rest));
        } else if let Some(rest) = line.strip_prefix("Pss:") {
            out.pss_bytes = out.pss_bytes.saturating_add(parse_kb(rest));
        } else if let Some(rest) = line.strip_prefix("Shared_Clean:") {
            out.shared_clean_bytes = out.shared_clean_bytes.saturating_add(parse_kb(rest));
        } else if let Some(rest) = line.strip_prefix("Private_Clean:") {
            out.private_clean_bytes = out.private_clean_bytes.saturating_add(parse_kb(rest));
        } else if let Some(rest) = line.strip_prefix("Private_Dirty:") {
            out.private_dirty_bytes = out.private_dirty_bytes.saturating_add(parse_kb(rest));
        }
    }

    Ok(out)
}
