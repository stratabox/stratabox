//! Container pause/resume memory reclamation (`cgroup.freeze`, `memory.reclaim`,
//! `process_madvise`) and in-guest Linux DAMON + `virtio-balloon` page reclamation.

mod damon;
mod guest_daemon;

pub use damon::{
    configure_damon_sysfs, parse_iomem_system_ram, read_smaps_pmem_sharing, read_vmm_vmrss_bytes,
    DamonReclaimConfig, PmemSmapsMetrics, SystemRamRegion,
};
pub use guest_daemon::build_guest_damon_daemon_scripts;

use crate::cgroup::CgroupLeaf;
use std::fs::{self, File};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::Path;
use std::time::Instant;
use stratabox_proto::error::ApiResult;
use stratabox_proto::traits::{PauseMetrics, ResumeMetrics};

/// `<asm-generic/mman-common.h>`: page out / mark cold via `process_madvise`.
const MADV_COLD: libc::c_int = 20;
const MADV_PAGEOUT: libc::c_int = 21;
const MAX_IOVECS_PER_CALL: usize = 128;
const MAX_VMA_CHUNK_BYTES: usize = 64 * 1024 * 1024;

/// Recorded readable VMA ranges of a paused sandbox process so `resume()` can prefetch
/// swapped or evicted pages via `process_madvise(..., MADV_WILLNEED)` prior to unfreezing.
#[derive(Debug, Clone)]
pub struct SavedProcessVmas {
    pub pid: u32,
    pub ranges: Vec<(usize, usize)>,
}

/// Parse `/proc/<pid>/maps` and collect readable userspace VMA `(start, len)` ranges,
/// skipping special kernel pseudo-mappings (`[vdso]`, `[vvar]`, `[vsyscall]`) and device maps.
/// Large VMAs (`> 64 MiB`) are split into contiguous `<= 64 MiB` chunks so tail pages are included.
pub fn collect_process_vmas(pid: u32, writable_only: bool) -> Vec<(usize, usize)> {
    let Ok(text) = fs::read_to_string(format!("/proc/{pid}/maps")) else {
        return Vec::new();
    };
    parse_process_vmas_from_maps(&text, writable_only)
}

pub(crate) fn parse_process_vmas_from_maps(text: &str, writable_only: bool) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let Some(range_str) = parts.next() else {
            continue;
        };
        let Some(perms) = parts.next() else {
            continue;
        };
        let _offset = parts.next();
        let _dev = parts.next();
        let _inode = parts.next();
        let pathname = parts.next().unwrap_or("");

        if pathname.starts_with("[vvar")
            || pathname.starts_with("[vdso")
            || pathname.starts_with("[vsyscall")
            || pathname.starts_with("/dev/")
        {
            continue;
        }
        if !perms.starts_with('r') {
            continue;
        }
        if writable_only && !perms.contains('w') {
            continue;
        }

        let Some((start_hex, end_hex)) = range_str.split_once('-') else {
            continue;
        };
        let (Ok(start), Ok(end)) = (
            usize::from_str_radix(start_hex, 16),
            usize::from_str_radix(end_hex, 16),
        ) else {
            continue;
        };
        let mut cur = start;
        while cur < end {
            let chunk_len = (end - cur).min(MAX_VMA_CHUNK_BYTES);
            out.push((cur, chunk_len));
            cur += chunk_len;
        }
    }
    out
}

/// Apply `process_madvise(pidfd, iovecs, advice, 0)` across `(start, len)` ranges of `pid`.
/// Returns total bytes advised according to the kernel.
pub fn apply_process_madvise(pid: u32, ranges: &[(usize, usize)], advice: libc::c_int) -> u64 {
    if ranges.is_empty() {
        return 0;
    }
    // SAFETY: `SYS_pidfd_open` opens a `O_CLOEXEC` pidfd for `pid` with flags `0`.
    let raw_pidfd =
        unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0 as libc::c_uint) };
    if raw_pidfd < 0 {
        return 0;
    }
    // SAFETY: `raw_pidfd >= 0` is a freshly opened file descriptor owned exclusively here.
    let pidfd = unsafe { OwnedFd::from_raw_fd(raw_pidfd as RawFd) };

    let mut total_advised = 0u64;
    for chunk in ranges.chunks(MAX_IOVECS_PER_CALL) {
        let iovecs: Vec<libc::iovec> = chunk
            .iter()
            .map(|&(base, len)| libc::iovec {
                iov_base: base as *mut libc::c_void,
                iov_len: len,
            })
            .collect();

        // SAFETY: `pidfd` is valid and `iovecs` describes remote VMA ranges validated by the kernel.
        let ret = unsafe {
            libc::syscall(
                libc::SYS_process_madvise,
                pidfd.as_raw_fd(),
                iovecs.as_ptr(),
                iovecs.len(),
                advice,
                0 as libc::c_uint,
            )
        };
        if ret > 0 {
            total_advised = total_advised.saturating_add(ret as u64);
        }
    }

    total_advised
}

/// Freeze a container's cgroup, enable swap, and reclaim resident anonymous and file-backed
/// pages via `process_madvise(MADV_PAGEOUT)` and cgroup v2 `memory.reclaim`.
pub fn pause_container_cgroup(
    leaf: &CgroupLeaf,
) -> ApiResult<(PauseMetrics, Vec<SavedProcessVmas>)> {
    let mem_before = leaf.memory_current().unwrap_or(0);

    leaf.set_frozen(true)?;
    let _ = leaf.set_swap_max("max");

    let pids = leaf.list_pids().unwrap_or_default();
    let mut saved = Vec::with_capacity(pids.len());
    let mut madvise_bytes = 0u64;
    for pid in pids {
        let all_readable = collect_process_vmas(pid, false);
        let mut advised = apply_process_madvise(pid, &all_readable, MADV_PAGEOUT);
        if advised == 0 {
            advised = apply_process_madvise(pid, &all_readable, MADV_COLD);
        }
        madvise_bytes = madvise_bytes.saturating_add(advised);
        saved.push(SavedProcessVmas {
            pid,
            ranges: all_readable,
        });
    }

    let reclaim_target = mem_before.max(64 * 1024 * 1024);
    let _ = leaf.trigger_memory_reclaim(reclaim_target);

    let mem_after = leaf.memory_current().unwrap_or(mem_before);
    let cgroup_delta = mem_before.saturating_sub(mem_after);

    Ok((
        PauseMetrics {
            reclaimed_bytes: cgroup_delta,
            cgroup_reclaimed_bytes: cgroup_delta,
            advised_vma_bytes: madvise_bytes,
            ..Default::default()
        },
        saved,
    ))
}

/// Prefetch swapped or evicted VMAs via `process_madvise(..., MADV_WILLNEED)` and unfreeze
/// the container cgroup (`cgroup.freeze = 0`).
pub fn resume_container_cgroup(
    leaf: &CgroupLeaf,
    saved_vmas: &[SavedProcessVmas],
) -> ApiResult<ResumeMetrics> {
    let started = Instant::now();
    let mut prefetched_bytes = 0u64;

    if !saved_vmas.is_empty() {
        for entry in saved_vmas {
            let bytes = apply_process_madvise(entry.pid, &entry.ranges, libc::MADV_WILLNEED);
            prefetched_bytes = prefetched_bytes.saturating_add(bytes);
        }
    } else if let Ok(pids) = leaf.list_pids() {
        for pid in pids {
            let ranges = collect_process_vmas(pid, false);
            let bytes = apply_process_madvise(pid, &ranges, libc::MADV_WILLNEED);
            prefetched_bytes = prefetched_bytes.saturating_add(bytes);
        }
    }

    leaf.set_frozen(false)?;
    let _ = leaf.set_swap_max("0");

    Ok(ResumeMetrics {
        prefetched_bytes,
        duration_ms: started.elapsed().as_millis() as u64,
        ..Default::default()
    })
}

/// Count resident page-cache bytes of a regular file (or recursively across a directory)
/// using `mmap(..., PROT_READ, MAP_SHARED, ...)` and `mincore(2)`.
pub fn count_resident_file_bytes(path: &Path) -> io::Result<u64> {
    let meta = fs::symlink_metadata(path)?;
    if meta.is_symlink() {
        return Ok(0);
    }
    if meta.is_dir() {
        let mut sum = 0u64;
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            sum = sum.saturating_add(count_resident_file_bytes(&entry.path())?);
        }
        return Ok(sum);
    }
    if !meta.is_file() {
        return Ok(0);
    }

    let len = meta.len() as usize;
    if len == 0 {
        return Ok(0);
    }

    let file = File::open(path)?;
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(4096) as usize;
    let pages = len.div_ceil(page_size);
    let mut vec = vec![0u8; pages];

    // SAFETY: Read-only shared mapping of `file` for `mincore` residency inspection.
    let addr = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            len,
            libc::PROT_READ,
            libc::MAP_SHARED,
            file.as_raw_fd(),
            0,
        )
    };
    if addr == libc::MAP_FAILED {
        return Err(io::Error::last_os_error());
    }

    // SAFETY: `addr` spans `len` bytes and `vec` has `ceil(len / page_size)` elements.
    let rc = unsafe { libc::mincore(addr, len, vec.as_mut_ptr()) };
    let saved_err = if rc != 0 {
        Some(io::Error::last_os_error())
    } else {
        None
    };
    unsafe {
        libc::munmap(addr, len);
    }
    if let Some(err) = saved_err {
        return Err(err);
    }

    let mut resident = 0u64;
    for (idx, &flag) in vec.iter().enumerate() {
        if (flag & 1) != 0 {
            let page_bytes = if idx + 1 == pages {
                len - idx * page_size
            } else {
                page_size
            };
            resident += page_bytes as u64;
        }
    }
    Ok(resident)
}

/// Evict cold file-backed pages from the Linux page cache via `fdatasync` +
/// `posix_fadvise(..., POSIX_FADV_DONTNEED)`, returning the resident bytes reclaimed
/// (measured via `mincore(2)`). Accepts a regular file or directory tree.
pub fn reclaim_cold_file_pages(path: &Path) -> io::Result<u64> {
    let meta = fs::symlink_metadata(path)?;
    if meta.is_symlink() {
        return Ok(0);
    }
    if meta.is_dir() {
        let mut total = 0u64;
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            total = total.saturating_add(reclaim_cold_file_pages(&entry.path())?);
        }
        return Ok(total);
    }
    if !meta.is_file() {
        return Ok(0);
    }

    let len = meta.len() as usize;
    if len == 0 {
        return Ok(0);
    }

    let before = count_resident_file_bytes(path)?;
    let file = File::open(path)?;

    // `POSIX_FADV_DONTNEED` only frees clean non-writeback page-cache pages.
    unsafe {
        let _ = libc::fdatasync(file.as_raw_fd());
    }

    let rc = unsafe { libc::posix_fadvise(file.as_raw_fd(), 0, 0, libc::POSIX_FADV_DONTNEED) };
    if rc != 0 {
        return Err(io::Error::from_raw_os_error(rc));
    }

    let after = count_resident_file_bytes(path)?;
    Ok(before.saturating_sub(after))
}

/// Reclaim physical backing pages from an anonymous or shared host memory mapping (such as
/// a hypervisor guest-RAM region reported via `virtio-balloon` Free-Page Reporting).
///
/// # Safety
/// `addr` must either be null (when `len == 0`) or page-aligned and point to a valid `mmap`-backed
/// region of at least `len` bytes owned by the caller where discarding pages via `MADV_DONTNEED`
/// cannot violate Rust aliasing or initialization invariants of live references.
pub unsafe fn reclaim_mapped_pages(addr: *mut u8, len: usize) -> io::Result<()> {
    if len == 0 || addr.is_null() {
        return Ok(());
    }
    let rc = unsafe { libc::madvise(addr as *mut libc::c_void, len, libc::MADV_DONTNEED) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
