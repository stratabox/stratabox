//! Page-fault resolution across multi-layer sparse diff chains via `UFFDIO_COPY`/`UFFDIO_ZEROPAGE`.

mod remote_copy;

use self::remote_copy::prepare_remote_copy_buffer;
use super::fault_loop::find_region_index;
use super::handshake::{OpenedBacking, OpenedBackingLayer, RegionRuntimeState};
use super::UffdMetrics;
use crate::uffd::abi::{uffd_wake, uffd_zeropage, UffdioCopy, UFFDIO_COPY};
use crate::uffd::sparse::SparseExtent;
use std::fs::File;
use std::io;
use std::os::fd::RawFd;
use std::os::unix::fs::FileExt;
use std::sync::atomic::Ordering;

pub(in crate::uffd::server) enum FaultOutcome {
    Continue,
    WouldBlock(u64),
    PeerGone,
}

#[derive(Clone, Copy)]
pub(in crate::uffd::server) struct CachedCopy {
    reg_idx: usize,
    fault_addr: u64,
    copy_len: u64,
    from_diff: bool,
}

pub(super) enum PreparedCopy {
    Ready { copy_len: u64, from_diff: bool },
    Handled(FaultOutcome),
}

#[allow(clippy::too_many_arguments)]
pub(in crate::uffd::server) fn handle_pagefault(
    uffd_fd: RawFd,
    raw_addr: u64,
    regions: &mut [RegionRuntimeState],
    backing: &OpenedBacking,
    readahead_pages: usize,
    scratch: &mut [u8],
    cached_copy: &mut Option<CachedCopy>,
    metrics: &UffdMetrics,
) -> FaultOutcome {
    let Some(reg_idx) = find_region_index(regions, raw_addr) else {
        *cached_copy = None;
        metrics.errors.fetch_add(1, Ordering::Relaxed);
        tracing::warn!(
            addr = format_args!("{raw_addr:#x}"),
            "unrecoverable UFFD fault outside registered guest regions; closing uffd"
        );
        return FaultOutcome::PeerGone;
    };

    let reg = &mut regions[reg_idx];
    let page_size = reg.page_size;
    let page_mask = !(page_size as u64 - 1);
    let fault_addr = raw_addr & page_mask;
    let Some(page_idx) = reg.page_index(fault_addr) else {
        *cached_copy = None;
        metrics.errors.fetch_add(1, Ordering::Relaxed);
        tracing::warn!(
            addr = format_args!("{fault_addr:#x}"),
            "unrecoverable UFFD fault page_index out of bounds; closing uffd"
        );
        return FaultOutcome::PeerGone;
    };
    let Some(file_off) = reg.mapping.addr_to_file_offset(fault_addr) else {
        *cached_copy = None;
        metrics.errors.fetch_add(1, Ordering::Relaxed);
        tracing::warn!(
            addr = format_args!("{fault_addr:#x}"),
            "unrecoverable UFFD fault file_offset overflow; closing uffd"
        );
        return FaultOutcome::PeerGone;
    };

    if reg.removed.get(page_idx) {
        *cached_copy = None;
        return serve_zeropage(uffd_fd, reg, page_idx, fault_addr, false, metrics);
    }

    let (copy_len, from_diff) = if let Some(cached) = *cached_copy {
        let cached_pages = (cached.copy_len as usize) / page_size;
        let still_clean = cached.reg_idx == reg_idx
            && cached.fault_addr == fault_addr
            && cached_pages >= 1
            && (0..cached_pages).all(|k| !reg.removed.get(page_idx + k));
        if still_clean {
            (cached.copy_len, cached.from_diff)
        } else {
            *cached_copy = None;
            match prepare_copy_buffer(
                uffd_fd,
                reg,
                page_idx,
                fault_addr,
                file_off,
                backing,
                readahead_pages,
                scratch,
                metrics,
            ) {
                PreparedCopy::Ready {
                    copy_len,
                    from_diff,
                } => {
                    *cached_copy = Some(CachedCopy {
                        reg_idx,
                        fault_addr,
                        copy_len,
                        from_diff,
                    });
                    (copy_len, from_diff)
                }
                PreparedCopy::Handled(outcome) => return outcome,
            }
        }
    } else {
        match prepare_copy_buffer(
            uffd_fd,
            reg,
            page_idx,
            fault_addr,
            file_off,
            backing,
            readahead_pages,
            scratch,
            metrics,
        ) {
            PreparedCopy::Ready {
                copy_len,
                from_diff,
            } => {
                *cached_copy = Some(CachedCopy {
                    reg_idx,
                    fault_addr,
                    copy_len,
                    from_diff,
                });
                (copy_len, from_diff)
            }
            PreparedCopy::Handled(outcome) => return outcome,
        }
    };

    match uffd_copy_once(uffd_fd, fault_addr, scratch.as_ptr() as u64, copy_len) {
        CopyStatus::Copied(copied) => {
            *cached_copy = None;
            let copied_pages = ((copied as usize) / page_size).max(1);
            for k in 0..copied_pages {
                reg.populated.set(page_idx + k);
                reg.removed.clear(page_idx + k);
            }
            metrics.faults_served.fetch_add(1, Ordering::Relaxed);
            metrics.bytes_copied.fetch_add(copied, Ordering::Relaxed);
            if from_diff {
                metrics.diff_layer_hits.fetch_add(1, Ordering::Relaxed);
            } else {
                metrics.base_layer_hits.fetch_add(1, Ordering::Relaxed);
            }
            FaultOutcome::Continue
        }
        CopyStatus::PartialWouldBlock(copied) => {
            *cached_copy = None;
            let copied_pages = (copied as usize) / page_size;
            for k in 0..copied_pages {
                reg.populated.set(page_idx + k);
                reg.removed.clear(page_idx + k);
            }
            metrics.bytes_copied.fetch_add(copied, Ordering::Relaxed);
            metrics.eagain_retries.fetch_add(1, Ordering::Relaxed);
            if copied >= copy_len {
                metrics.faults_served.fetch_add(1, Ordering::Relaxed);
                if from_diff {
                    metrics.diff_layer_hits.fetch_add(1, Ordering::Relaxed);
                } else {
                    metrics.base_layer_hits.fetch_add(1, Ordering::Relaxed);
                }
                FaultOutcome::Continue
            } else {
                let next_addr = fault_addr.saturating_add((copied_pages * page_size) as u64);
                FaultOutcome::WouldBlock(next_addr)
            }
        }
        CopyStatus::WouldBlock => {
            metrics.eagain_retries.fetch_add(1, Ordering::Relaxed);
            FaultOutcome::WouldBlock(fault_addr)
        }
        CopyStatus::AlreadyMapped => {
            *cached_copy = None;
            reg.populated.set(page_idx);
            reg.removed.clear(page_idx);
            if let Err(e) = uffd_wake(uffd_fd, fault_addr, page_size as u64) {
                if matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ESRCH)) {
                    return FaultOutcome::PeerGone;
                }
            }
            metrics.concurrent_eexist.fetch_add(1, Ordering::Relaxed);
            metrics.faults_served.fetch_add(1, Ordering::Relaxed);
            FaultOutcome::Continue
        }
        CopyStatus::PeerGone => {
            *cached_copy = None;
            FaultOutcome::PeerGone
        }
        CopyStatus::Error(e) => {
            *cached_copy = None;
            metrics.errors.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(
                error = %e,
                addr = format_args!("{fault_addr:#x}"),
                len = copy_len,
                "unrecoverable UFFDIO_COPY failure; closing uffd to avoid vCPU spin/hang"
            );
            FaultOutcome::PeerGone
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn prepare_copy_buffer(
    uffd_fd: RawFd,
    reg: &mut RegionRuntimeState,
    page_idx: usize,
    fault_addr: u64,
    file_off: u64,
    backing: &OpenedBacking,
    readahead_pages: usize,
    scratch: &mut [u8],
    metrics: &UffdMetrics,
) -> PreparedCopy {
    let (base, diffs) = match backing {
        OpenedBacking::LocalFiles { base, diffs } => (base, diffs.as_slice()),
        OpenedBacking::RemoteChunked(remote) => {
            return prepare_remote_copy_buffer(
                uffd_fd,
                reg,
                page_idx,
                fault_addr,
                file_off,
                remote,
                readahead_pages,
                scratch,
                metrics,
            );
        }
    };

    let page_size = reg.page_size;

    let mut matched_diff: Option<(usize, SparseExtent)> = None;
    for (idx, diff) in diffs.iter().enumerate().rev() {
        if let Some(ext) = diff.extents.find_extent_containing(file_off) {
            matched_diff = Some((idx, ext));
            break;
        }
    }

    let (layer, ext, from_diff, newer_diffs): (
        &OpenedBackingLayer,
        SparseExtent,
        bool,
        &[OpenedBackingLayer],
    ) = if let Some((diff_idx, ext)) = matched_diff {
        (&diffs[diff_idx], ext, true, &diffs[diff_idx + 1..])
    } else if let Some(ext) = base.extents.find_extent_containing(file_off) {
        (base, ext, false, diffs)
    } else {
        return PreparedCopy::Handled(serve_zeropage(
            uffd_fd, reg, page_idx, fault_addr, false, metrics,
        ));
    };

    let mut max_pages = if reg.populated.get(page_idx) {
        1
    } else {
        readahead_pages
            .min(scratch.len() / page_size)
            .min(reg.num_pages.saturating_sub(page_idx))
            .max(1)
    };

    let mut upper_off = ext
        .end
        .min(layer.file_len)
        .min(reg.mapping.offset.saturating_add(reg.mapping.size as u64));

    for newer in newer_diffs {
        if let Some(next_dirty) = newer
            .extents
            .next_extent_start_at_or_after(file_off.saturating_add(page_size as u64))
        {
            upper_off = upper_off.min(next_dirty);
        }
    }

    let extent_pages = ((upper_off.saturating_sub(file_off)) as usize / page_size).max(1);
    max_pages = max_pages.min(extent_pages);

    let mut run_pages = 1usize;
    while run_pages < max_pages {
        let next_idx = page_idx + run_pages;
        if reg.populated.get(next_idx) || reg.removed.get(next_idx) {
            break;
        }
        run_pages += 1;
    }

    let read_len = run_pages * page_size;
    let buf = &mut scratch[..read_len];
    if let Err(e) = pread_padded(&layer.file, file_off, buf) {
        metrics.errors.fetch_add(1, Ordering::Relaxed);
        tracing::warn!(
            error = %e,
            offset = file_off,
            len = read_len,
            "unrecoverable UFFD backing pread failure; closing uffd"
        );
        return PreparedCopy::Handled(FaultOutcome::PeerGone);
    }

    if is_all_zero(&buf[..page_size]) {
        return PreparedCopy::Handled(serve_zeropage(
            uffd_fd, reg, page_idx, fault_addr, from_diff, metrics,
        ));
    }

    let mut non_zero_pages = 1usize;
    while non_zero_pages < run_pages {
        let start = non_zero_pages * page_size;
        if is_all_zero(&buf[start..start + page_size]) {
            break;
        }
        non_zero_pages += 1;
    }

    PreparedCopy::Ready {
        copy_len: (non_zero_pages * page_size) as u64,
        from_diff,
    }
}

pub(super) fn serve_zeropage(
    uffd_fd: RawFd,
    reg: &mut RegionRuntimeState,
    page_idx: usize,
    fault_addr: u64,
    from_diff: bool,
    metrics: &UffdMetrics,
) -> FaultOutcome {
    let page_size = reg.page_size as u64;
    loop {
        match uffd_zeropage(uffd_fd, fault_addr, page_size, false) {
            Ok(_) => {
                reg.populated.set(page_idx);
                reg.removed.clear(page_idx);
                metrics.faults_served.fetch_add(1, Ordering::Relaxed);
                metrics.zero_pages_served.fetch_add(1, Ordering::Relaxed);
                if from_diff {
                    metrics.diff_layer_hits.fetch_add(1, Ordering::Relaxed);
                }
                return FaultOutcome::Continue;
            }
            Err(e) => match e.raw_os_error() {
                Some(libc::EINTR) => continue,
                Some(libc::EEXIST) => {
                    reg.populated.set(page_idx);
                    reg.removed.clear(page_idx);
                    if let Err(wake_err) = uffd_wake(uffd_fd, fault_addr, page_size) {
                        if matches!(wake_err.raw_os_error(), Some(libc::ENOENT | libc::ESRCH)) {
                            return FaultOutcome::PeerGone;
                        }
                    }
                    metrics.concurrent_eexist.fetch_add(1, Ordering::Relaxed);
                    metrics.faults_served.fetch_add(1, Ordering::Relaxed);
                    return FaultOutcome::Continue;
                }
                Some(libc::EAGAIN) => {
                    metrics.eagain_retries.fetch_add(1, Ordering::Relaxed);
                    return FaultOutcome::WouldBlock(fault_addr);
                }
                Some(libc::ENOENT | libc::ESRCH) => return FaultOutcome::PeerGone,
                _ => {
                    metrics.errors.fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(
                        error = %e,
                        addr = format_args!("{fault_addr:#x}"),
                        "unrecoverable UFFDIO_ZEROPAGE failure; closing uffd to avoid vCPU spin/hang"
                    );
                    return FaultOutcome::PeerGone;
                }
            },
        }
    }
}

enum CopyStatus {
    Copied(u64),
    PartialWouldBlock(u64),
    WouldBlock,
    AlreadyMapped,
    PeerGone,
    Error(io::Error),
}

fn uffd_copy_once(uffd_fd: RawFd, dst: u64, src: u64, len: u64) -> CopyStatus {
    loop {
        let mut cmd = UffdioCopy {
            dst,
            src,
            len,
            mode: 0,
            copy: 0,
        };
        let rc = unsafe { libc::ioctl(uffd_fd, UFFDIO_COPY as libc::Ioctl, &mut cmd) };
        if rc == 0 {
            return CopyStatus::Copied(cmd.copy.max(0) as u64);
        }
        let err = io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::EINTR) => continue,
            Some(libc::EEXIST) => {
                if cmd.copy > 0 {
                    return CopyStatus::Copied(cmd.copy as u64);
                }
                return CopyStatus::AlreadyMapped;
            }
            Some(libc::EAGAIN) => {
                if cmd.copy > 0 {
                    return CopyStatus::PartialWouldBlock(cmd.copy as u64);
                }
                return CopyStatus::WouldBlock;
            }
            Some(libc::ENOENT | libc::ESRCH) => return CopyStatus::PeerGone,
            _ => return CopyStatus::Error(err),
        }
    }
}

fn pread_padded(file: &File, offset: u64, buf: &mut [u8]) -> io::Result<()> {
    let mut done = 0usize;
    while done < buf.len() {
        let n = file.read_at(&mut buf[done..], offset + done as u64)?;
        if n == 0 {
            buf[done..].fill(0);
            break;
        }
        done += n;
    }
    Ok(())
}

#[inline]
pub(crate) fn is_all_zero(bytes: &[u8]) -> bool {
    let (prefix, aligned, suffix) = unsafe { bytes.align_to::<u64>() };
    prefix.iter().all(|&b| b == 0)
        && aligned.iter().all(|&w| w == 0)
        && suffix.iter().all(|&b| b == 0)
}
