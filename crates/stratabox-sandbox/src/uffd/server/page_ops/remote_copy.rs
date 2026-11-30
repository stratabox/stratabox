//! On-demand remote 256 KiB chunk UFFD copy buffer preparation.

use super::{is_all_zero, serve_zeropage, FaultOutcome, PreparedCopy};
use crate::uffd::remote::RemoteChunkedBacking;
use crate::uffd::server::handshake::RegionRuntimeState;
use crate::uffd::server::UffdMetrics;
use std::os::fd::RawFd;
use std::sync::atomic::Ordering;

#[allow(clippy::too_many_arguments)]
pub(super) fn prepare_remote_copy_buffer(
    uffd_fd: RawFd,
    reg: &mut RegionRuntimeState,
    page_idx: usize,
    fault_addr: u64,
    file_off: u64,
    remote: &RemoteChunkedBacking,
    readahead_pages: usize,
    scratch: &mut [u8],
    metrics: &UffdMetrics,
) -> PreparedCopy {
    let page_size = reg.page_size;
    if file_off >= remote.logical_bytes() {
        return PreparedCopy::Handled(serve_zeropage(
            uffd_fd, reg, page_idx, fault_addr, false, metrics,
        ));
    }

    let chunk_size = remote.chunk_size().max(page_size as u64);
    let chunk_idx = file_off / chunk_size;
    let Some(entry) = remote.chunk_entry(chunk_idx).cloned() else {
        return PreparedCopy::Handled(serve_zeropage(
            uffd_fd, reg, page_idx, fault_addr, false, metrics,
        ));
    };

    let chunk_data = match remote.get_or_fetch_chunk_sync(chunk_idx) {
        Ok(Some(data)) => data,
        Ok(None) => {
            return PreparedCopy::Handled(serve_zeropage(
                uffd_fd, reg, page_idx, fault_addr, false, metrics,
            ));
        }
        Err(e) => {
            metrics.errors.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(
                error = %e,
                offset = file_off,
                chunk_idx,
                "unrecoverable UFFD remote chunk fetch failure; closing uffd"
            );
            return PreparedCopy::Handled(FaultOutcome::PeerGone);
        }
    };

    let in_chunk_off = file_off.saturating_sub(entry.logical_offset) as usize;
    if in_chunk_off >= chunk_data.len() {
        return PreparedCopy::Handled(serve_zeropage(
            uffd_fd, reg, page_idx, fault_addr, false, metrics,
        ));
    }

    let chunk_end_off = entry.logical_offset.saturating_add(u64::from(entry.len));
    let reg_end_off = reg.mapping.offset.saturating_add(reg.mapping.size as u64);
    let upper_off = chunk_end_off.min(remote.logical_bytes()).min(reg_end_off);
    let avail_pages = ((upper_off.saturating_sub(file_off)) as usize)
        .div_ceil(page_size)
        .max(1);

    let max_pages = if reg.populated.get(page_idx) {
        1
    } else {
        readahead_pages
            .min(scratch.len() / page_size)
            .min(reg.num_pages.saturating_sub(page_idx))
            .min(avail_pages)
            .max(1)
    };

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
    let copy_avail = (chunk_data.len() - in_chunk_off).min(read_len);
    buf[..copy_avail].copy_from_slice(&chunk_data[in_chunk_off..in_chunk_off + copy_avail]);
    if copy_avail < read_len {
        buf[copy_avail..].fill(0);
    }

    if is_all_zero(&buf[..page_size]) {
        return PreparedCopy::Handled(serve_zeropage(
            uffd_fd, reg, page_idx, fault_addr, false, metrics,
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
        from_diff: false,
    }
}
