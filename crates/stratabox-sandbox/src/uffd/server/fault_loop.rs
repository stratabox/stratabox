//! Poll-driven `userfaultfd` event loop and `UFFD_EVENT_*` batch draining.

use super::handshake::{
    recv_uffd_handshake, set_fd_nonblocking, OpenedBacking, RegionRuntimeState,
};
use super::page_ops::{handle_pagefault, CachedCopy, FaultOutcome};
use super::{UffdMetrics, UffdServerConfig};
use crate::uffd::abi::UffdMsg;
use std::collections::VecDeque;
use std::io;
use std::mem::{size_of, size_of_val};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use stratabox_proto::error::ApiResult;

pub(super) fn run_uffd_server_loop(
    listener: UnixListener,
    backing: OpenedBacking,
    config: UffdServerConfig,
    shutdown_fd: Arc<OwnedFd>,
    shutdown_flag: Arc<AtomicBool>,
    metrics: Arc<UffdMetrics>,
    sock_path: &Path,
) {
    let listener_fd = listener.as_raw_fd();
    let efd = shutdown_fd.as_raw_fd();

    // Wait for Firecracker to connect or `shutdown_fd` to signal.
    let conn = loop {
        if shutdown_flag.load(Ordering::Acquire) {
            return;
        }
        let mut fds = [
            libc::pollfd {
                fd: listener_fd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: efd,
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        // SAFETY: `fds` is a valid 2-element stack array of open descriptors.
        let rc = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, -1) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            metrics.errors.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(error = %err, sock = %sock_path.display(), "UFFD listener poll failed");
            return;
        }
        if (fds[1].revents & libc::POLLIN) != 0 || shutdown_flag.load(Ordering::Acquire) {
            return;
        }
        if (fds[0].revents & libc::POLLIN) != 0 {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::Interrupted =>
                {
                    continue;
                }
                Err(e) => {
                    metrics.errors.fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(error = %e, sock = %sock_path.display(), "UFFD accept failed");
                    return;
                }
            }
        }
    };

    drop(listener);

    let (uffd_fd, mappings) = match recv_uffd_handshake(
        conn.as_raw_fd(),
        efd,
        &shutdown_flag,
        config.handshake_timeout,
    ) {
        Ok(Some(res)) => res,
        Ok(None) => return,
        Err(e) => {
            metrics.errors.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(error = %e, sock = %sock_path.display(), "UFFD handshake failed");
            return;
        }
    };
    drop(conn);

    if let Err(e) = set_fd_nonblocking(uffd_fd.as_raw_fd()) {
        metrics.errors.fetch_add(1, Ordering::Relaxed);
        tracing::warn!(error = %e, "failed setting received uffd non-blocking");
        return;
    }

    let mut regions: Vec<RegionRuntimeState> = match mappings
        .into_iter()
        .map(RegionRuntimeState::new)
        .collect::<ApiResult<Vec<_>>>()
    {
        Ok(mut r) if !r.is_empty() => {
            r.sort_by_key(|s| s.mapping.base_host_virt_addr);
            r
        }
        Ok(_) => {
            metrics.errors.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(sock = %sock_path.display(), "UFFD handshake sent zero guest memory regions");
            return;
        }
        Err(e) => {
            metrics.errors.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(error = %e, sock = %sock_path.display(), "invalid UFFD region descriptor");
            return;
        }
    };

    metrics.connected.store(true, Ordering::Release);

    let max_page_size = regions.iter().map(|r| r.page_size).max().unwrap_or(4096);
    let readahead_pages = config.readahead_pages.max(1);
    let mut scratch = vec![0u8; max_page_size.saturating_mul(readahead_pages)];
    let mut cached_copy: Option<CachedCopy> = None;
    let mut msg_batch = [UffdMsg::default(); 16];
    let mut pending_faults: VecDeque<u64> = VecDeque::new();
    let mut eagain_backoff_streak: u32 = 0;

    // Kernel invariant (`mm/userfaultfd.c` + `virtio-balloon` free-page reporting):
    // When Firecracker calls `madvise(MADV_DONTNEED)` on guest RAM, Linux increments
    // `ctx->mmap_changing`, queues `UFFD_EVENT_REMOVE`, and fails `UFFDIO_COPY`/`UFFDIO_ZEROPAGE`
    // with `EAGAIN` until this thread reads the event and `zap_page_range` completes:
    // 1. Drain non-pagefault events (`REMOVE`/`UNMAP`/`FORK`) before serving queued faults.
    // 2. Requeue `EAGAIN` faults at the front of `pending_faults`, re-drain `uffd_fd`, and poll
    //    with a 1 ms bound until `ctx->mmap_changing` returns to zero.
    // 3. On unrecoverable errors (out-of-bounds address, backing I/O failure, or fatal ioctl
    //    error), exit and drop `uffd_fd` so `handle_userfault()` delivers `VM_FAULT_SIGBUS`
    //    instead of stalling vCPUs indefinitely.
    let mut skip_drain = false;
    loop {
        if shutdown_flag.load(Ordering::Acquire) {
            return;
        }

        let drained_to_eagain = if skip_drain {
            skip_drain = false;
            false
        } else {
            match drain_uffd_events_batch(
                uffd_fd.as_raw_fd(),
                &shutdown_flag,
                &mut regions,
                &mut pending_faults,
                &mut msg_batch,
                &metrics,
            ) {
                DrainResult::Drained {
                    saw_remove_or_unmap,
                    hit_eagain,
                } => {
                    if saw_remove_or_unmap {
                        eagain_backoff_streak = 0;
                    }
                    hit_eagain
                }
                DrainResult::PeerGone | DrainResult::Shutdown => return,
            }
        };

        let mut hit_would_block = false;
        while let Some(fault_addr) = pending_faults.pop_front() {
            if shutdown_flag.load(Ordering::Acquire) {
                return;
            }
            let effective_readahead = if eagain_backoff_streak > 0 || !pending_faults.is_empty() {
                1
            } else {
                readahead_pages
            };
            match handle_pagefault(
                uffd_fd.as_raw_fd(),
                fault_addr,
                &mut regions,
                &backing,
                effective_readahead,
                &mut scratch,
                &mut cached_copy,
                &metrics,
            ) {
                FaultOutcome::Continue => {
                    cached_copy = None;
                    eagain_backoff_streak = 0;
                }
                FaultOutcome::WouldBlock(retry_addr) => {
                    if retry_addr != fault_addr {
                        cached_copy = None;
                    }
                    if pending_faults.front().copied() != Some(retry_addr) {
                        pending_faults.retain(|&a| a != retry_addr);
                        pending_faults.push_front(retry_addr);
                    }
                    hit_would_block = true;
                    break;
                }
                FaultOutcome::PeerGone => return,
            }
        }

        if hit_would_block {
            match drain_uffd_events_batch(
                uffd_fd.as_raw_fd(),
                &shutdown_flag,
                &mut regions,
                &mut pending_faults,
                &mut msg_batch,
                &metrics,
            ) {
                DrainResult::Drained {
                    saw_remove_or_unmap,
                    ..
                } => {
                    if saw_remove_or_unmap {
                        eagain_backoff_streak = 0;
                        skip_drain = true;
                        thread::yield_now();
                        continue;
                    }
                }
                DrainResult::PeerGone | DrainResult::Shutdown => return,
            }

            eagain_backoff_streak = eagain_backoff_streak.saturating_add(1);
            if eagain_backoff_streak <= 8 {
                skip_drain = true;
                thread::yield_now();
                continue;
            }
        } else if !drained_to_eagain {
            continue;
        }

        let poll_timeout_ms: libc::c_int = if pending_faults.is_empty() { -1 } else { 1 };
        let mut fds = [
            libc::pollfd {
                fd: uffd_fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: efd,
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        // SAFETY: `fds` is a valid 2-element stack array of open descriptors.
        let rc =
            unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, poll_timeout_ms) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            metrics.errors.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(error = %err, "UFFD fault loop poll failed");
            return;
        }
        if (fds[1].revents & libc::POLLIN) != 0 || shutdown_flag.load(Ordering::Acquire) {
            return;
        }
        if (fds[0].revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0
            && (fds[0].revents & libc::POLLIN) == 0
        {
            return;
        }
    }
}

enum DrainResult {
    Drained {
        saw_remove_or_unmap: bool,
        hit_eagain: bool,
    },
    PeerGone,
    Shutdown,
}

pub(super) fn find_region_index(regions: &[RegionRuntimeState], addr: u64) -> Option<usize> {
    let idx = regions.partition_point(|r| r.mapping.base_host_virt_addr <= addr);
    let cand = idx.checked_sub(1)?;
    regions[cand].mapping.contains_addr(addr).then_some(cand)
}

fn align_fault_addr(regions: &[RegionRuntimeState], raw_addr: u64) -> u64 {
    if let Some(idx) = find_region_index(regions, raw_addr) {
        let mask = !(regions[idx].page_size as u64 - 1);
        raw_addr & mask
    } else {
        raw_addr
    }
}

/// Read at most one non-blocking `read(2)` batch (up to 16 `UffdMsg`s) from `uffd_fd`.
fn drain_uffd_events_batch(
    uffd_fd: RawFd,
    shutdown_flag: &AtomicBool,
    regions: &mut [RegionRuntimeState],
    pending_faults: &mut VecDeque<u64>,
    msg_batch: &mut [UffdMsg; 16],
    metrics: &UffdMetrics,
) -> DrainResult {
    loop {
        if shutdown_flag.load(Ordering::Acquire) {
            return DrainResult::Shutdown;
        }
        // SAFETY: `msg_batch` is a `#[repr(C)]` `UffdMsg` array sized as a multiple of 32 bytes.
        let n = unsafe {
            libc::read(
                uffd_fd,
                msg_batch.as_mut_ptr().cast::<libc::c_void>(),
                size_of_val(msg_batch),
            )
        };
        if n == 0 {
            return DrainResult::PeerGone;
        }
        if n < 0 {
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EAGAIN) => {
                    return DrainResult::Drained {
                        saw_remove_or_unmap: false,
                        hit_eagain: true,
                    };
                }
                Some(libc::EINTR) => continue,
                _ => {
                    metrics.errors.fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(error = %err, "UFFD read(uffd_msg) failed");
                    return DrainResult::PeerGone;
                }
            }
        }
        let mut saw_remove_or_unmap = false;
        let count = (n as usize) / size_of::<UffdMsg>();
        for msg in &msg_batch[..count] {
            if let Some(pf) = msg.as_pagefault() {
                let addr = align_fault_addr(regions, pf.address);
                if !pending_faults.contains(&addr) {
                    pending_faults.push_back(addr);
                }
            } else if let Some(rem) = msg.as_remove_or_unmap() {
                metrics.remove_events.fetch_add(1, Ordering::Relaxed);
                for reg in regions.iter_mut() {
                    reg.mark_removed_range(rem.start, rem.end);
                }
                saw_remove_or_unmap = true;
            } else if let Some(fork_arg) = msg.as_fork() {
                // SAFETY: Kernel created a fresh `ufd` descriptor for the forked child; close it
                // immediately so descriptors do not leak if a peer forks.
                let _ = unsafe { libc::close(fork_arg.ufd as RawFd) };
            } else {
                tracing::debug!(event = msg.event, "ignoring non-pagefault UFFD event");
            }
        }
        return DrainResult::Drained {
            saw_remove_or_unmap,
            hit_eagain: false,
        };
    }
}
