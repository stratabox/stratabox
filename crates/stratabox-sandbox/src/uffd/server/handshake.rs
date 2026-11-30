//! Sparse backing layer indexing, guest region page state, and UFFD `SCM_RIGHTS` handshake.

use super::{GuestRegionUffdMapping, UffdBacking};
use crate::uffd::remote::RemoteChunkedBacking;
use crate::uffd::sparse::SparseExtentMap;
use std::fs::File;
use std::io;
use std::mem::size_of;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use stratabox_proto::error::{ApiError, ApiResult};

pub(super) struct OpenedBackingLayer {
    pub(super) file: File,
    pub(super) file_len: u64,
    pub(super) extents: SparseExtentMap,
}

impl OpenedBackingLayer {
    fn open(path: &Path) -> ApiResult<Self> {
        let file = File::open(path).map_err(|e| {
            ApiError::internal(format!(
                "failed opening UFFD backing file {}: {e}",
                path.display()
            ))
        })?;
        let file_len = file
            .metadata()
            .map_err(|e| {
                ApiError::internal(format!(
                    "failed statting UFFD backing file {}: {e}",
                    path.display()
                ))
            })?
            .len();
        let extents = SparseExtentMap::from_fd(file.as_raw_fd(), file_len).map_err(|e| {
            ApiError::internal(format!(
                "failed indexing sparse extents for {}: {e}",
                path.display()
            ))
        })?;
        Ok(Self {
            file,
            file_len,
            extents,
        })
    }
}

pub(super) enum OpenedBacking {
    LocalFiles {
        base: OpenedBackingLayer,
        /// Diff layers ordered oldest-to-newest.
        diffs: Vec<OpenedBackingLayer>,
    },
    RemoteChunked(Arc<RemoteChunkedBacking>),
}

impl OpenedBacking {
    pub(super) fn open(backing: &UffdBacking) -> ApiResult<Self> {
        match backing {
            UffdBacking::FullFile(p) => Ok(Self::LocalFiles {
                base: OpenedBackingLayer::open(p)?,
                diffs: Vec::new(),
            }),
            UffdBacking::DiffChain {
                base_mem,
                diff_mems,
            } => {
                let base = OpenedBackingLayer::open(base_mem)?;
                let mut diffs = Vec::with_capacity(diff_mems.len());
                for diff_path in diff_mems {
                    diffs.push(OpenedBackingLayer::open(diff_path)?);
                }
                Ok(Self::LocalFiles { base, diffs })
            }
            UffdBacking::RemoteChunked(rc) => Ok(Self::RemoteChunked(Arc::clone(rc))),
        }
    }
}

pub(super) struct PageBitset {
    words: Vec<u64>,
    len_bits: usize,
}

impl PageBitset {
    pub(super) fn new(len_bits: usize) -> Self {
        Self {
            words: vec![0u64; len_bits.div_ceil(64)],
            len_bits,
        }
    }

    #[inline]
    pub(super) fn get(&self, idx: usize) -> bool {
        if idx >= self.len_bits {
            return false;
        }
        (self.words[idx >> 6] & (1u64 << (idx & 63))) != 0
    }

    #[inline]
    pub(super) fn set(&mut self, idx: usize) {
        if idx < self.len_bits {
            self.words[idx >> 6] |= 1u64 << (idx & 63);
        }
    }

    #[inline]
    pub(super) fn clear(&mut self, idx: usize) {
        if idx < self.len_bits {
            self.words[idx >> 6] &= !(1u64 << (idx & 63));
        }
    }
}

pub(super) struct RegionRuntimeState {
    pub(super) mapping: GuestRegionUffdMapping,
    pub(super) page_size: usize,
    pub(super) num_pages: usize,
    pub(super) populated: PageBitset,
    pub(super) removed: PageBitset,
}

impl RegionRuntimeState {
    pub(super) fn new(mapping: GuestRegionUffdMapping) -> ApiResult<Self> {
        let page_size = mapping.effective_page_size();
        if mapping.size == 0 || mapping.end_host_virt_addr().is_none() {
            return Err(ApiError::invalid_argument(format!(
                "invalid UFFD region mapping: base={:#x}, size={}",
                mapping.base_host_virt_addr, mapping.size
            )));
        }
        let num_pages = mapping.size.div_ceil(page_size);
        Ok(Self {
            mapping,
            page_size,
            num_pages,
            populated: PageBitset::new(num_pages),
            removed: PageBitset::new(num_pages),
        })
    }

    #[inline]
    pub(super) fn page_index(&self, aligned_addr: u64) -> Option<usize> {
        if !self.mapping.contains_addr(aligned_addr) {
            return None;
        }
        let idx = ((aligned_addr - self.mapping.base_host_virt_addr) as usize) / self.page_size;
        (idx < self.num_pages).then_some(idx)
    }

    pub(super) fn mark_removed_range(&mut self, start: u64, end: u64) {
        let Some(reg_end) = self.mapping.end_host_virt_addr() else {
            return;
        };
        let lo = start.max(self.mapping.base_host_virt_addr);
        let hi = end.min(reg_end);
        if lo >= hi {
            return;
        }
        let first_idx = ((lo - self.mapping.base_host_virt_addr) as usize) / self.page_size;
        let last_excl = ((hi - self.mapping.base_host_virt_addr) as usize)
            .div_ceil(self.page_size)
            .min(self.num_pages);
        for idx in first_idx..last_excl {
            self.populated.clear(idx);
            self.removed.set(idx);
        }
    }
}

pub(super) fn set_fd_nonblocking(fd: RawFd) -> io::Result<()> {
    // SAFETY: `fcntl(F_GETFL/F_SETFL)` operates on an open descriptor owned by the caller.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: Preserves existing file status flags while enabling `O_NONBLOCK`.
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub(super) fn recv_uffd_handshake(
    conn_fd: RawFd,
    shutdown_efd: RawFd,
    shutdown_flag: &AtomicBool,
    timeout: Duration,
) -> io::Result<Option<(OwnedFd, Vec<GuestRegionUffdMapping>)>> {
    #[repr(C, align(8))]
    struct CmsgBuf([u8; 128]);

    let deadline = Instant::now() + timeout;
    let mut json_bytes: Vec<u8> = Vec::with_capacity(4096);
    let mut recv_uffd: Option<OwnedFd> = None;
    let mut tmp = [0u8; 64 * 1024];

    loop {
        if shutdown_flag.load(Ordering::Acquire) {
            return Ok(None);
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "timed out waiting for Firecracker UFFD SCM_RIGHTS handshake",
            ));
        }

        let timeout_ms = rem.as_millis().min(i32::MAX as u128) as libc::c_int;
        let mut pfds = [
            libc::pollfd {
                fd: conn_fd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: shutdown_efd,
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        // SAFETY: `pfds` is a valid 2-element stack array.
        let prc = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, timeout_ms) };
        if prc < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(err);
        }
        if prc == 0 {
            continue;
        }
        if (pfds[1].revents & libc::POLLIN) != 0 || shutdown_flag.load(Ordering::Acquire) {
            return Ok(None);
        }

        let mut cmsg_buf = CmsgBuf([0u8; 128]);
        let mut iov = libc::iovec {
            iov_base: tmp.as_mut_ptr().cast::<libc::c_void>(),
            iov_len: tmp.len(),
        };
        // SAFETY: `msghdr` is a plain C struct; `iov` and `cmsg_buf` remain live across `recvmsg`.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cmsg_buf.0.as_mut_ptr().cast::<libc::c_void>();
        msg.msg_controllen = cmsg_buf.0.len();

        // SAFETY: `MSG_CMSG_CLOEXEC` ensures any received `SCM_RIGHTS` descriptors have `FD_CLOEXEC`.
        let n = unsafe { libc::recvmsg(conn_fd, &mut msg, libc::MSG_CMSG_CLOEXEC) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(err);
        }

        // SAFETY: Iterates kernel-populated ancillary control headers within `cmsg_buf` and wraps
        // every received descriptor in `OwnedFd` immediately so extra FDs are closed on drop.
        unsafe {
            let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
            while !cmsg.is_null() {
                if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                    let data_ptr = libc::CMSG_DATA(cmsg).cast::<libc::c_int>();
                    let data_bytes =
                        ((*cmsg).cmsg_len as usize).saturating_sub(libc::CMSG_LEN(0) as usize);
                    let count = data_bytes / size_of::<libc::c_int>();
                    for i in 0..count {
                        let fd = std::ptr::read_unaligned(data_ptr.add(i));
                        if fd >= 0 {
                            let owned = OwnedFd::from_raw_fd(fd);
                            if recv_uffd.is_none() {
                                recv_uffd = Some(owned);
                            }
                        }
                    }
                }
                cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
            }
        }

        if n > 0 {
            json_bytes.extend_from_slice(&tmp[..n as usize]);
            if json_bytes.len() > 1024 * 1024 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "UFFD handshake payload exceeded 1 MiB",
                ));
            }
        }

        if !json_bytes.is_empty() {
            if let Ok(mappings) = serde_json::from_slice::<Vec<GuestRegionUffdMapping>>(&json_bytes)
            {
                if let Some(uffd) = recv_uffd {
                    return Ok(Some((uffd, mappings)));
                }
            }
        }

        if n == 0 {
            let mappings: Vec<GuestRegionUffdMapping> = serde_json::from_slice(&json_bytes)
                .map_err(|e| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "invalid Firecracker UFFD region JSON ({} bytes): {e}",
                            json_bytes.len()
                        ),
                    )
                })?;
            let fd = recv_uffd.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "UFFD handshake missing SCM_RIGHTS userfaultfd descriptor",
                )
            })?;
            return Ok(Some((fd, mappings)));
        }
    }
}

/// Send a Firecracker-compatible UFFD handshake (`Vec<GuestRegionUffdMapping>` JSON + `SCM_RIGHTS`
/// `uffd_fd`) over a connected Unix stream socket.
pub fn send_uffd_handshake(
    stream_fd: RawFd,
    uffd_fd: RawFd,
    mappings: &[GuestRegionUffdMapping],
) -> io::Result<()> {
    #[repr(C, align(8))]
    struct CmsgBuf([u8; 64]);

    let payload = serde_json::to_vec(mappings)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;

    let mut cmsg_buf = CmsgBuf([0u8; 64]);
    let mut iov = libc::iovec {
        iov_base: payload.as_ptr() as *mut libc::c_void,
        iov_len: payload.len(),
    };
    // SAFETY: `cmsg_buf` is 8-byte aligned and sized for one `SCM_RIGHTS` descriptor.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.0.as_mut_ptr().cast::<libc::c_void>();
    msg.msg_controllen = unsafe { libc::CMSG_SPACE(size_of::<libc::c_int>() as u32) as usize };

    // SAFETY: Writes a single `c_int` file descriptor into the aligned ancillary buffer.
    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(size_of::<libc::c_int>() as u32) as usize;
        std::ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast::<libc::c_int>(), uffd_fd);
    }

    // SAFETY: `msg` and `payload` remain valid for the duration of `sendmsg`.
    let sent = unsafe { libc::sendmsg(stream_fd, &msg, 0) };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    if (sent as usize) < payload.len() {
        let mut off = sent as usize;
        while off < payload.len() {
            // SAFETY: `payload[off..]` is a valid readable slice.
            let n = unsafe {
                libc::send(
                    stream_fd,
                    payload[off..].as_ptr().cast::<libc::c_void>(),
                    payload.len() - off,
                    0,
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(err);
            }
            off += n as usize;
        }
    }
    Ok(())
}
