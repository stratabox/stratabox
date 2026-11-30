//! Non-blocking `AF_VSOCK` stream registered with Tokio's `epoll` reactor via [`AsyncFd`],
//! guest CID allocation, and host `vhost_vsock` module initialization.

use parking_lot::Mutex;
use std::collections::HashSet;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;
use std::pin::Pin;
use std::process::{Command as StdCommand, Stdio};
use std::sync::OnceLock;
use std::task::{Context, Poll};
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::traits::BoxedAetherStream;
use tokio::io::unix::AsyncFd;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const VSOCK_CID_STRIDE: u32 = 16_384;

#[derive(Default)]
struct GuestCidPool {
    in_use: HashSet<u32>,
    cursor: u32,
}

fn guest_cid_pool() -> &'static Mutex<GuestCidPool> {
    static POOL: OnceLock<Mutex<GuestCidPool>> = OnceLock::new();
    POOL.get_or_init(|| Mutex::new(GuestCidPool::default()))
}

/// RAII lease reserving a unique `/dev/vhost-vsock` guest CID until the VM exits/drops.
#[derive(Debug)]
pub(crate) struct GuestCidLease(u32);

impl GuestCidLease {
    pub(crate) fn cid(&self) -> u32 {
        self.0
    }
}

impl Drop for GuestCidLease {
    fn drop(&mut self) {
        guest_cid_pool().lock().in_use.remove(&self.0);
    }
}

pub(crate) fn allocate_guest_cid() -> ApiResult<GuestCidLease> {
    // Seed by host PID with a 16,384-CID stride so concurrent processes never collide
    // and live VMs on the same Edge never wrap onto an in-use `/dev/vhost-vsock` CID.
    let base = 10_000u32 + (std::process::id() % 100_000) * VSOCK_CID_STRIDE;
    let mut pool = guest_cid_pool().lock();
    for _ in 0..VSOCK_CID_STRIDE {
        let offset = pool.cursor % VSOCK_CID_STRIDE;
        pool.cursor = pool.cursor.wrapping_add(1);
        let candidate = base + offset;
        if pool.in_use.insert(candidate) {
            return Ok(GuestCidLease(candidate));
        }
    }
    Err(ApiError::resource_exhausted(
        "vhost-vsock guest CID pool exhausted (16384 active VMs on node)",
    ))
}

pub(crate) fn reserve_guest_cid(cid: u32) -> GuestCidLease {
    guest_cid_pool().lock().in_use.insert(cid);
    GuestCidLease(cid)
}

/// Ensure host `/dev/vhost-vsock` kernel driver is loaded before starting QEMU.
pub(crate) fn ensure_host_vhost_vsock() {
    static LOADED: OnceLock<()> = OnceLock::new();
    LOADED.get_or_init(|| {
        if !Path::new("/sys/module/vhost_vsock").exists() {
            let _ = StdCommand::new("modprobe")
                .arg("vhost_vsock")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    });
}

/// Non-blocking `AF_VSOCK` stream registered with Tokio's `epoll` reactor via [`AsyncFd`].
pub struct VsockStream {
    inner: AsyncFd<OwnedFd>,
}

impl VsockStream {
    /// Connect asynchronously to an `AF_VSOCK` `(cid, port)` endpoint (`AetherEndpoint::Vsock`).
    pub async fn connect(cid: u32, port: u32) -> io::Result<Self> {
        let fd = unsafe {
            libc::socket(
                libc::AF_VSOCK,
                libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                0,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };

        let mut addr: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
        addr.svm_family = libc::AF_VSOCK as libc::sa_family_t;
        addr.svm_cid = cid;
        addr.svm_port = port;

        let rc = unsafe {
            libc::connect(
                owned.as_raw_fd(),
                &addr as *const libc::sockaddr_vm as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t,
            )
        };

        // SAFETY: `owned` is a freshly created `SOCK_NONBLOCK | SOCK_CLOEXEC` `AF_VSOCK`
        // descriptor exclusively owned by this `AsyncFd` and deregistered before drop.
        let async_fd = unsafe { AsyncFd::register(owned) }?;
        if rc != 0 {
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EINPROGRESS) | Some(libc::EAGAIN) => {
                    let mut guard = async_fd.writable().await?;
                    let mut so_err: libc::c_int = 0;
                    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
                    let grc = unsafe {
                        libc::getsockopt(
                            async_fd.get_ref().as_raw_fd(),
                            libc::SOL_SOCKET,
                            libc::SO_ERROR,
                            &mut so_err as *mut _ as *mut libc::c_void,
                            &mut len,
                        )
                    };
                    guard.retain_ready();
                    if grc != 0 {
                        return Err(io::Error::last_os_error());
                    }
                    if so_err != 0 {
                        return Err(io::Error::from_raw_os_error(so_err));
                    }
                }
                _ => return Err(err),
            }
        }

        Ok(Self { inner: async_fd })
    }
}

impl AsyncRead for VsockStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            let mut guard = match self.inner.poll_read_ready(cx) {
                Poll::Ready(Ok(g)) => g,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            };

            let unfilled = buf.initialize_unfilled();
            let rc = unsafe {
                libc::read(
                    self.inner.get_ref().as_raw_fd(),
                    unfilled.as_mut_ptr() as *mut libc::c_void,
                    unfilled.len(),
                )
            };
            if rc >= 0 {
                buf.advance(rc as usize);
                return Poll::Ready(Ok(()));
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::WouldBlock {
                guard.clear_ready();
                continue;
            }
            return Poll::Ready(Err(err));
        }
    }
}

impl AsyncWrite for VsockStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        loop {
            let mut guard = match self.inner.poll_write_ready(cx) {
                Poll::Ready(Ok(g)) => g,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            };

            let rc = unsafe {
                libc::send(
                    self.inner.get_ref().as_raw_fd(),
                    buf.as_ptr() as *const libc::c_void,
                    buf.len(),
                    libc::MSG_NOSIGNAL,
                )
            };
            if rc >= 0 {
                return Poll::Ready(Ok(rc as usize));
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::WouldBlock {
                guard.clear_ready();
                continue;
            }
            return Poll::Ready(Err(err));
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let rc = unsafe { libc::shutdown(self.inner.get_ref().as_raw_fd(), libc::SHUT_WR) };
        if rc == 0 {
            Poll::Ready(Ok(()))
        } else {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOTCONN) {
                Poll::Ready(Ok(()))
            } else {
                Poll::Ready(Err(err))
            }
        }
    }
}

/// Connect to an `AetherEndpoint::Vsock { cid, port }` returning a boxed stream.
pub async fn connect_vsock_aether(cid: u32, port: u32) -> ApiResult<BoxedAetherStream> {
    let stream = VsockStream::connect(cid, port).await.map_err(|e| {
        ApiError::sandbox_failed(format!(
            "failed connecting to aether AF_VSOCK {cid}:{port}: {e}"
        ))
    })?;
    Ok(Box::new(stream))
}

#[cfg(test)]
mod tests {
    use super::*;
    use stratabox_proto::error::ErrorCode;

    // Serialize tests that exercise the process-global `guest_cid_pool()` so the
    // full-stride exhaustion test never races with concurrent allocation tests.
    fn test_pool_serial_lock() -> &'static Mutex<()> {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(()))
    }

    #[test]
    fn guest_cid_concurrent_allocations_exceed_60_and_are_unique() {
        let _serial = test_pool_serial_lock().lock();

        let mut handles = Vec::new();
        for _ in 0..4 {
            handles.push(std::thread::spawn(|| {
                let mut local = Vec::with_capacity(64);
                for _ in 0..64 {
                    local.push(allocate_guest_cid().expect("allocate guest CID"));
                }
                local
            }));
        }

        let mut leases = Vec::with_capacity(256);
        for h in handles {
            leases.extend(h.join().expect("join CID allocator worker"));
        }
        assert_eq!(leases.len(), 256);

        let cids: HashSet<u32> = leases.iter().map(GuestCidLease::cid).collect();
        assert_eq!(
            cids.len(),
            256,
            "all 256 concurrent CID allocations must be unique (regression guard against 60-CID wrap-around)"
        );
        for &cid in &cids {
            assert!(
                cid >= 10_000 && cid != u32::MAX,
                "allocated CID {cid} must avoid reserved kernel vsock CIDs"
            );
        }

        let released_cid = leases.pop().unwrap().cid();
        assert!(
            !guest_cid_pool().lock().in_use.contains(&released_cid),
            "dropping a GuestCidLease must immediately remove its CID from in_use"
        );

        drop(leases);
        assert!(
            guest_cid_pool().lock().in_use.is_empty(),
            "dropping all GuestCidLeases must leave the pool empty"
        );
    }

    #[test]
    fn guest_cid_lease_drop_releases_cid_for_reuse_and_exhaustion_is_reported() {
        let _serial = test_pool_serial_lock().lock();

        let mut leases = Vec::with_capacity(VSOCK_CID_STRIDE as usize);
        let mut seen = HashSet::with_capacity(VSOCK_CID_STRIDE as usize);
        for _ in 0..VSOCK_CID_STRIDE {
            let lease = allocate_guest_cid().expect("pool should hold full 16,384-CID stride");
            assert!(
                seen.insert(lease.cid()),
                "duplicate CID {} before stride exhaustion",
                lease.cid()
            );
            leases.push(lease);
        }
        assert_eq!(seen.len(), VSOCK_CID_STRIDE as usize);

        let exhausted = allocate_guest_cid().expect_err("16,385th concurrent CID must fail");
        assert_eq!(exhausted.code, ErrorCode::ResourceExhausted);

        let dropped_lease = leases.swap_remove(77);
        let released_cid = dropped_lease.cid();
        drop(dropped_lease);

        let reused = allocate_guest_cid().expect("dropped CID must be cleanly reusable");
        assert_eq!(
            reused.cid(),
            released_cid,
            "re-allocation from a full pool must reclaim the exact dropped CID"
        );

        let exhausted_again =
            allocate_guest_cid().expect_err("pool must be exhausted again after reclaiming CID");
        assert_eq!(exhausted_again.code, ErrorCode::ResourceExhausted);

        drop(reused);
        drop(leases);
        assert!(guest_cid_pool().lock().in_use.is_empty());
    }
}
