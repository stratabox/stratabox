//! Async `AF_VSOCK` and inherited `--listen-fd` socket wrappers over Tokio `AsyncFd`.
//!
//! Registers non-blocking descriptors (`AF_VSOCK`, pre-bound `AF_UNIX` passed across `pivot_root`,
//! or virtio-serial character devices) with Tokio's `epoll` reactor while maintaining RAII
//! ownership via `OwnedFd`.

use crate::reaper::{set_cloexec, set_nonblocking};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::unix::AsyncFd;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Wildcard vsock CID (`VMADDR_CID_ANY` = `~0U`), allowing a guest `aether` daemon to accept
/// connections regardless of the guest CID assigned by the host hypervisor.
pub const VSOCK_CID_ANY: u32 = libc::VMADDR_CID_ANY;

/// Loopback vsock CID (`VMADDR_CID_LOCAL` = `1`) for host-local vsock testing when `vsock_loopback` is loaded.
pub const VSOCK_CID_LOCAL: u32 = 1;

/// Host vsock CID (`VMADDR_CID_HOST` = `2`).
pub const VSOCK_CID_HOST: u32 = 2;

/// Async byte stream backed by any non-blocking Unix file descriptor (`AF_VSOCK`, `AF_UNIX`,
/// `AF_INET`, or character device such as `/dev/virtio-ports/*`).
pub struct AsyncFdStream {
    inner: AsyncFd<OwnedFd>,
}

impl AsyncFdStream {
    pub fn new(fd: OwnedFd) -> io::Result<Self> {
        set_cloexec(fd.as_raw_fd())?;
        set_nonblocking(fd.as_raw_fd())?;
        // SAFETY: `fd` is an `OwnedFd`, guaranteeing exclusive lifetime ownership until `AsyncFd` drops.
        let inner = unsafe { AsyncFd::register(fd)? };
        Ok(Self { inner })
    }

    pub fn as_raw_fd(&self) -> RawFd {
        self.inner.get_ref().as_raw_fd()
    }
}

impl AsyncRead for AsyncFdStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            let mut guard = futures::ready!(self.inner.poll_read_ready(cx))?;
            let unfilled = buf.initialize_unfilled();
            match guard.try_io(|inner| {
                let fd = inner.get_ref().as_raw_fd();
                // Try `recv(..., 0)` first for sockets (entering `sock_recvmsg` rather than
                // `vfs_read` so AppArmor `deny /**/aether.sock` file rules never reject I/O on
                // pre-`pivot_root` inherited listening sockets); fall back to `read` for char devices/pipes.
                // SAFETY: `unfilled` is a valid mutable byte slice for `recv`/`read`.
                let mut n = unsafe {
                    libc::recv(fd, unfilled.as_mut_ptr().cast(), unfilled.len(), 0)
                };
                if n < 0 {
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() == Some(libc::ENOTSOCK) {
                        n = unsafe {
                            libc::read(fd, unfilled.as_mut_ptr().cast(), unfilled.len())
                        };
                    }
                }
                if n < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        return Err(io::Error::from(io::ErrorKind::WouldBlock));
                    }
                    Err(err)
                } else {
                    Ok(n as usize)
                }
            }) {
                Ok(Ok(n)) => {
                    buf.advance(n);
                    return Poll::Ready(Ok(()));
                }
                Ok(Err(e)) => return Poll::Ready(Err(e)),
                Err(_would_block) => continue,
            }
        }
    }
}

impl AsyncWrite for AsyncFdStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        loop {
            let mut guard = futures::ready!(self.inner.poll_write_ready(cx))?;
            match guard.try_io(|inner| {
                let fd = inner.get_ref().as_raw_fd();
                // Try `send(..., MSG_NOSIGNAL)` first for sockets; fall back to `write` for char devices/pipes.
                // SAFETY: `buf` is a valid shared slice of `buf.len()` bytes.
                let mut n = unsafe {
                    libc::send(fd, buf.as_ptr().cast(), buf.len(), libc::MSG_NOSIGNAL)
                };
                if n < 0 {
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() == Some(libc::ENOTSOCK) {
                        n = unsafe { libc::write(fd, buf.as_ptr().cast(), buf.len()) };
                    }
                }
                if n < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        return Err(io::Error::from(io::ErrorKind::WouldBlock));
                    }
                    Err(err)
                } else {
                    Ok(n as usize)
                }
            }) {
                Ok(result) => return Poll::Ready(result),
                Err(_would_block) => continue,
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let fd = self.inner.get_ref().as_raw_fd();
        // SAFETY: `shutdown` is safe on any descriptor; ignore ENOTSOCK/ENOTCONN on char devices or closed peers.
        let rc = unsafe { libc::shutdown(fd, libc::SHUT_WR) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if !matches!(
                err.raw_os_error(),
                Some(libc::ENOTSOCK | libc::ENOTCONN | libc::EINVAL)
            ) {
                return Poll::Ready(Err(err));
            }
        }
        Poll::Ready(Ok(()))
    }
}

/// Protocol-agnostic `SOCK_STREAM` listener wrapping an already-bound FD (`--listen-fd <fd>`
/// or `AF_VSOCK`). Immediately sets `FD_CLOEXEC` + `O_NONBLOCK` so zero child processes inherit it.
pub struct RawSocketListener {
    inner: AsyncFd<OwnedFd>,
}

impl RawSocketListener {
    /// Adopt ownership of an inherited raw listening socket descriptor.
    ///
    /// # Safety
    /// `raw_fd` must be an open socket descriptor not owned by any other Rust wrapper.
    pub unsafe fn from_raw_fd_checked(raw_fd: RawFd) -> io::Result<Self> {
        if libc::fcntl(raw_fd, libc::F_GETFD) < 0 {
            return Err(io::Error::last_os_error());
        }
        let owned = OwnedFd::from_raw_fd(raw_fd);
        Self::from_owned_fd(owned)
    }

    pub fn from_owned_fd(fd: OwnedFd) -> io::Result<Self> {
        let raw = fd.as_raw_fd();
        set_cloexec(raw)?;
        set_nonblocking(raw)?;

        // Ensure socket is in listening state (`SO_ACCEPTCONN`), calling `listen` if only `bind` was run.
        let mut accepting: libc::c_int = 0;
        let mut optlen = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: querying integer socket option `SO_ACCEPTCONN`.
        let rc = unsafe {
            libc::getsockopt(
                raw,
                libc::SOL_SOCKET,
                libc::SO_ACCEPTCONN,
                (&mut accepting as *mut libc::c_int).cast(),
                &mut optlen,
            )
        };
        if rc == 0 && accepting == 0 {
            // SAFETY: putting bound stream socket into passive listening mode.
            if unsafe { libc::listen(raw, 256) } < 0 {
                return Err(io::Error::last_os_error());
            }
        }

        // SAFETY: `fd` is an `OwnedFd` owned exclusively by `AsyncFd`.
        let inner = unsafe { AsyncFd::register(fd)? };
        Ok(Self { inner })
    }

    pub fn as_raw_fd(&self) -> RawFd {
        self.inner.get_ref().as_raw_fd()
    }

    pub async fn accept(&self) -> io::Result<AsyncFdStream> {
        loop {
            let mut guard = self.inner.readable().await?;
            match guard.try_io(|inner| {
                // SAFETY: `accept4` atomically accepts with `SOCK_NONBLOCK | SOCK_CLOEXEC`.
                let client_raw = unsafe {
                    libc::accept4(
                        inner.get_ref().as_raw_fd(),
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                    )
                };
                if client_raw < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        return Err(io::Error::from(io::ErrorKind::WouldBlock));
                    }
                    Err(err)
                } else {
                    Ok(unsafe { OwnedFd::from_raw_fd(client_raw) })
                }
            }) {
                Ok(res) => return AsyncFdStream::new(res?),
                Err(_would_block) => continue,
            }
        }
    }
}

/// Native Linux `AF_VSOCK` stream listener for KVM `MicroVm` and `FullVm` guests.
pub struct VsockListener {
    listener: RawSocketListener,
}

impl VsockListener {
    /// Bind `AF_VSOCK` at `cid:port` (typically `VSOCK_CID_ANY:port` inside a VM guest).
    pub fn bind(cid: u32, port: u32) -> io::Result<Self> {
        // SAFETY: creating a non-blocking `AF_VSOCK` stream socket with `SOCK_CLOEXEC`.
        let raw = unsafe {
            libc::socket(
                libc::AF_VSOCK,
                libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                0,
            )
        };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        let owned = unsafe { OwnedFd::from_raw_fd(raw) };

        // SAFETY: `sockaddr_vm` is plain-old-data; zeroing initializes reserved padding bytes.
        let mut addr: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
        addr.svm_family = libc::AF_VSOCK as libc::sa_family_t;
        addr.svm_cid = cid;
        addr.svm_port = port;

        let addr_len = std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t;
        // SAFETY: `addr` points to a valid `sockaddr_vm`.
        if unsafe { libc::bind(owned.as_raw_fd(), (&addr as *const libc::sockaddr_vm).cast(), addr_len) } < 0 {
            return Err(io::Error::last_os_error());
        }
        if unsafe { libc::listen(owned.as_raw_fd(), 256) } < 0 {
            return Err(io::Error::last_os_error());
        }

        Ok(Self {
            listener: RawSocketListener::from_owned_fd(owned)?,
        })
    }

    /// Return the bound `(cid, port)` (useful when binding ephemeral port `u32::MAX`).
    pub fn local_addr(&self) -> io::Result<(u32, u32)> {
        let mut addr: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t;
        // SAFETY: `getsockname` writes into `addr`.
        let rc = unsafe {
            libc::getsockname(
                self.listener.as_raw_fd(),
                (&mut addr as *mut libc::sockaddr_vm).cast(),
                &mut len,
            )
        };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok((addr.svm_cid, addr.svm_port))
        }
    }

    pub async fn accept(&self) -> io::Result<AsyncFdStream> {
        self.listener.accept().await
    }
}

/// Connect asynchronously to an `AF_VSOCK` `(cid, port)` endpoint.
pub async fn connect_vsock(cid: u32, port: u32) -> io::Result<AsyncFdStream> {
    let raw = unsafe {
        libc::socket(
            libc::AF_VSOCK,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    let owned = unsafe { OwnedFd::from_raw_fd(raw) };

    let mut addr: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
    addr.svm_family = libc::AF_VSOCK as libc::sa_family_t;
    addr.svm_cid = cid;
    addr.svm_port = port;

    let addr_len = std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t;
    let rc = unsafe {
        libc::connect(
            owned.as_raw_fd(),
            (&addr as *const libc::sockaddr_vm).cast(),
            addr_len,
        )
    };
    let stream = AsyncFdStream::new(owned)?;
    if rc < 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EINPROGRESS)
            && err.kind() != io::ErrorKind::WouldBlock
        {
            return Err(err);
        }
        let mut guard = stream.inner.writable().await?;
        let mut so_err: libc::c_int = 0;
        let mut optlen = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        let grc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                (&mut so_err as *mut libc::c_int).cast(),
                &mut optlen,
            )
        };
        guard.retain_ready();
        if grc < 0 {
            return Err(io::Error::last_os_error());
        }
        if so_err != 0 {
            return Err(io::Error::from_raw_os_error(so_err));
        }
    }
    Ok(stream)
}
