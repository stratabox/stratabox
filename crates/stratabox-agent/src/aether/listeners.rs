//! Transport listeners (`AF_UNIX`, inherited `--listen-fd`, `AF_VSOCK`, TCP, and virtio-serial).

use super::AetherServer;
use crate::vsock::{AsyncFdStream, RawSocketListener, VsockListener, VSOCK_CID_ANY};
use std::io;
use std::os::fd::{FromRawFd, OwnedFd, RawFd};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::net::{TcpListener, UnixListener};

impl AetherServer {
    /// Bind and serve `AF_UNIX` listener at `socket_path` until `Shutdown` or cancellation.
    pub async fn serve_unix_path(self: Arc<Self>, socket_path: PathBuf) -> io::Result<()> {
        if let Some(parent) = socket_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let _ = std::fs::remove_file(&socket_path);
        let listener = UnixListener::bind(&socket_path)?;

        loop {
            tokio::select! {
                _ = self.shutdown_token.cancelled() => break,
                accepted = listener.accept() => {
                    let (stream, _) = accepted?;
                    let srv = Arc::clone(&self);
                    tokio::spawn(async move {
                        let _ = srv.serve_connection(stream).await;
                    });
                }
            }
        }

        self.close_all_sessions().await;
        let _ = std::fs::remove_file(&socket_path);
        Ok(())
    }

    /// Accept connections on a pre-bound inherited listening socket descriptor (`--listen-fd <fd>`).
    ///
    /// `edge` / `stratabox-sandbox` binds the Unix socket on the host filesystem prior to
    /// `pivot_root` and passes the raw descriptor so no control socket path exists inside the
    /// guest filesystem.
    pub async fn serve_inherited_fd(self: Arc<Self>, raw_listen_fd: RawFd) -> io::Result<()> {
        // SAFETY: caller passes an open listening socket descriptor dedicated to this server.
        let listener = unsafe { RawSocketListener::from_raw_fd_checked(raw_listen_fd)? };
        self.serve_raw_listener(listener).await
    }

    /// Serve connections on a [`RawSocketListener`].
    pub async fn serve_raw_listener(
        self: Arc<Self>,
        listener: RawSocketListener,
    ) -> io::Result<()> {
        loop {
            tokio::select! {
                _ = self.shutdown_token.cancelled() => break,
                accepted = listener.accept() => {
                    let stream = accepted?;
                    let srv = Arc::clone(&self);
                    tokio::spawn(async move {
                        let _ = srv.serve_connection(stream).await;
                    });
                }
            }
        }
        self.close_all_sessions().await;
        Ok(())
    }

    /// Bind and serve `AF_VSOCK` at `cid:port` (typically `VMADDR_CID_ANY:port`) for KVM guests.
    pub async fn serve_vsock(self: Arc<Self>, cid: u32, port: u32) -> io::Result<()> {
        let listener = VsockListener::bind(cid, port)?;
        self.serve_vsock_listener(listener).await
    }

    pub async fn serve_vsock_listener(self: Arc<Self>, listener: VsockListener) -> io::Result<()> {
        loop {
            tokio::select! {
                _ = self.shutdown_token.cancelled() => break,
                accepted = listener.accept() => {
                    let stream = accepted?;
                    let srv = Arc::clone(&self);
                    tokio::spawn(async move {
                        let _ = srv.serve_connection(stream).await;
                    });
                }
            }
        }
        self.close_all_sessions().await;
        Ok(())
    }

    /// Bind and serve a TCP listener at `addr`.
    pub async fn serve_tcp(self: Arc<Self>, addr: &str) -> io::Result<()> {
        let listener = TcpListener::bind(addr).await?;
        self.serve_tcp_listener(listener).await
    }

    pub async fn serve_tcp_listener(self: Arc<Self>, listener: TcpListener) -> io::Result<()> {
        loop {
            tokio::select! {
                _ = self.shutdown_token.cancelled() => break,
                accepted = listener.accept() => {
                    let (stream, _) = accepted?;
                    let _ = stream.set_nodelay(true);
                    let srv = Arc::clone(&self);
                    tokio::spawn(async move {
                        let _ = srv.serve_connection(stream).await;
                    });
                }
            }
        }
        self.close_all_sessions().await;
        Ok(())
    }

    /// Serve RPC frames over a character/serial device (such as QEMU `virtio-serial` `/dev/vport0p1`).
    pub async fn serve_serial_device(self: Arc<Self>, dev_path: PathBuf) -> io::Result<()> {
        let c_path = std::ffi::CString::new(dev_path.to_string_lossy().as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in serial dev path"))?;
        // SAFETY: `c_path` is NUL-terminated; opens character device non-blocking with `O_CLOEXEC`.
        let raw = unsafe {
            libc::open(
                c_path.as_ptr(),
                libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC | libc::O_NOCTTY,
            )
        };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw` is a newly opened valid file descriptor.
        let owned = unsafe { OwnedFd::from_raw_fd(raw) };
        let stream = AsyncFdStream::new(owned)?;
        let _ = self.serve_connection(stream).await;
        self.close_all_sessions().await;
        Ok(())
    }
}

/// Bind and serve `AF_VSOCK` on `VMADDR_CID_ANY:<port>`.
pub async fn serve_aether_vsock_any(server: Arc<AetherServer>, port: u32) -> io::Result<()> {
    server.serve_vsock(VSOCK_CID_ANY, port).await
}
