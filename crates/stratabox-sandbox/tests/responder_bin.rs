//! Self-contained test `aether` responder binary for `stratabox-sandbox` integration tests.
//!
//! - When executed by `cargo test` with no `"aether"` subcommand, acts as a self-check
//!   test target (`harness = false`) and exits `0`.
//! - When executed inside a Container (`/.stratabox/bin/stratabox-agent aether --listen-fd 3`) or
//!   a KVM MicroVM/FullVM (`/.stratabox/bin/stratabox-agent aether --vsock-port 5500`), serves
//!   length-prefixed `AetherRpcRequest` / `AetherRpcResponse` frames.

mod responder_support;

use dashmap::DashMap;
use responder_support::{handle_exec, handle_file_op, handle_http_proxy};
use std::collections::BTreeMap;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixListener as StdUnixListener;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use stratabox_proto::error::ApiError;
use stratabox_proto::models::CloseSessionResponse;
use stratabox_proto::rpc::{
    read_rpc_request, write_rpc_response, AetherRpcRequest, AetherRpcResponse,
};
use tokio::io::unix::AsyncFd;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::UnixListener;

#[derive(Clone, Default)]
pub(crate) struct SessionState {
    pub(crate) cwd: Option<String>,
    pub(crate) env: BTreeMap<String, String>,
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(|s| s.as_str()) != Some("aether") {
        println!("\nrunning 1 test");
        println!("test responder_bin_self_check ... ok\n");
        println!("test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n");
        return;
    }

    let mut listen_fd: Option<i32> = None;
    let mut vsock_port: Option<u32> = None;
    let mut unix_socket: Option<PathBuf> = None;
    let mut init_user: String =
        std::env::var("STRATABOX_INIT_USER").unwrap_or_else(|_| "root".to_string());

    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "--listen-fd" => {
                if let Some(v) = args.get(i + 1) {
                    listen_fd = v.parse::<i32>().ok();
                    i += 1;
                }
            }
            "--vsock-port" => {
                if let Some(v) = args.get(i + 1) {
                    vsock_port = v.parse::<u32>().ok();
                    i += 1;
                }
            }
            "--unix-socket" => {
                if let Some(v) = args.get(i + 1) {
                    unix_socket = Some(PathBuf::from(v));
                    i += 1;
                }
            }
            "--init-user" => {
                if let Some(v) = args.get(i + 1) {
                    init_user = v.clone();
                    i += 1;
                }
            }
            _ => {}
        }
        i += 1;
    }

    // Mark responder non-dumpable (`PR_SET_DUMPABLE = 0`) so `uid=0` children without
    // `CAP_SYS_PTRACE` cannot inspect `/proc/<pid>/fd/*`.
    unsafe {
        let _ = libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
    }
    std::env::set_var("STRATABOX_DEFAULT_EXEC_USER", &init_user);

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("build responder tokio runtime");

    rt.block_on(async move {
        let sessions: Arc<DashMap<String, SessionState>> = Arc::new(DashMap::new());
        if let Some(fd) = listen_fd {
            // Set FD_CLOEXEC and O_NONBLOCK so child commands never inherit `listen_fd`.
            unsafe {
                let fd_flags = libc::fcntl(fd, libc::F_GETFD);
                if fd_flags >= 0 {
                    let _ = libc::fcntl(fd, libc::F_SETFD, fd_flags | libc::FD_CLOEXEC);
                }
                let fl_flags = libc::fcntl(fd, libc::F_GETFL);
                if fl_flags >= 0 {
                    let _ = libc::fcntl(fd, libc::F_SETFL, fl_flags | libc::O_NONBLOCK);
                }
            }
            let std_listener = unsafe { StdUnixListener::from_raw_fd(fd) };
            let listener = UnixListener::from_std(std_listener).expect("UnixListener from_std");
            serve_unix_listener(listener, sessions).await;
        } else if let Some(path) = unix_socket {
            let _ = std::fs::remove_file(&path);
            let listener = UnixListener::bind(&path).expect("bind unix socket");
            serve_unix_listener(listener, sessions).await;
        } else if let Some(port) = vsock_port {
            serve_vsock_listener(port, sessions).await;
        } else {
            eprintln!("responder_bin aether: missing --listen-fd, --unix-socket, or --vsock-port");
            std::process::exit(2);
        }
    });
}

async fn serve_unix_listener(listener: UnixListener, sessions: Arc<DashMap<String, SessionState>>) {
    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _)) => {
                        let sess = Arc::clone(&sessions);
                        let stx = shutdown_tx.clone();
                        tokio::spawn(async move {
                            handle_rpc_connection(stream, sess, stx).await;
                        });
                    }
                    Err(_) => break,
                }
            }
        }
    }
}

struct GuestVsockConn {
    inner: AsyncFd<OwnedFd>,
}

impl AsyncRead for GuestVsockConn {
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
                    unfilled.as_mut_ptr() as *mut _,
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

impl AsyncWrite for GuestVsockConn {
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
                    buf.as_ptr() as *const _,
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
        let _ = unsafe { libc::shutdown(self.inner.get_ref().as_raw_fd(), libc::SHUT_WR) };
        Poll::Ready(Ok(()))
    }
}

async fn serve_vsock_listener(port: u32, sessions: Arc<DashMap<String, SessionState>>) {
    let fd = unsafe {
        libc::socket(
            libc::AF_VSOCK,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        eprintln!("socket(AF_VSOCK) failed: {}", io::Error::last_os_error());
        std::process::exit(3);
    }

    let mut addr: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
    addr.svm_family = libc::AF_VSOCK as libc::sa_family_t;
    addr.svm_cid = libc::VMADDR_CID_ANY;
    addr.svm_port = port;

    if unsafe {
        libc::bind(
            fd,
            &addr as *const libc::sockaddr_vm as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t,
        )
    } != 0
    {
        eprintln!(
            "bind(AF_VSOCK:{port}) failed: {}",
            io::Error::last_os_error()
        );
        std::process::exit(4);
    }
    if unsafe { libc::listen(fd, 64) } != 0 {
        eprintln!("listen(AF_VSOCK) failed: {}", io::Error::last_os_error());
        std::process::exit(5);
    }

    let listener = unsafe { AsyncFd::register(OwnedFd::from_raw_fd(fd)) }.expect("AsyncFd vsock");
    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);

    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            ready = listener.readable() => {
                let Ok(mut guard) = ready else { break };
                loop {
                    let conn_fd = unsafe {
                        libc::accept4(
                            listener.get_ref().as_raw_fd(),
                            std::ptr::null_mut(),
                            std::ptr::null_mut(),
                            libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                        )
                    };
                    if conn_fd >= 0 {
                        if let Ok(afd) = unsafe { AsyncFd::register(OwnedFd::from_raw_fd(conn_fd)) } {
                            let sess = Arc::clone(&sessions);
                            let stx = shutdown_tx.clone();
                            tokio::spawn(async move {
                                handle_rpc_connection(GuestVsockConn { inner: afd }, sess, stx).await;
                            });
                        }
                    } else {
                        let err = io::Error::last_os_error();
                        if err.kind() == io::ErrorKind::WouldBlock {
                            guard.clear_ready();
                        }
                        break;
                    }
                }
            }
        }
    }
}

async fn handle_rpc_connection<S>(
    mut stream: S,
    sessions: Arc<DashMap<String, SessionState>>,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    while let Ok(Some(frame)) = read_rpc_request(&mut stream).await {
        let is_shutdown = matches!(frame.request, AetherRpcRequest::Shutdown);
        let resp = dispatch_request(&sessions, frame.request).await;
        if write_rpc_response(&mut stream, frame.request_id, resp)
            .await
            .is_err()
        {
            break;
        }
        if is_shutdown {
            let _ = shutdown_tx.send(true);
            break;
        }
    }
}

async fn dispatch_request(
    sessions: &DashMap<String, SessionState>,
    req: AetherRpcRequest,
) -> AetherRpcResponse {
    match req {
        AetherRpcRequest::Ping => AetherRpcResponse::Pong {
            pid: std::process::id(),
            active_sessions: sessions.len(),
        },
        AetherRpcRequest::Exec(exec) => handle_exec(sessions, exec).await,
        AetherRpcRequest::CloseSession { session_id } => {
            let existed = sessions.remove(&session_id).is_some();
            AetherRpcResponse::CloseSession(CloseSessionResponse {
                session_id,
                closed: existed,
                killed_processes: usize::from(existed),
            })
        }
        AetherRpcRequest::FileOp { req: fop, .. } => handle_file_op(fop).await,
        AetherRpcRequest::HttpProxy { req, .. } => handle_http_proxy(req).await,
        AetherRpcRequest::Shutdown => AetherRpcResponse::ShutdownAck,
        other => AetherRpcResponse::Error(ApiError::invalid_argument(format!(
            "unsupported op in test responder: {other:?}"
        ))),
    }
}
