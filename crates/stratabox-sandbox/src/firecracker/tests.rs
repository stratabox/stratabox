use super::*;
use crate::common::owner_lock::{DirOwnerLock, OWNER_LOCK_FILE, OWNER_LOCK_TMP_FILE};
use crate::vm::DEFAULT_GUEST_VSOCK_PORT;
use std::fs::{self, File};
use std::io;
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::io::AsyncReadExt;
use tokio::net::UnixListener;

#[test]
fn fc_workdir_owner_lock_publishes_atomically_sets_cloexec_and_releases_on_drop() {
    let tmp = TempDir::new().unwrap();
    let sock_dir = tmp.path().join("stratabox-fc-testlock");
    fs::create_dir_all(&sock_dir).unwrap();

    let lock =
        DirOwnerLock::acquire_in(&sock_dir, "Firecracker workdir").expect("acquire workdir lock");
    let final_path = sock_dir.join(OWNER_LOCK_FILE);
    let tmp_path = sock_dir.join(OWNER_LOCK_TMP_FILE);
    assert!(final_path.is_file());
    assert!(!tmp_path.exists());

    let fd_flags = unsafe { libc::fcntl(lock.raw_fd(), libc::F_GETFD) };
    assert_ne!(fd_flags, -1);
    assert_ne!(fd_flags & libc::FD_CLOEXEC, 0, "FD_CLOEXEC must be set");

    let probe = File::open(&final_path).unwrap();
    let rc = unsafe { libc::flock(probe.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    assert_eq!(rc, -1);
    let errno = io::Error::last_os_error().raw_os_error();
    assert!(errno == Some(libc::EWOULDBLOCK) || errno == Some(libc::EAGAIN));

    drop(lock);
    let rc_after = unsafe { libc::flock(probe.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    assert_eq!(rc_after, 0);
    unsafe {
        let _ = libc::flock(probe.as_raw_fd(), libc::LOCK_UN);
    }
}

#[tokio::test]
async fn connect_firecracker_vsock_uds_times_out_when_server_never_replies_ok() {
    let tmp = TempDir::new().unwrap();
    let sock_path = tmp.path().join("stalled-vsock.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();

    let server = tokio::spawn(async move {
        let (mut conn, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 64];
        let _ = conn.read(&mut buf).await;
        tokio::time::sleep(Duration::from_secs(30)).await;
    });

    let started = Instant::now();
    let err = connect_firecracker_vsock_uds_with_timeout(
        &sock_path,
        DEFAULT_GUEST_VSOCK_PORT,
        Duration::from_millis(120),
    )
    .await
    .expect_err("stalled vsock CONNECT handshake must time out");

    let elapsed = started.elapsed();
    assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    assert!(
        elapsed < Duration::from_secs(2),
        "expected prompt timeout near 120ms, took {elapsed:?}"
    );
    server.abort();
}

fn bind_unix_socket_without_listen(sock_path: &std::path::Path) -> std::os::fd::OwnedFd {
    use std::os::fd::FromRawFd;
    use std::os::unix::ffi::OsStrExt;

    let raw_fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    assert!(
        raw_fd >= 0,
        "libc::socket(AF_UNIX) failed: {}",
        io::Error::last_os_error()
    );
    let fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(raw_fd) };

    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let bytes = sock_path.as_os_str().as_bytes();
    assert!(
        bytes.len() < addr.sun_path.len(),
        "test socket path too long ({}): {}",
        bytes.len(),
        sock_path.display()
    );
    unsafe {
        std::ptr::copy_nonoverlapping(
            bytes.as_ptr().cast::<libc::c_char>(),
            addr.sun_path.as_mut_ptr(),
            bytes.len(),
        );
    }
    let addr_len =
        (std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1) as libc::socklen_t;
    let rc = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            (&addr as *const libc::sockaddr_un).cast::<libc::sockaddr>(),
            addr_len,
        )
    };
    assert_eq!(
        rc,
        0,
        "libc::bind({}) failed: {}",
        sock_path.display(),
        io::Error::last_os_error()
    );
    fd
}

#[tokio::test]
async fn fc_api_request_survives_bind_without_listen_econnrefused_with_zero_empty_probes() {
    use std::io::{Read, Write};
    use std::os::unix::net::{UnixListener as StdUnixListener, UnixStream as StdUnixStream};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    let tmp = TempDir::new().unwrap();
    let api_sock = tmp.path().join("api.sock");

    // Bind api.sock without calling listen() yet to reproduce Firecracker's bind()-before-listen()
    // TOCTOU window where api_sock.exists() is already true while connect() returns ECONNREFUSED.
    let bound_fd = bind_unix_socket_without_listen(&api_sock);
    assert!(
        api_sock.exists(),
        "api.sock inode must exist immediately after bind()"
    );

    let sync_err = StdUnixStream::connect(&api_sock)
        .expect_err("connect() before listen() must fail with ECONNREFUSED");
    assert_eq!(sync_err.kind(), io::ErrorKind::ConnectionRefused);
    assert_eq!(sync_err.raw_os_error(), Some(libc::ECONNREFUSED));

    let accept_count = Arc::new(AtomicUsize::new(0));
    let accept_count_srv = Arc::clone(&accept_count);

    let server_thread = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(90));
        let rc = unsafe { libc::listen(bound_fd.as_raw_fd(), 16) };
        assert_eq!(rc, 0, "libc::listen failed: {}", io::Error::last_os_error());

        let listener = StdUnixListener::from(bound_fd);
        let (mut stream, _) = listener.accept().expect("accept Firecracker API client");
        accept_count_srv.fetch_add(1, Ordering::SeqCst);

        let mut hdr = Vec::new();
        let mut b = [0u8; 1];
        while !hdr.ends_with(b"\r\n\r\n") {
            let n = stream.read(&mut b).expect("read HTTP request header");
            assert!(
                n > 0,
                "first accepted connection closed empty; micro_http must receive zero empty probe connections"
            );
            hdr.push(b[0]);
        }
        let hdr_str = String::from_utf8_lossy(&hdr);
        assert!(
            hdr_str.starts_with("PUT /snapshot/load HTTP/1.1\r\n"),
            "unexpected HTTP request line: {hdr_str}"
        );

        let content_len = hdr_str
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("content-length")
                    .then(|| v.trim().parse::<usize>().ok())
                    .flatten()
            })
            .unwrap_or(0);
        let mut body = vec![0u8; content_len];
        if content_len > 0 {
            stream
                .read_exact(&mut body)
                .expect("read HTTP request body");
        }
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["resume_vm"], true);

        stream
            .write_all(b"HTTP/1.1 204 No Content\r\nServer: Firecracker API\r\nConnection: keep-alive\r\n\r\n")
            .expect("write 204 response");
        stream.flush().unwrap();
    });

    let started = Instant::now();
    let (status, resp_body) = super::api::fc_api_request(
        &api_sock,
        "PUT",
        "/snapshot/load",
        &serde_json::json!({ "resume_vm": true }),
    )
    .await
    .expect("fc_api_request must survive bind()-before-listen() ECONNREFUSED window");
    let elapsed = started.elapsed();

    assert_eq!(status, 204);
    assert!(resp_body.is_empty());
    assert_eq!(
        accept_count.load(Ordering::SeqCst),
        1,
        "micro_http must see exactly 1 accepted connection (zero empty probes)"
    );
    assert!(
        elapsed >= Duration::from_millis(80) && elapsed < Duration::from_secs(2),
        "expected recovery shortly after 90ms listen(), took {elapsed:?}"
    );
    server_thread
        .join()
        .expect("join mock Firecracker HTTP server");
}

#[tokio::test]
async fn fc_api_request_with_child_fails_fast_when_firecracker_exits_early() {
    use std::process::Stdio;
    use stratabox_proto::error::ErrorCode;

    let tmp = TempDir::new().unwrap();
    let api_sock = tmp.path().join("api.sock");
    let _bound_fd = bind_unix_socket_without_listen(&api_sock);

    let mut dying_fc = tokio::process::Command::new("/bin/sh")
        .args(["-c", "sleep 0.02; exit 9"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn short-lived Firecracker stub");

    let started = Instant::now();
    let err = super::api::fc_api_request_with_child(
        Some(&mut dying_fc),
        &api_sock,
        Duration::from_secs(5),
        "PUT",
        "/snapshot/load",
        &serde_json::json!({}),
    )
    .await
    .expect_err("early Firecracker exit must abort API connect immediately");
    let elapsed = started.elapsed();

    assert_eq!(err.code, ErrorCode::SandboxFailed);
    assert!(
        elapsed < Duration::from_millis(300),
        "early Firecracker exit must fail in < 300ms (not wait full 5s), took {elapsed:?}"
    );
    assert!(err.message.contains("Firecracker exited early"));
}
