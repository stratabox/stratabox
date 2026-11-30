//! Long-path-safe (`> 100` bytes `SUN_LEN`) `AF_UNIX` bind and connect helpers using
//! `/proc/self/fd/<dir_fd>/<filename>` with `O_DIRECTORY | O_CLOEXEC` directory descriptors.

use std::ffi::CString;
use std::fs;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener as StdUnixListener;
use std::path::{Path, PathBuf};

fn open_parent_dir_fd(sock_path: &Path) -> io::Result<(OwnedFd, PathBuf)> {
    let parent = sock_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "socket path has no parent"))?;
    let file_name = sock_path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "socket path has no name"))?;
    let c_parent = CString::new(parent.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "socket parent contains NUL"))?;
    let raw_fd = unsafe {
        libc::open(
            c_parent.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if raw_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let dir_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let short_path = PathBuf::from(format!(
        "/proc/self/fd/{}/{}",
        dir_fd.as_raw_fd(),
        file_name.to_string_lossy()
    ));
    Ok((dir_fd, short_path))
}

/// Bind a `StdUnixListener` at `sock_path` even when `sock_path` exceeds 100 bytes (`SUN_LEN`),
/// without altering existing parent directory permissions (safe inside `0o755` jailer roots).
pub(crate) fn bind_unix_listener_preserve_parent(sock_path: &Path) -> io::Result<StdUnixListener> {
    if let Some(parent) = sock_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let _ = fs::remove_file(sock_path);

    if sock_path.as_os_str().as_bytes().len() < 100 {
        StdUnixListener::bind(sock_path)
    } else {
        let (_dir_fd, short_path) = open_parent_dir_fd(sock_path)?;
        StdUnixListener::bind(short_path)
    }
}

/// Bind a host-private `AF_UNIX` listener even if `sock_path` exceeds 100 bytes (`SUN_LEN`),
/// hardening parent (`0o700`) and socket (`0o600`) permissions.
pub fn bind_unix_listener_any_path(sock_path: &Path) -> io::Result<StdUnixListener> {
    if let Some(parent) = sock_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    let listener = bind_unix_listener_preserve_parent(sock_path)?;
    let _ = fs::set_permissions(sock_path, fs::Permissions::from_mode(0o600));
    Ok(listener)
}

/// Returns `true` when an `AF_UNIX` `connect(2)` error is transient during daemon/VMM startup
/// or momentary listen-backlog pressure:
/// - `ENOENT` (`NotFound`): server has not called `bind(2)` yet.
/// - `ECONNREFUSED` (`ConnectionRefused`): server called `bind(2)` (creating the socket inode on
///   disk) right before calling `listen(2)` (`other->sk_state != TCP_LISTEN` in `af_unix.c`).
/// - `EAGAIN` / `EWOULDBLOCK` (`WouldBlock`): Linux non-blocking `unix_stream_connect` listen
///   backlog full (`sk_ack_backlog > sk_max_ack_backlog`).
/// - `EINTR` (`Interrupted`), `ECONNRESET`, `ECONNABORTED`, `ETIMEDOUT`.
pub(crate) fn is_transient_uds_connect_error(err: &io::Error) -> bool {
    if matches!(
        err.kind(),
        io::ErrorKind::NotFound
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::WouldBlock
            | io::ErrorKind::Interrupted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::TimedOut
    ) {
        return true;
    }
    matches!(
        err.raw_os_error(),
        Some(
            libc::ENOENT
                | libc::ECONNREFUSED
                | libc::EAGAIN
                | libc::EINTR
                | libc::ECONNRESET
                | libc::ECONNABORTED
                | libc::ETIMEDOUT
        )
    )
}

/// Connect to an `AF_UNIX` socket even if `sock_path` exceeds 100 bytes (`SUN_LEN`).
pub async fn connect_unix_stream_any_path(
    sock_path: &Path,
) -> io::Result<tokio::net::UnixStream> {
    if sock_path.as_os_str().as_bytes().len() < 100 {
        tokio::net::UnixStream::connect(sock_path).await
    } else {
        let (_dir_fd, short_path) = open_parent_dir_fd(sock_path)?;
        tokio::net::UnixStream::connect(short_path).await
    }
}
