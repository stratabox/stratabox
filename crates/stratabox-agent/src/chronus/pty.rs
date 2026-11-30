//! Full-duplex Linux PTY (`openpty` + `setsid` + `TIOCSCTTY` + `TIOCSWINSZ`) and non-TTY
//! pipe streaming over dedicated `Aether` connections.

mod pipe_session;
mod sessions;

use super::shell::{resolve_user, ResolvedUser};
use crate::reaper::{
    kill_pgid_and_descendants, mark_high_fds_cloexec_except, set_cloexec, set_nonblocking,
    ChildTracker,
};
use parking_lot::Mutex;
use pipe_session::serve_pipe_session;
use sessions::serve_real_tty_session;
use std::collections::{BTreeMap, HashSet};
use std::io;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use stratabox_proto::rpc::write_rpc_response;
use stratabox_proto::{AetherRpcResponse, ApiError, ApiResult, PtySessionStartRequest};
use tokio::io::unix::AsyncFd;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::sync::CancellationToken;

const PTY_READ_BUF_BYTES: usize = 16 * 1024;
const POST_EXIT_DRAIN_TIMEOUT: Duration = Duration::from_millis(200);

/// Async wrapper around an `OwnedFd` PTY master descriptor supporting concurrent non-blocking
/// reads (`EIO` -> clean EOF), writes, `TIOCSWINSZ` window resizes, and `TIOCGPGRP` queries.
struct PtyMaster {
    inner: AsyncFd<OwnedFd>,
}

impl PtyMaster {
    fn new(fd: OwnedFd) -> io::Result<Arc<Self>> {
        set_cloexec(fd.as_raw_fd())?;
        set_nonblocking(fd.as_raw_fd())?;
        // SAFETY: `fd` is an `OwnedFd`, guaranteeing exclusive ownership until `AsyncFd` drops.
        let inner = unsafe { AsyncFd::register(fd)? };
        Ok(Arc::new(Self { inner }))
    }

    fn as_raw_fd(&self) -> RawFd {
        self.inner.get_ref().as_raw_fd()
    }

    async fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            let mut guard = self.inner.readable().await?;
            match guard.try_io(|inner| {
                let fd = inner.get_ref().as_raw_fd();
                // SAFETY: `buf` is a valid mutable slice and `fd` is owned by `AsyncFd<OwnedFd>`.
                let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
                if n < 0 {
                    let err = io::Error::last_os_error();
                    // On Linux, closing all slave PTY descriptors surfaces as `EIO` on master `read`.
                    if err.raw_os_error() == Some(libc::EIO) {
                        return Ok(0);
                    }
                    if err.kind() == io::ErrorKind::Interrupted {
                        return Err(io::Error::from(io::ErrorKind::WouldBlock));
                    }
                    Err(err)
                } else {
                    Ok(n as usize)
                }
            }) {
                Ok(res) => return res,
                Err(_would_block) => continue,
            }
        }
    }

    async fn write_all(&self, mut data: &[u8]) -> io::Result<()> {
        while !data.is_empty() {
            let mut guard = self.inner.writable().await?;
            match guard.try_io(|inner| {
                let fd = inner.get_ref().as_raw_fd();
                // SAFETY: `data` is a valid shared byte slice and `fd` is owned by `AsyncFd<OwnedFd>`.
                let n = unsafe { libc::write(fd, data.as_ptr().cast(), data.len()) };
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
                Ok(Ok(0)) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write(pty_master) returned 0",
                    ));
                }
                Ok(Ok(n)) => data = &data[n..],
                Ok(Err(e)) => return Err(e),
                Err(_would_block) => continue,
            }
        }
        Ok(())
    }

    fn resize(&self, cols: u16, rows: u16) -> io::Result<()> {
        let ws = libc::winsize {
            ws_row: rows.max(1),
            ws_col: cols.max(1),
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: `TIOCSWINSZ` reads a valid stack `libc::winsize` and automatically delivers
        // `SIGWINCH` to the PTY's foreground process group when dimensions change.
        let rc = unsafe {
            libc::ioctl(
                self.as_raw_fd(),
                libc::TIOCSWINSZ as _,
                &ws as *const libc::winsize,
            )
        };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    fn foreground_pgid(&self) -> Option<i32> {
        let mut pgrp: libc::pid_t = 0;
        // SAFETY: `TIOCGPGRP` writes a `pid_t` into `pgrp`.
        let rc = unsafe {
            libc::ioctl(
                self.as_raw_fd(),
                libc::TIOCGPGRP as _,
                &mut pgrp as *mut libc::pid_t,
            )
        };
        if rc == 0 && pgrp > 1 {
            Some(pgrp)
        } else {
            None
        }
    }
}

/// RAII guard ensuring the PTY session's process group is removed from `active_pgids` and
/// killed if the session task is cancelled or dropped before clean exit.
struct PtyProcessGroupGuard {
    pgid: i32,
    active_pgids: Arc<Mutex<HashSet<i32>>>,
    kill_on_drop: bool,
}

impl PtyProcessGroupGuard {
    fn new(pgid: i32, active_pgids: Arc<Mutex<HashSet<i32>>>) -> Self {
        active_pgids.lock().insert(pgid);
        Self {
            pgid,
            active_pgids,
            kill_on_drop: true,
        }
    }

    fn finish_clean(&mut self) {
        self.kill_on_drop = false;
        if unsafe { libc::kill(-self.pgid, 0) } != 0 {
            self.active_pgids.lock().remove(&self.pgid);
        }
    }
}

impl Drop for PtyProcessGroupGuard {
    fn drop(&mut self) {
        if self.kill_on_drop {
            kill_pgid_and_descendants(self.pgid);
        }
        self.active_pgids.lock().remove(&self.pgid);
    }
}

fn prepare_pty_env_and_cwd(
    req: &PtySessionStartRequest,
    default_cwd: Option<&Path>,
    default_user: Option<&str>,
) -> ApiResult<(PathBuf, Option<ResolvedUser>, BTreeMap<String, String>)> {
    let resolved_user = resolve_user(req.user.as_deref().or(default_user))?;

    let base_cwd = default_cwd
        .filter(|p| p.is_dir())
        .map(Path::to_path_buf)
        .or_else(|| {
            let cur = std::env::current_dir().ok()?;
            if let Some(ref u) = resolved_user {
                if u.uid != 0 && cur == Path::new("/root") {
                    return Some(PathBuf::from("/"));
                }
            }
            Some(cur)
        })
        .unwrap_or_else(|| PathBuf::from("/"));

    let effective_cwd = match req.cwd.as_deref() {
        Some(raw) => {
            if raw.is_empty() || raw.contains('\0') {
                return Err(ApiError::invalid_argument("invalid pty cwd"));
            }
            let p = Path::new(raw);
            let c = if p.is_absolute() {
                p.to_path_buf()
            } else {
                base_cwd.join(p)
            };
            if !c.is_dir() {
                return Err(ApiError::not_found(format!(
                    "pty cwd '{}' does not exist",
                    c.display()
                )));
            }
            c
        }
        None => base_cwd,
    };

    let mut env: BTreeMap<String, String> = std::env::vars()
        .filter(|(k, _)| !k.starts_with("__STRATABOX_"))
        .collect();
    env.entry("PATH".to_string()).or_insert_with(|| {
        "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string()
    });
    env.insert("PWD".to_string(), effective_cwd.to_string_lossy().into_owned());
    env.insert("TERM".to_string(), "xterm-256color".to_string());

    if let Some(ref u) = resolved_user {
        if let Some(ref home) = u.home {
            env.insert("HOME".to_string(), home.to_string_lossy().into_owned());
        } else if u.uid != 0 && env.get("HOME").map(String::as_str) == Some("/root") {
            env.insert("HOME".to_string(), "/tmp".to_string());
        }
        if let Some(ref uname) = u.username {
            env.insert("USER".to_string(), uname.clone());
            env.insert("LOGNAME".to_string(), uname.clone());
        }
    }
    for (k, v) in &req.env {
        env.insert(k.clone(), v.clone());
    }

    Ok((effective_cwd, resolved_user, env))
}

unsafe fn pre_exec_pty_child(user: Option<&ResolvedUser>) -> io::Result<()> {
    // Create a brand-new session (`setsid`), making the child both session leader and process-group
    // leader (`pgid == sid == pid`) with no prior controlling terminal.
    if libc::setsid() < 0 {
        return Err(io::Error::last_os_error());
    }
    mark_high_fds_cloexec_except(None)?;

    // Attach fd 0 (the slave PTY duplicated onto stdin/stdout/stderr) as controlling terminal.
    if libc::ioctl(0, libc::TIOCSCTTY as _, 0 as libc::c_int) < 0 {
        return Err(io::Error::last_os_error());
    }

    if let Some(u) = user {
        let cur_euid = libc::geteuid();
        let cur_egid = libc::getegid();
        if u.uid != cur_euid || u.gid != cur_egid {
            let _ = libc::setgroups(0, std::ptr::null());
            if libc::setgid(u.gid) < 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::setuid(u.uid) < 0 {
                return Err(io::Error::last_os_error());
            }
        }
    }
    let _ = libc::prctl(libc::PR_SET_DUMPABLE, 1, 0, 0, 0);
    Ok(())
}

/// Serve a dedicated `AetherRpcRequest::PtySessionStart` stream until process exit or peer EOF.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn serve_pty_session<R, W>(
    req: PtySessionStartRequest,
    request_id: u64,
    reader: R,
    writer: &mut W,
    default_cwd: Option<&Path>,
    default_user: Option<&str>,
    env_overrides: &BTreeMap<String, String>,
    child_tracker: &ChildTracker,
    active_pgids: &Arc<Mutex<HashSet<i32>>>,
    shutdown_token: &CancellationToken,
) where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send,
{
    let mut merged_req = req;
    if !env_overrides.is_empty() {
        let mut combined = env_overrides.clone();
        for (k, v) in merged_req.env {
            combined.insert(k, v);
        }
        merged_req.env = combined;
    }

    let (effective_cwd, resolved_user, child_env) =
        match prepare_pty_env_and_cwd(&merged_req, default_cwd, default_user) {
            Ok(v) => v,
            Err(err) => {
                let _ = write_rpc_response(writer, request_id, AetherRpcResponse::Error(err)).await;
                return;
            }
        };

    if merged_req.pty {
        serve_real_tty_session(
            merged_req,
            request_id,
            reader,
            writer,
            &effective_cwd,
            resolved_user,
            &child_env,
            child_tracker,
            active_pgids,
            shutdown_token,
        )
        .await;
    } else {
        serve_pipe_session(
            merged_req,
            request_id,
            reader,
            writer,
            &effective_cwd,
            resolved_user,
            &child_env,
            child_tracker,
            active_pgids,
            shutdown_token,
        )
        .await;
    }
}
