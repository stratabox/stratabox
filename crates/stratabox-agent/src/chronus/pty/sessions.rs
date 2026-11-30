//! Interactive TTY (`openpty`) streaming session loop for `chronus`.

use super::{
    pre_exec_pty_child, PtyMaster, PtyProcessGroupGuard, POST_EXIT_DRAIN_TIMEOUT,
    PTY_READ_BUF_BYTES,
};
use crate::chronus::shell::{resolve_execution_shell, ResolvedUser};
use crate::reaper::{
    kill_pgid_and_descendants, kill_pgid_and_descendants_signal, set_cloexec, ChildTracker,
};
use parking_lot::Mutex;
use std::collections::{BTreeMap, HashSet};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;
use stratabox_proto::rpc::{read_pty_frame, write_pty_frame, write_rpc_response, RpcFrameError};
use stratabox_proto::{
    AetherRpcResponse, ApiError, PtyFrame, PtySessionStartRequest, DEFAULT_PTY_COLS,
    DEFAULT_PTY_ROWS,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

#[allow(clippy::too_many_arguments)]
pub(super) async fn serve_real_tty_session<R, W>(
    req: PtySessionStartRequest,
    request_id: u64,
    mut reader: R,
    writer: &mut W,
    effective_cwd: &Path,
    resolved_user: Option<ResolvedUser>,
    child_env: &BTreeMap<String, String>,
    child_tracker: &ChildTracker,
    active_pgids: &Arc<Mutex<HashSet<i32>>>,
    shutdown_token: &CancellationToken,
) where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send,
{
    let cols = if req.cols == 0 {
        DEFAULT_PTY_COLS
    } else {
        req.cols
    };
    let rows = if req.rows == 0 {
        DEFAULT_PTY_ROWS
    } else {
        req.rows
    };

    let mut master_raw: libc::c_int = -1;
    let mut slave_raw: libc::c_int = -1;
    let mut ws = libc::winsize {
        ws_row: rows,
        ws_col: cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: `openpty` initializes `master_raw` and `slave_raw` with fresh PTY descriptors.
    let open_rc = unsafe {
        libc::openpty(
            &mut master_raw,
            &mut slave_raw,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut ws as *mut libc::winsize,
        )
    };
    if open_rc < 0 {
        let err = ApiError::internal(format!("openpty failed: {}", io::Error::last_os_error()));
        let _ = write_rpc_response(writer, request_id, AetherRpcResponse::Error(err)).await;
        return;
    }

    // SAFETY: `master_raw` and `slave_raw` were freshly allocated by `libc::openpty`.
    let master_owned = unsafe { OwnedFd::from_raw_fd(master_raw) };
    let slave_owned = unsafe { OwnedFd::from_raw_fd(slave_raw) };

    if let Err(e) =
        set_cloexec(master_owned.as_raw_fd()).and_then(|()| set_cloexec(slave_owned.as_raw_fd()))
    {
        let _ = write_rpc_response(
            writer,
            request_id,
            AetherRpcResponse::Error(ApiError::internal(format!("pty cloexec setup failed: {e}"))),
        )
        .await;
        return;
    }

    if let Some(ref u) = resolved_user {
        // SAFETY: `fchown` and `fchmod` on valid `slave_owned` fd allow non-root child tty access.
        unsafe {
            if libc::geteuid() == 0 {
                let _ = libc::fchown(slave_owned.as_raw_fd(), u.uid, u.gid);
                let _ = libc::fchmod(slave_owned.as_raw_fd(), 0o620);
            }
        }
    }

    let pty_master = match PtyMaster::new(master_owned) {
        Ok(m) => m,
        Err(e) => {
            let _ = write_rpc_response(
                writer,
                request_id,
                AetherRpcResponse::Error(ApiError::internal(format!(
                    "failed registering PTY master with epoll: {e}"
                ))),
            )
            .await;
            return;
        }
    };

    let (slave_in, slave_out, slave_err) = match slave_owned
        .try_clone()
        .and_then(|s_in| slave_owned.try_clone().map(|s_out| (s_in, s_out, slave_owned)))
    {
        Ok(triple) => triple,
        Err(e) => {
            let _ = write_rpc_response(
                writer,
                request_id,
                AetherRpcResponse::Error(ApiError::internal(format!(
                    "failed duplicating slave PTY descriptor: {e}"
                ))),
            )
            .await;
            return;
        }
    };

    let exec_shell = resolve_execution_shell();
    let mut cmd = match req.cmd.as_deref() {
        Some(script) => exec_shell.build_plain_command(script),
        None => exec_shell.build_interactive_command(),
    };
    cmd.current_dir(effective_cwd)
        .env_clear()
        .envs(child_env)
        .stdin(Stdio::from(slave_in))
        .stdout(Stdio::from(slave_out))
        .stderr(Stdio::from(slave_err));

    let user_for_exec = resolved_user;
    // SAFETY: `pre_exec_pty_child` uses async-signal-safe syscalls (`setsid`, `close_range`,
    // `ioctl(TIOCSCTTY)`, `setgid`/`setuid`, `prctl`).
    unsafe {
        cmd.pre_exec(move || pre_exec_pty_child(user_for_exec.as_ref()));
    }

    let spawn_res = child_tracker.spawn_command(&mut cmd);
    drop(cmd);

    let (mut child, pid, _child_guard) = match spawn_res {
        Ok(t) => t,
        Err(e) => {
            let _ = write_rpc_response(
                writer,
                request_id,
                AetherRpcResponse::Error(ApiError::internal(format!(
                    "failed spawning PTY child process: {e}"
                ))),
            )
            .await;
            return;
        }
    };

    let pgid = pid as i32;
    let mut pgid_guard = PtyProcessGroupGuard::new(pgid, Arc::clone(active_pgids));

    if write_rpc_response(writer, request_id, AetherRpcResponse::PtySessionStarted { pid })
        .await
        .is_err()
    {
        drop(pty_master);
        kill_pgid_and_descendants(pgid);
        let _ = child.wait().await;
        return;
    }

    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(64);
    let master_reader = Arc::clone(&pty_master);
    let out_task = tokio::spawn(async move {
        let mut buf = vec![0u8; PTY_READ_BUF_BYTES];
        loop {
            match master_reader.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    if out_tx.send(buf[..n].to_vec()).await.is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });

    let (in_tx, mut in_rx) = mpsc::channel::<Result<Option<PtyFrame>, RpcFrameError>>(64);
    let in_task = tokio::spawn(async move {
        loop {
            let frame = read_pty_frame(&mut reader).await;
            let is_end = matches!(frame, Ok(None) | Err(_));
            if in_tx.send(frame).await.is_err() || is_end {
                break;
            }
        }
    });

    let (stdin_tx, mut stdin_rx) = mpsc::channel::<Vec<u8>>(64);
    let master_writer = Arc::clone(&pty_master);
    let stdin_task = tokio::spawn(async move {
        while let Some(bytes) = stdin_rx.recv().await {
            if !bytes.is_empty() && master_writer.write_all(&bytes).await.is_err() {
                break;
            }
        }
    });

    enum LoopExit {
        ChildExited(i32),
        ClientDisconnected,
        Shutdown,
    }

    let exit_reason = loop {
        tokio::select! {
            _ = shutdown_token.cancelled() => {
                break LoopExit::Shutdown;
            }
            st = child.wait() => {
                let code = match st {
                    Ok(s) => s.code().unwrap_or_else(|| 128 + s.signal().unwrap_or(libc::SIGKILL)),
                    Err(_) => -1,
                };
                break LoopExit::ChildExited(code);
            }
            maybe_chunk = out_rx.recv() => {
                if let Some(chunk) = maybe_chunk {
                    if write_pty_frame(writer, &PtyFrame::Data(chunk)).await.is_err() {
                        break LoopExit::ClientDisconnected;
                    }
                } else {
                    let code = match tokio::time::timeout(Duration::from_secs(2), child.wait()).await {
                        Ok(Ok(s)) => s.code().unwrap_or_else(|| 128 + s.signal().unwrap_or(libc::SIGKILL)),
                        Ok(Err(_)) => -1,
                        Err(_) => {
                            kill_pgid_and_descendants(pgid);
                            let _ = child.wait().await;
                            128 + libc::SIGKILL
                        }
                    };
                    break LoopExit::ChildExited(code);
                }
            }
            maybe_in = in_rx.recv() => {
                match maybe_in {
                    Some(Ok(Some(PtyFrame::Data(bytes)))) => {
                        if !bytes.is_empty() {
                            let _ = stdin_tx.send(bytes).await;
                        }
                    }
                    Some(Ok(Some(PtyFrame::Resize { cols: c, rows: r }))) => {
                        let _ = pty_master.resize(c, r);
                    }
                    Some(Ok(Some(PtyFrame::Signal(sig)))) => {
                        let effective_sig = if sig <= 0 { libc::SIGKILL } else { sig };
                        if let Some(fg_pgid) = pty_master.foreground_pgid() {
                            if fg_pgid != pgid {
                                unsafe {
                                    let _ = libc::kill(-fg_pgid, effective_sig);
                                }
                            }
                        }
                        kill_pgid_and_descendants_signal(pgid, effective_sig);
                    }
                    Some(Ok(Some(PtyFrame::Eof))) => {
                        let _ = stdin_tx.send(vec![0x04]).await;
                    }
                    Some(Ok(Some(PtyFrame::Exit(_)))) | Some(Ok(None)) | Some(Err(_)) | None => {
                        break LoopExit::ClientDisconnected;
                    }
                }
            }
        }
    };

    drop(stdin_tx);
    in_task.abort();
    stdin_task.abort();

    match exit_reason {
        LoopExit::ChildExited(exit_code) => {
            while let Ok(Some(chunk)) =
                tokio::time::timeout(POST_EXIT_DRAIN_TIMEOUT, out_rx.recv()).await
            {
                if write_pty_frame(writer, &PtyFrame::Data(chunk)).await.is_err() {
                    break;
                }
            }
            out_task.abort();
            drop(pty_master);
            let _ = write_pty_frame(writer, &PtyFrame::Exit(exit_code)).await;
            pgid_guard.finish_clean();
        }
        LoopExit::ClientDisconnected | LoopExit::Shutdown => {
            out_task.abort();
            let _ = out_task.await;
            drop(pty_master);
            kill_pgid_and_descendants_signal(pgid, libc::SIGHUP);
            if tokio::time::timeout(Duration::from_millis(50), child.wait())
                .await
                .is_err()
            {
                kill_pgid_and_descendants(pgid);
                let _ = child.wait().await;
            }
            pgid_guard.finish_clean();
        }
    }
}
