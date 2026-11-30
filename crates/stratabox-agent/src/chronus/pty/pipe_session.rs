//! Non-TTY pipe streaming session loop (`pty == false`) for `chronus`.

use super::{
    PtyProcessGroupGuard, POST_EXIT_DRAIN_TIMEOUT, PTY_READ_BUF_BYTES,
};
use crate::chronus::shell::{pre_exec_setup, resolve_execution_shell, ResolvedUser};
use crate::reaper::{kill_pgid_and_descendants, kill_pgid_and_descendants_signal, ChildTracker};
use parking_lot::Mutex;
use std::collections::{BTreeMap, HashSet};
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;
use stratabox_proto::rpc::{read_pty_frame, write_pty_frame, write_rpc_response, RpcFrameError};
use stratabox_proto::{
    AetherRpcResponse, ApiError, PtyFrame, PtySessionStartRequest,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::process::ChildStdin;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

enum PipeStdinCmd {
    Data(Vec<u8>),
    Eof,
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn serve_pipe_session<R, W>(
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
    let exec_shell = resolve_execution_shell();
    let mut cmd = match req.cmd.as_deref() {
        Some(script) => exec_shell.build_plain_command(script),
        None => exec_shell.build_interactive_command(),
    };
    cmd.current_dir(effective_cwd)
        .env_clear()
        .envs(child_env)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let user_for_exec = resolved_user;
    // SAFETY: `pre_exec_setup` uses async-signal-safe syscalls only.
    unsafe {
        cmd.pre_exec(move || pre_exec_setup(None, user_for_exec.as_ref()));
    }

    let (mut child, pid, _child_guard) = match child_tracker.spawn_command(&mut cmd) {
        Ok(t) => t,
        Err(e) => {
            let _ = write_rpc_response(
                writer,
                request_id,
                AetherRpcResponse::Error(ApiError::internal(format!(
                    "failed spawning pipe stream process: {e}"
                ))),
            )
            .await;
            return;
        }
    };
    drop(cmd);

    let pgid = pid as i32;
    let mut pgid_guard = PtyProcessGroupGuard::new(pgid, Arc::clone(active_pgids));

    let stdin_pipe = child.stdin.take();
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    if write_rpc_response(writer, request_id, AetherRpcResponse::PtySessionStarted { pid })
        .await
        .is_err()
    {
        drop(stdin_pipe);
        kill_pgid_and_descendants(pgid);
        let _ = child.wait().await;
        return;
    }

    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(64);
    let out_tx_err = out_tx.clone();

    let stdout_task = tokio::spawn(async move {
        if let Some(mut out) = stdout_pipe {
            let mut buf = vec![0u8; PTY_READ_BUF_BYTES];
            while let Ok(n) = out.read(&mut buf).await {
                if n == 0 || out_tx.send(buf[..n].to_vec()).await.is_err() {
                    break;
                }
            }
        }
    });
    let stderr_task = tokio::spawn(async move {
        if let Some(mut err) = stderr_pipe {
            let mut buf = vec![0u8; PTY_READ_BUF_BYTES];
            while let Ok(n) = err.read(&mut buf).await {
                if n == 0 || out_tx_err.send(buf[..n].to_vec()).await.is_err() {
                    break;
                }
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

    let (stdin_tx, mut stdin_rx) = mpsc::channel::<PipeStdinCmd>(64);
    let stdin_task = tokio::spawn(async move {
        let mut pipe_opt: Option<ChildStdin> = stdin_pipe;
        while let Some(msg) = stdin_rx.recv().await {
            match msg {
                PipeStdinCmd::Data(bytes) => {
                    if let Some(ref mut pipe) = pipe_opt {
                        if !bytes.is_empty()
                            && (pipe.write_all(&bytes).await.is_err()
                                || pipe.flush().await.is_err())
                        {
                            pipe_opt = None;
                        }
                    }
                }
                PipeStdinCmd::Eof => {
                    if let Some(mut pipe) = pipe_opt.take() {
                        let _ = pipe.shutdown().await;
                    }
                    break;
                }
            }
        }
    });

    enum PipeLoopExit {
        ChildExited(i32),
        ClientDisconnected,
    }

    let exit_reason = loop {
        tokio::select! {
            _ = shutdown_token.cancelled() => break PipeLoopExit::ClientDisconnected,
            st = child.wait() => {
                let code = match st {
                    Ok(s) => s.code().unwrap_or_else(|| 128 + s.signal().unwrap_or(libc::SIGKILL)),
                    Err(_) => -1,
                };
                break PipeLoopExit::ChildExited(code);
            }
            Some(chunk) = out_rx.recv() => {
                if write_pty_frame(writer, &PtyFrame::Data(chunk)).await.is_err() {
                    break PipeLoopExit::ClientDisconnected;
                }
            }
            maybe_in = in_rx.recv() => {
                match maybe_in {
                    Some(Ok(Some(PtyFrame::Data(bytes)))) => {
                        if !bytes.is_empty() {
                            let _ = stdin_tx.send(PipeStdinCmd::Data(bytes)).await;
                        }
                    }
                    Some(Ok(Some(PtyFrame::Eof))) => {
                        let _ = stdin_tx.send(PipeStdinCmd::Eof).await;
                    }
                    Some(Ok(Some(PtyFrame::Resize { .. }))) => {}
                    Some(Ok(Some(PtyFrame::Signal(sig)))) => {
                        kill_pgid_and_descendants_signal(pgid, sig);
                    }
                    Some(Ok(Some(PtyFrame::Exit(_)))) | Some(Ok(None)) | Some(Err(_)) | None => {
                        break PipeLoopExit::ClientDisconnected;
                    }
                }
            }
        }
    };

    drop(stdin_tx);
    in_task.abort();
    stdin_task.abort();

    match exit_reason {
        PipeLoopExit::ChildExited(exit_code) => {
            while let Ok(Some(chunk)) =
                tokio::time::timeout(POST_EXIT_DRAIN_TIMEOUT, out_rx.recv()).await
            {
                if write_pty_frame(writer, &PtyFrame::Data(chunk)).await.is_err() {
                    break;
                }
            }
            stdout_task.abort();
            stderr_task.abort();
            let _ = write_pty_frame(writer, &PtyFrame::Exit(exit_code)).await;
            pgid_guard.finish_clean();
        }
        PipeLoopExit::ClientDisconnected => {
            stdout_task.abort();
            stderr_task.abort();
            kill_pgid_and_descendants(pgid);
            let _ = child.wait().await;
            pgid_guard.finish_clean();
        }
    }
}
