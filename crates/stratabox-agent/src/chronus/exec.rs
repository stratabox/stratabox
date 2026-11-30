//! Stateful foreground and background `Exec` implementation for `ChronusWorker`.

use super::command_log::effective_replay_key;
use super::pipes::{bytes_to_utf8_capped, drain_pipe_capped, parse_state_payload, read_state_pipe};
use super::shell::{pre_exec_setup, resolve_execution_shell, resolve_user};
use super::ChronusWorker;
use crate::reaper::{dup_fd_above_cloexec, kill_pgid_and_descendants};
use nix::fcntl::OFlag;
use std::collections::BTreeMap;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use stratabox_proto::{
    ApiError, ApiResult, ExecRequest, ExecResponse, DEFAULT_EXEC_TIMEOUT_MS,
};
use tokio::io::AsyncWriteExt;
use tokio::sync::watch;

impl ChronusWorker {
    pub(super) async fn exec_command(
        self: &Arc<Self>,
        req: ExecRequest,
    ) -> ApiResult<ExecResponse> {
        let replay_key = effective_replay_key(&req);
        if let Some(ref key) = replay_key {
            if let Some(mut cached) = self.command_log.lock().get(key) {
                cached.replayed_from_log = true;
                return Ok(cached);
            }
        }

        // Serialize stateful shell commands within the session so `cd`/`export` mutations and
        // concurrent retries sharing `replay_key` execute in deterministic order.
        let _exec_guard = self.exec_serial_lock.lock().await;

        // Subscribe to per-exec cancellation after acquiring `exec_serial_lock` so stale pulses
        // from earlier commands are ignored while new pulses abort this command.
        let mut exec_cancel_rx = self.exec_cancel_tx.subscribe();
        exec_cancel_rx.borrow_and_update();

        if let Some(ref key) = replay_key {
            if let Some(mut cached) = self.command_log.lock().get(key) {
                cached.replayed_from_log = true;
                return Ok(cached);
            }
        }

        let started_at = Instant::now();
        let (prev_cwd, prev_env) = {
            let st = self.shell_state.lock();
            (st.cwd.clone(), st.env.clone())
        };

        let effective_cwd = if let Some(ref raw_cwd) = req.cwd {
            if raw_cwd.is_empty() || raw_cwd.contains('\0') {
                return Err(ApiError::invalid_argument(
                    "cwd must not be empty or contain NUL",
                ));
            }
            let p = Path::new(raw_cwd);
            let candidate = if p.is_absolute() {
                p.to_path_buf()
            } else {
                prev_cwd.join(p)
            };
            match tokio::fs::metadata(&candidate).await {
                Ok(m) if m.is_dir() => candidate,
                Ok(_) => {
                    return Err(ApiError::invalid_argument(format!(
                        "cwd '{}' is not a directory",
                        candidate.display()
                    )))
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    return Err(ApiError::not_found(format!(
                        "cwd '{}' does not exist",
                        candidate.display()
                    )))
                }
                Err(e) => {
                    return Err(ApiError::internal(format!(
                        "failed checking cwd '{}': {e}",
                        candidate.display()
                    )))
                }
            }
        } else if prev_cwd.is_dir() {
            prev_cwd.clone()
        } else {
            PathBuf::from("/")
        };

        let user_spec = req.user.as_deref().or(self.init_user.as_deref());
        let resolved_user = resolve_user(user_spec)?;

        let mut child_env = prev_env.clone();
        child_env.insert("PWD".to_string(), effective_cwd.to_string_lossy().into_owned());
        let mut one_shot_user_env: BTreeMap<String, String> = BTreeMap::new();
        if let Some(ref u) = resolved_user {
            if req.user.is_some() {
                if let Some(ref home) = u.home {
                    let h = home.to_string_lossy().into_owned();
                    child_env.insert("HOME".to_string(), h.clone());
                    one_shot_user_env.insert("HOME".to_string(), h);
                }
                if let Some(ref uname) = u.username {
                    child_env.insert("USER".to_string(), uname.clone());
                    child_env.insert("LOGNAME".to_string(), uname.clone());
                    one_shot_user_env.insert("USER".to_string(), uname.clone());
                    one_shot_user_env.insert("LOGNAME".to_string(), uname.clone());
                }
            }
        }
        for (k, v) in &req.env {
            child_env.insert(k.clone(), v.clone());
        }

        let exec_shell = resolve_execution_shell();

        if req.background {
            let mut cmd = exec_shell.build_plain_command(&req.cmd);
            cmd.current_dir(&effective_cwd)
                .env_clear()
                .envs(&child_env)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());

            let user_for_exec = resolved_user.clone();
            // SAFETY: `pre_exec_setup` invokes only async-signal-safe syscalls.
            unsafe {
                cmd.pre_exec(move || pre_exec_setup(None, user_for_exec.as_ref()));
            }

            let (mut child, pid, child_guard) =
                self.child_tracker.spawn_command(&mut cmd).map_err(|e| {
                    ApiError::internal(format!("failed spawning background command: {e}"))
                })?;
            let pgid = pid as i32;
            self.tracked_pgids.lock().insert(pgid);

            tokio::spawn(async move {
                let _guard = child_guard;
                let _ = child.wait().await;
            });

            let resp = ExecResponse {
                exit_code: 0,
                stdout: String::new(),
                stderr: String::new(),
                truncated: false,
                duration_ms: started_at.elapsed().as_millis() as u64,
                replayed_from_log: false,
                background_pid: Some(pid),
                auto_resumed: false,
                auto_resume_ms: 0,
            };
            if let Some(key) = replay_key {
                self.command_log.lock().insert(key, resp.clone());
            }
            return Ok(resp);
        }

        // Anonymous pipe on FD >= 32 captures post-command `$PWD` and exported environment
        // without touching stdout/stderr or writing temporary files inside the sandbox.
        let (state_read_owned, state_write_owned) = nix::unistd::pipe2(OFlag::O_CLOEXEC)
            .map_err(|e| ApiError::internal(format!("pipe2 failed: {e}")))?;
        let high_raw = dup_fd_above_cloexec(state_write_owned.as_raw_fd(), 32)
            .map_err(|e| ApiError::internal(format!("dup_fd_above_cloexec failed: {e}")))?;
        drop(state_write_owned);
        // SAFETY: `high_raw` is a freshly duplicated valid file descriptor.
        let high_state_write = unsafe { OwnedFd::from_raw_fd(high_raw) };
        let state_fd_num = high_state_write.as_raw_fd();

        let shell_label = exec_shell.display_label();
        let mut cmd = exec_shell.build_stateful_command(&req.cmd, state_fd_num);
        cmd.current_dir(&effective_cwd)
            .env_clear()
            .envs(&child_env)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let user_for_exec = resolved_user.clone();
        // SAFETY: only async-signal-safe syscalls execute before `execve`.
        unsafe {
            cmd.pre_exec(move || pre_exec_setup(Some(state_fd_num), user_for_exec.as_ref()));
        }

        let (mut child, child_pid, _child_guard) =
            self.child_tracker.spawn_command(&mut cmd).map_err(|e| {
                ApiError::internal(format!("failed spawning shell '{shell_label}': {e}"))
            })?;

        drop(high_state_write);

        let cmd_pgid = child_pid as i32;
        self.tracked_pgids.lock().insert(cmd_pgid);

        if let Some(mut stdin_pipe) = child.stdin.take() {
            if let Some(input) = req.stdin.clone() {
                tokio::spawn(async move {
                    let _ = stdin_pipe.write_all(input.as_bytes()).await;
                    let _ = stdin_pipe.shutdown().await;
                });
            } else {
                drop(stdin_pipe);
            }
        }

        let max_bytes = req.max_output_bytes;
        let remaining_budget = Arc::new(AtomicUsize::new(max_bytes));
        let truncated_flag = Arc::new(AtomicBool::new(false));
        let (leader_done_tx, leader_done_rx) = watch::channel(false);

        let stdout_pipe = child
            .stdout
            .take()
            .ok_or_else(|| ApiError::internal("missing stdout pipe"))?;
        let stderr_pipe = child
            .stderr
            .take()
            .ok_or_else(|| ApiError::internal("missing stderr pipe"))?;

        let stdout_task = tokio::spawn(drain_pipe_capped(
            stdout_pipe,
            Arc::clone(&remaining_budget),
            Arc::clone(&truncated_flag),
            leader_done_rx.clone(),
        ));
        let stderr_task = tokio::spawn(drain_pipe_capped(
            stderr_pipe,
            Arc::clone(&remaining_budget),
            Arc::clone(&truncated_flag),
            leader_done_rx.clone(),
        ));

        let state_std_file = std::fs::File::from(state_read_owned);
        let state_tokio_file = tokio::fs::File::from_std(state_std_file);
        let state_task = tokio::spawn(read_state_pipe(state_tokio_file, leader_done_rx));

        let effective_timeout_ms = if req.timeout_ms == 0 {
            DEFAULT_EXEC_TIMEOUT_MS
        } else {
            req.timeout_ms
        };
        let timeout_dur = Duration::from_millis(effective_timeout_ms);
        let wait_outcome = tokio::select! {
            _ = self.cancel.cancelled() => {
                kill_pgid_and_descendants(cmd_pgid);
                let _ = child.wait().await;
                self.tracked_pgids.lock().remove(&cmd_pgid);
                let _ = leader_done_tx.send(true);
                stdout_task.abort();
                stderr_task.abort();
                state_task.abort();
                return Err(ApiError::sandbox_failed(format!(
                    "session '{}' was closed during command execution",
                    self.session_id
                )));
            }
            changed = exec_cancel_rx.changed() => {
                if changed.is_ok() {
                    kill_pgid_and_descendants(cmd_pgid);
                    let _ = child.wait().await;
                    self.tracked_pgids.lock().remove(&cmd_pgid);
                    let _ = leader_done_tx.send(true);
                    stdout_task.abort();
                    stderr_task.abort();
                    state_task.abort();
                    return Err(ApiError::timeout(
                        "command cancelled due to client disconnect",
                    ));
                }
                tokio::time::timeout(timeout_dur, child.wait()).await
            }
            res = tokio::time::timeout(timeout_dur, child.wait()) => res,
        };

        let status = match wait_outcome {
            Ok(Ok(st)) => st,
            Ok(Err(e)) => {
                kill_pgid_and_descendants(cmd_pgid);
                self.tracked_pgids.lock().remove(&cmd_pgid);
                stdout_task.abort();
                stderr_task.abort();
                state_task.abort();
                return Err(ApiError::internal(format!("failed waiting on command: {e}")));
            }
            Err(_elapsed) => {
                kill_pgid_and_descendants(cmd_pgid);
                let _ = child.wait().await;
                self.tracked_pgids.lock().remove(&cmd_pgid);
                let _ = leader_done_tx.send(true);
                stdout_task.abort();
                stderr_task.abort();
                state_task.abort();
                let was_truncated = truncated_flag.load(Ordering::Relaxed);
                return Err(ApiError::timeout(format!(
                    "command timed out after {effective_timeout_ms}ms"
                ))
                .with_details(serde_json::json!({
                    "timeout_ms": effective_timeout_ms,
                    "truncated": was_truncated,
                })));
            }
        };

        // Signal pipe drainers that the shell leader has exited; if a background job kept
        // stdout/stderr open silently, drainers stop after `POST_EXIT_PIPE_IDLE_MS`.
        let _ = leader_done_tx.send(true);

        let stdout_bytes = stdout_task.await.unwrap_or_default();
        let stderr_bytes = stderr_task.await.unwrap_or_default();
        let state_bytes = state_task.await.unwrap_or_default();

        // Keep `cmd_pgid` tracked if background processes remain in the group so `CloseSession`
        // terminates them later.
        if unsafe { libc::kill(-cmd_pgid, 0) } != 0 {
            self.tracked_pgids.lock().remove(&cmd_pgid);
        }

        if let Some((init_pwd, final_pwd, captured_env)) = parse_state_payload(&state_bytes) {
            let mut st = self.shell_state.lock();
            if !final_pwd.is_empty() && (req.cwd.is_none() || final_pwd != init_pwd) {
                let new_cwd = PathBuf::from(&final_pwd);
                if new_cwd.is_dir() {
                    st.cwd = new_cwd;
                }
            }
            let mut merged_env = captured_env;
            for (k, temp_val) in one_shot_user_env.iter().chain(req.env.iter()) {
                if merged_env.get(k) == Some(temp_val) {
                    match prev_env.get(k) {
                        Some(old_val) => {
                            merged_env.insert(k.clone(), old_val.clone());
                        }
                        None => {
                            merged_env.remove(k);
                        }
                    }
                }
            }
            st.env = merged_env;
        }

        let was_truncated = truncated_flag.load(Ordering::Relaxed);
        let exit_code = status
            .code()
            .unwrap_or_else(|| 128 + status.signal().unwrap_or(libc::SIGKILL));

        let resp = ExecResponse {
            exit_code,
            stdout: bytes_to_utf8_capped(stdout_bytes, was_truncated),
            stderr: bytes_to_utf8_capped(stderr_bytes, was_truncated),
            truncated: was_truncated,
            duration_ms: started_at.elapsed().as_millis() as u64,
            replayed_from_log: false,
            background_pid: None,
            auto_resumed: false,
            auto_resume_ms: 0,
        };

        if let Some(key) = replay_key {
            self.command_log.lock().insert(key, resp.clone());
        }

        Ok(resp)
    }
}
