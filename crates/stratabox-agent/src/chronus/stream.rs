//! Interactive streaming (`StreamStart`, `StreamInput`, `StreamPoll`, `StreamKill`) for `ChronusWorker`.

use super::pipes::pump_stream_pipe;
use super::shell::{pre_exec_setup, resolve_execution_shell, resolve_user};
use super::ChronusWorker;
use crate::reaper::{kill_pgid_and_descendants, kill_pgid_and_descendants_signal};
use dashmap::DashMap;
use parking_lot::Mutex;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};
use stratabox_proto::{
    now_epoch_ms, ApiError, ApiResult, StreamFrame, StreamInputRequest, StreamInputResponse,
    StreamKillRequest, StreamKillResponse, StreamPollRequest, StreamPollResponse,
    StreamStartRequest, StreamStartResponse, DEFAULT_MAX_STDOUT_BYTES,
};
use tokio::io::AsyncWriteExt;
use tokio::process::ChildStdin;
use tokio::sync::{watch, Mutex as AsyncMutex, Notify};
use uuid::Uuid;

const FINISHED_STREAM_GRACE: Duration = Duration::from_secs(30);
const KILLED_STREAM_GRACE: Duration = Duration::from_secs(5);
const MAX_FINISHED_UNPOLLED_STREAMS: usize = 64;

pub(super) struct InteractiveStream {
    pub(super) pgid: i32,
    pub(super) stdin: AsyncMutex<Option<ChildStdin>>,
    pub(super) buffer: Mutex<StreamBuffer>,
    pub(super) notify: Arc<Notify>,
}

pub(super) struct StreamBuffer {
    pub(super) frames: Vec<StreamFrame>,
    pub(super) next_seq: u64,
    pub(super) captured_bytes: usize,
    pub(super) max_output_bytes: usize,
    pub(super) truncated: bool,
    pub(super) done: bool,
    pub(super) finished_at: Option<Instant>,
}

impl ChronusWorker {
    pub(super) fn prune_excess_finished_streams(&self) {
        let mut finished: Vec<(String, Instant)> = self
            .streams
            .iter()
            .filter_map(|entry| {
                let buf = entry.value().buffer.lock();
                if buf.done {
                    Some((
                        entry.key().clone(),
                        buf.finished_at.unwrap_or_else(Instant::now),
                    ))
                } else {
                    None
                }
            })
            .collect();
        if finished.len() <= MAX_FINISHED_UNPOLLED_STREAMS {
            return;
        }
        finished.sort_by_key(|(_, ts)| *ts);
        let to_evict = finished.len() - MAX_FINISHED_UNPOLLED_STREAMS;
        for (sid, _) in finished.into_iter().take(to_evict) {
            self.streams.remove(&sid);
        }
    }

    pub(super) async fn stream_start(
        self: &Arc<Self>,
        req: StreamStartRequest,
    ) -> ApiResult<StreamStartResponse> {
        let (base_cwd, base_env) = {
            let st = self.shell_state.lock();
            (st.cwd.clone(), st.env.clone())
        };

        let effective_cwd = match req.cwd.as_deref() {
            Some(raw) => {
                if raw.is_empty() || raw.contains('\0') {
                    return Err(ApiError::invalid_argument("invalid stream cwd"));
                }
                let p = Path::new(raw);
                let c = if p.is_absolute() {
                    p.to_path_buf()
                } else {
                    base_cwd.join(p)
                };
                if !c.is_dir() {
                    return Err(ApiError::not_found(format!(
                        "stream cwd '{}' does not exist",
                        c.display()
                    )));
                }
                c
            }
            None => {
                if base_cwd.is_dir() {
                    base_cwd
                } else {
                    PathBuf::from("/")
                }
            }
        };

        let user_spec = req.user.as_deref().or(self.init_user.as_deref());
        let resolved_user = resolve_user(user_spec)?;

        let mut child_env = base_env;
        child_env.insert("PWD".to_string(), effective_cwd.to_string_lossy().into_owned());
        if let Some(ref u) = resolved_user {
            if req.user.is_some() {
                if let Some(ref home) = u.home {
                    child_env.insert("HOME".to_string(), home.to_string_lossy().into_owned());
                }
                if let Some(ref uname) = u.username {
                    child_env.insert("USER".to_string(), uname.clone());
                    child_env.insert("LOGNAME".to_string(), uname.clone());
                }
            }
        }
        for (k, v) in &req.env {
            child_env.insert(k.clone(), v.clone());
        }

        let exec_shell = resolve_execution_shell();
        let mut cmd = exec_shell.build_plain_command(&req.cmd);
        cmd.current_dir(&effective_cwd)
            .env_clear()
            .envs(&child_env)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let user_for_exec = resolved_user.clone();
        // SAFETY: async-signal-safe `setpgid`, `close_range`, and credential switch in forked child.
        unsafe {
            cmd.pre_exec(move || pre_exec_setup(None, user_for_exec.as_ref()));
        }

        let (mut child, pid, child_guard) = self
            .child_tracker
            .spawn_command(&mut cmd)
            .map_err(|e| ApiError::internal(format!("failed spawning stream command: {e}")))?;
        let pgid = pid as i32;
        self.tracked_pgids.lock().insert(pgid);

        let stdin_pipe = child.stdin.take();
        let stdout_pipe = child
            .stdout
            .take()
            .ok_or_else(|| ApiError::internal("missing stream stdout"))?;
        let stderr_pipe = child
            .stderr
            .take()
            .ok_or_else(|| ApiError::internal("missing stream stderr"))?;

        let seq_num = self.stream_counter.fetch_add(1, Ordering::Relaxed) + 1;
        let stream_id = format!(
            "stream-{}-{seq_num}-{}",
            now_epoch_ms(),
            Uuid::new_v4().simple()
        );

        let max_output = if req.max_output_bytes == 0 {
            DEFAULT_MAX_STDOUT_BYTES
        } else {
            req.max_output_bytes
        };

        let notify = Arc::new(Notify::new());
        let handle = Arc::new(InteractiveStream {
            pgid,
            stdin: AsyncMutex::new(stdin_pipe),
            buffer: Mutex::new(StreamBuffer {
                frames: Vec::new(),
                next_seq: 1,
                captured_bytes: 0,
                max_output_bytes: max_output,
                truncated: false,
                done: false,
                finished_at: None,
            }),
            notify: Arc::clone(&notify),
        });

        self.prune_excess_finished_streams();
        self.streams.insert(stream_id.clone(), Arc::clone(&handle));

        let (leader_done_tx, leader_done_rx) = watch::channel(false);

        let out_handle = Arc::clone(&handle);
        let out_reader = tokio::spawn(pump_stream_pipe(
            stdout_pipe,
            true,
            out_handle,
            leader_done_rx.clone(),
        ));

        let err_handle = Arc::clone(&handle);
        let err_reader = tokio::spawn(pump_stream_pipe(
            stderr_pipe,
            false,
            err_handle,
            leader_done_rx,
        ));

        let tracked_pgids = Arc::clone(&self.tracked_pgids);
        let wait_handle = Arc::clone(&handle);
        let cancel_tok = self.cancel.clone();
        let weak_streams = Arc::downgrade(&self.streams);
        let evict_stream_id = stream_id.clone();

        tokio::spawn(async move {
            let _guard = child_guard;
            let exit_code = tokio::select! {
                _ = cancel_tok.cancelled() => {
                    kill_pgid_and_descendants(pgid);
                    let _ = child.wait().await;
                    128 + libc::SIGKILL
                }
                st = child.wait() => {
                    match st {
                        Ok(s) => s.code().unwrap_or_else(|| 128 + s.signal().unwrap_or(libc::SIGKILL)),
                        Err(_) => -1,
                    }
                }
            };

            let _ = leader_done_tx.send(true);
            let _ = out_reader.await;
            let _ = err_reader.await;

            *wait_handle.stdin.lock().await = None;

            {
                let mut buf = wait_handle.buffer.lock();
                if !buf.done {
                    let seq = buf.next_seq;
                    buf.next_seq += 1;
                    buf.frames.push(StreamFrame::exit(seq, exit_code));
                    buf.done = true;
                    buf.finished_at = Some(Instant::now());
                }
            }
            wait_handle.notify.notify_waiters();

            if unsafe { libc::kill(-pgid, 0) } != 0 {
                tracked_pgids.lock().remove(&pgid);
            }

            schedule_stream_eviction(weak_streams, evict_stream_id, FINISHED_STREAM_GRACE);
        });

        let session_id = if req.session_id.is_empty() {
            self.session_id.clone()
        } else {
            req.session_id
        };

        Ok(StreamStartResponse {
            stream_id,
            session_id,
        })
    }

    pub(super) async fn stream_input(
        &self,
        req: StreamInputRequest,
    ) -> ApiResult<StreamInputResponse> {
        let stream = self
            .streams
            .get(&req.stream_id)
            .map(|s| Arc::clone(&*s))
            .ok_or_else(|| ApiError::not_found(format!("stream '{}' not found", req.stream_id)))?;

        let bytes = req.decode_bytes().map_err(|e| {
            ApiError::invalid_argument(format!("invalid base64 stream input payload: {e}"))
        })?;

        let mut guard = stream.stdin.lock().await;
        let Some(stdin_pipe) = guard.as_mut() else {
            return Ok(StreamInputResponse { accepted: false });
        };

        if !bytes.is_empty()
            && (stdin_pipe.write_all(&bytes).await.is_err() || stdin_pipe.flush().await.is_err())
        {
            *guard = None;
            return Ok(StreamInputResponse { accepted: false });
        }

        if req.eof {
            if let Some(mut pipe) = guard.take() {
                let _ = pipe.shutdown().await;
            }
        }

        Ok(StreamInputResponse { accepted: true })
    }

    pub(super) async fn stream_poll(
        &self,
        req: StreamPollRequest,
    ) -> ApiResult<StreamPollResponse> {
        let stream = self
            .streams
            .get(&req.stream_id)
            .map(|s| Arc::clone(&*s))
            .ok_or_else(|| ApiError::not_found(format!("stream '{}' not found", req.stream_id)))?;

        let after_seq = req.after_seq.unwrap_or(0);

        if let Some(wait_ms) = req.wait_ms.filter(|&w| w > 0) {
            // Register notification interest before inspecting buffer state to avoid lost wakeups.
            let notified = stream.notify.notified();
            let should_wait = {
                let buf = stream.buffer.lock();
                !buf.done && !buf.frames.iter().any(|f| f.seq > after_seq)
            };
            if should_wait {
                let _ = tokio::time::timeout(Duration::from_millis(wait_ms), notified).await;
            }
        }

        let (frames, done, truncated) = {
            let buf = stream.buffer.lock();
            let selected = buf
                .frames
                .iter()
                .filter(|f| f.seq > after_seq)
                .cloned()
                .collect();
            (selected, buf.done, buf.truncated)
        };

        if done {
            // Evict once terminal frames have been polled so long-lived sessions do not retain completed streams.
            self.streams.remove(&req.stream_id);
        }

        Ok(StreamPollResponse {
            stream_id: req.stream_id,
            frames,
            done,
            truncated,
        })
    }

    pub(super) async fn stream_kill(
        &self,
        req: StreamKillRequest,
    ) -> ApiResult<StreamKillResponse> {
        let Some(stream) = self.streams.get(&req.stream_id).map(|s| Arc::clone(&*s)) else {
            return Ok(StreamKillResponse {
                stream_id: req.stream_id,
                killed: false,
            });
        };

        *stream.stdin.lock().await = None;

        let sig = if req.signal <= 0 {
            libc::SIGKILL
        } else {
            req.signal
        };
        let was_done = stream.buffer.lock().done;
        let signaled = kill_pgid_and_descendants_signal(stream.pgid, sig);

        {
            let mut buf = stream.buffer.lock();
            if !buf.done {
                let seq = buf.next_seq;
                buf.next_seq += 1;
                buf.frames.push(StreamFrame::exit(seq, 128 + sig));
                buf.done = true;
                buf.finished_at = Some(Instant::now());
            }
        }
        stream.notify.notify_waiters();

        if unsafe { libc::kill(-stream.pgid, 0) } != 0 {
            self.tracked_pgids.lock().remove(&stream.pgid);
        }

        schedule_stream_eviction(
            Arc::downgrade(&self.streams),
            req.stream_id.clone(),
            KILLED_STREAM_GRACE,
        );
        self.prune_excess_finished_streams();

        Ok(StreamKillResponse {
            stream_id: req.stream_id,
            killed: !was_done || signaled > 0,
        })
    }
}

fn schedule_stream_eviction(
    weak_streams: Weak<DashMap<String, Arc<InteractiveStream>>>,
    stream_id: String,
    grace: Duration,
) {
    tokio::spawn(async move {
        tokio::time::sleep(grace).await;
        if let Some(streams) = weak_streams.upgrade() {
            streams.remove_if(&stream_id, |_, s| s.buffer.lock().done);
        }
    });
}
