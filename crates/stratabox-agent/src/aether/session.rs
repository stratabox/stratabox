//! `ChronusSessionHandle`, `AetherConfig`, and per-session `chronus` worker lifecycle.

use super::AetherServer;
use crate::chronus::{ChronusConfig, ChronusWorker};
use crate::reaper::{clear_cloexec, dup_fd_above_cloexec, kill_session_tree_async};
use dashmap::DashMap;
use nix::sys::socket::{socketpair, AddressFamily, SockFlag, SockType};
use parking_lot::Mutex;
use std::collections::HashSet;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use stratabox_proto::{
    read_rpc_response, write_rpc_request, AetherRpcRequest, AetherRpcResponse, ApiError, ApiResult,
};
use tokio::net::unix::OwnedWriteHalf;
use tokio::net::UnixStream;
use tokio::process::Command;
use tokio::sync::{oneshot, watch, Mutex as AsyncMutex};
use tokio_util::sync::CancellationToken;

/// Controls whether `aether` isolates each `chronus` session in its own child OS process
/// (`stratabox-agent chronus` in `setpgid(0, 0)`) or runs it as an in-process async task.
#[derive(Debug, Clone)]
pub enum ChronusSpawnMode {
    /// Spawn `<agent_bin> chronus --session-id <id> --ipc-fd <fd>` in its own process group.
    Subprocess { agent_bin: PathBuf },
    /// Run `ChronusWorker` as an in-process Tokio task connected via `UnixStream::pair()`.
    InProcess,
}

#[derive(Debug, Clone)]
pub struct AetherConfig {
    pub spawn_mode: ChronusSpawnMode,
    pub init_user: Option<String>,
    pub default_cwd: Option<PathBuf>,
    pub enable_reaper: bool,
}

impl Default for AetherConfig {
    fn default() -> Self {
        let init_user = std::env::var("STRATABOX_INIT_USER")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        Self {
            spawn_mode: ChronusSpawnMode::InProcess,
            init_user,
            default_cwd: None,
            enable_reaper: false,
        }
    }
}

impl AetherConfig {
    pub fn subprocess(agent_bin: PathBuf) -> Self {
        Self {
            spawn_mode: ChronusSpawnMode::Subprocess { agent_bin },
            ..Self::default()
        }
    }
}

/// Handle to one live `chronus` session worker owned by `AetherServer`.
pub struct ChronusSessionHandle {
    pub session_id: String,
    chronus_pid: Option<u32>,
    shared_pgids: Arc<Mutex<HashSet<i32>>>,
    cancel: CancellationToken,
    inproc_exec_cancel: Option<watch::Sender<u64>>,
    pub(super) exec_lock: AsyncMutex<()>,
    writer: AsyncMutex<OwnedWriteHalf>,
    pub(super) pending: Arc<DashMap<u64, oneshot::Sender<ApiResult<AetherRpcResponse>>>>,
    next_req_id: AtomicU64,
    alive: Arc<AtomicBool>,
    reap_done: AsyncMutex<Option<oneshot::Receiver<()>>>,
}

impl ChronusSessionHandle {
    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire)
    }

    /// Signal the `chronus` worker to abort its currently executing foreground `Exec` command
    /// (killing `-cmd_pgid` and releasing `exec_serial_lock`) while keeping the session alive.
    pub fn cancel_current_exec(&self) {
        if let Some(ref tx) = self.inproc_exec_cancel {
            tx.send_modify(|epoch| *epoch = epoch.wrapping_add(1));
        } else if let Some(pid) = self.chronus_pid {
            // SAFETY: `chronus` installs a `SIGUSR1` handler before replying to its initial `Ping`.
            unsafe {
                let _ = libc::kill(pid as i32, libc::SIGUSR1);
            }
        }
    }

    pub(super) async fn send_rpc_start(
        &self,
        req: AetherRpcRequest,
    ) -> ApiResult<(u64, oneshot::Receiver<ApiResult<AetherRpcResponse>>)> {
        if !self.is_alive() {
            return Err(ApiError::sandbox_failed(format!(
                "chronus session '{}' is no longer running",
                self.session_id
            )));
        }

        let req_id = self.next_req_id.fetch_add(1, Ordering::Relaxed) + 1;
        let (tx, rx) = oneshot::channel();
        self.pending.insert(req_id, tx);

        {
            let mut w = self.writer.lock().await;
            if let Err(e) = write_rpc_request(&mut *w, req_id, req).await {
                self.pending.remove(&req_id);
                self.alive.store(false, Ordering::Release);
                return Err(ApiError::sandbox_failed(format!(
                    "failed sending RPC to chronus session '{}': {e}",
                    self.session_id
                )));
            }
        }

        Ok((req_id, rx))
    }

    pub async fn send_rpc(&self, req: AetherRpcRequest) -> ApiResult<AetherRpcResponse> {
        let (_req_id, rx) = self.send_rpc_start(req).await?;
        match rx.await {
            Ok(res) => res,
            Err(_) => Err(ApiError::sandbox_failed(format!(
                "chronus session '{}' closed before replying",
                self.session_id
            ))),
        }
    }

    /// Terminate the session's process groups and descendants via `SIGKILL` and reap the worker.
    pub async fn close_and_kill(&self) -> usize {
        let mut rpc_killed = 0usize;
        if self.is_alive() && self.chronus_pid.is_some() {
            // Request subprocess `chronus` to signal its `tracked_pgids` first (works even if
            // `/proc` is unmounted), bounded by a 150ms timeout.
            if let Ok(Ok(AetherRpcResponse::CloseSession(c))) = tokio::time::timeout(
                Duration::from_millis(150),
                self.send_rpc(AetherRpcRequest::CloseSession {
                    session_id: self.session_id.clone(),
                }),
            )
            .await
            {
                rpc_killed = c.killed_processes;
            }
        }

        self.alive.store(false, Ordering::SeqCst);
        self.cancel.cancel();

        let mut pgids: Vec<i32> = self.shared_pgids.lock().iter().copied().collect();
        if let Some(pid) = self.chronus_pid {
            pgids.push(pid as i32);
        }

        let tree_killed = kill_session_tree_async(self.chronus_pid, &pgids).await;
        self.shared_pgids.lock().clear();

        // Fail any concurrent in-flight RPC waiters immediately.
        let keys: Vec<u64> = self.pending.iter().map(|e| *e.key()).collect();
        for k in keys {
            if let Some((_, tx)) = self.pending.remove(&k) {
                let _ = tx.send(Err(ApiError::sandbox_failed(format!(
                    "session '{}' was closed",
                    self.session_id
                ))));
            }
        }

        if let Some(rx) = self.reap_done.lock().await.take() {
            let _ = tokio::time::timeout(Duration::from_millis(500), rx).await;
        }

        rpc_killed.max(tree_killed)
    }
}

impl AetherServer {
    pub(super) async fn get_or_spawn_session(
        &self,
        session_id: &str,
    ) -> ApiResult<Arc<ChronusSessionHandle>> {
        if let Some(existing) = self.sessions.get(session_id) {
            if existing.is_alive() {
                return Ok(Arc::clone(existing.value()));
            }
        }

        let _guard = self.session_spawn_lock.lock().await;
        if let Some(existing) = self.sessions.get(session_id) {
            if existing.is_alive() {
                return Ok(Arc::clone(existing.value()));
            }
            drop(existing);
            self.sessions.remove(session_id);
        }

        let spawned = self.spawn_chronus_session(session_id).await?;
        let arc = Arc::new(spawned);
        self.sessions
            .insert(session_id.to_string(), Arc::clone(&arc));
        Ok(arc)
    }

    async fn spawn_chronus_session(&self, session_id: &str) -> ApiResult<ChronusSessionHandle> {
        let shared_pgids = Arc::new(Mutex::new(HashSet::new()));
        let cancel = CancellationToken::new();

        match &self.config.spawn_mode {
            ChronusSpawnMode::InProcess => {
                let (parent_stream, child_stream) = UnixStream::pair().map_err(|e| {
                    ApiError::internal(format!("UnixStream::pair failed for '{session_id}': {e}"))
                })?;

                let initial_env = {
                    let overrides = self.env_overrides.read();
                    if overrides.is_empty() {
                        None
                    } else {
                        let mut merged: std::collections::BTreeMap<String, String> =
                            std::env::vars()
                                .filter(|(k, _)| !k.starts_with("__STRATABOX_"))
                                .collect();
                        for (k, v) in overrides.iter() {
                            merged.insert(k.clone(), v.clone());
                        }
                        Some(merged)
                    }
                };

                let worker = ChronusWorker::with_shared_pgids(
                    ChronusConfig {
                        session_id: session_id.to_string(),
                        init_user: self.config.init_user.clone(),
                        default_cwd: self.config.default_cwd.clone(),
                        initial_env,
                        enable_subreaper: false,
                    },
                    Arc::clone(&shared_pgids),
                    self.child_tracker.clone(),
                    cancel.clone(),
                )?;

                let inproc_exec_cancel = worker.exec_cancel_sender();
                let (done_tx, done_rx) = oneshot::channel();
                tokio::spawn(async move {
                    let _ = worker.serve_stream(child_stream).await;
                    let _ = done_tx.send(());
                });

                Ok(wire_session_ipc(
                    session_id.to_string(),
                    None,
                    shared_pgids,
                    cancel,
                    Some(inproc_exec_cancel),
                    parent_stream,
                    done_rx,
                ))
            }
            ChronusSpawnMode::Subprocess { agent_bin } => {
                let (parent_fd, child_fd) = socketpair(
                    AddressFamily::Unix,
                    SockType::Stream,
                    None,
                    SockFlag::SOCK_CLOEXEC,
                )
                .map_err(|e| {
                    ApiError::internal(format!("socketpair failed for '{session_id}': {e}"))
                })?;

                let high_child_raw = dup_fd_above_cloexec(child_fd.as_raw_fd(), 16)
                    .map_err(|e| ApiError::internal(format!("dup chronus ipc fd failed: {e}")))?;
                drop(child_fd);
                // SAFETY: `high_child_raw` is a freshly duplicated valid file descriptor.
                let high_child_fd = unsafe { OwnedFd::from_raw_fd(high_child_raw) };
                let ipc_fd_num = high_child_fd.as_raw_fd();

                let mut cmd = Command::new(agent_bin);
                cmd.arg("chronus")
                    .arg("--session-id")
                    .arg(session_id)
                    .arg("--ipc-fd")
                    .arg(ipc_fd_num.to_string());
                if let Some(ref u) = self.config.init_user {
                    cmd.arg("--init-user").arg(u);
                }
                if let Some(ref cwd) = self.config.default_cwd {
                    cmd.arg("--default-cwd").arg(cwd);
                }
                {
                    let overrides = self.env_overrides.read();
                    if !overrides.is_empty() {
                        cmd.envs(&*overrides);
                    }
                }
                cmd.stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::inherit())
                    .process_group(0);

                // Clear `FD_CLOEXEC` only on `ipc_fd_num` inside the forked child so `chronus`
                // inherits solely its own IPC socket and no `--listen-fd` or sibling session FDs.
                // SAFETY: `clear_cloexec` invokes async-signal-safe `fcntl`.
                unsafe {
                    cmd.pre_exec(move || clear_cloexec(ipc_fd_num));
                }

                let (mut child, pid, child_guard) =
                    self.child_tracker.spawn_command(&mut cmd).map_err(|e| {
                        ApiError::internal(format!(
                            "failed spawning chronus subprocess '{}': {e}",
                            agent_bin.display()
                        ))
                    })?;
                drop(high_child_fd);

                shared_pgids.lock().insert(pid as i32);

                let std_parent = std::os::unix::net::UnixStream::from(parent_fd);
                std_parent.set_nonblocking(true).map_err(|e| {
                    ApiError::internal(format!("set_nonblocking on chronus socket failed: {e}"))
                })?;
                let parent_stream = UnixStream::from_std(std_parent).map_err(|e| {
                    ApiError::internal(format!("UnixStream::from_std failed: {e}"))
                })?;

                let (done_tx, done_rx) = oneshot::channel();
                tokio::spawn(async move {
                    let _guard = child_guard;
                    let _ = child.wait().await;
                    let _ = done_tx.send(());
                });

                let handle = wire_session_ipc(
                    session_id.to_string(),
                    Some(pid),
                    shared_pgids,
                    cancel,
                    None,
                    parent_stream,
                    done_rx,
                );

                // Confirm `chronus` completed runtime startup via a bounded `Ping` handshake so
                // cgroup `pids.max` saturation or early exit fails fast instead of hanging.
                match tokio::time::timeout(
                    Duration::from_millis(2_000),
                    handle.send_rpc(AetherRpcRequest::Ping),
                )
                .await
                {
                    Ok(Ok(AetherRpcResponse::Pong { .. })) => Ok(handle),
                    Ok(Ok(AetherRpcResponse::Error(err))) => {
                        handle.close_and_kill().await;
                        Err(err)
                    }
                    Ok(Ok(other)) => {
                        handle.close_and_kill().await;
                        Err(ApiError::internal(format!(
                            "unexpected startup reply from chronus '{session_id}': {other:?}"
                        )))
                    }
                    Ok(Err(err)) => {
                        handle.close_and_kill().await;
                        Err(ApiError::internal(format!(
                            "chronus session '{session_id}' failed during startup: {err}"
                        )))
                    }
                    Err(_elapsed) => {
                        handle.close_and_kill().await;
                        Err(ApiError::timeout(format!(
                            "chronus session '{session_id}' timed out during startup handshake"
                        )))
                    }
                }
            }
        }
    }
}

fn wire_session_ipc(
    session_id: String,
    chronus_pid: Option<u32>,
    shared_pgids: Arc<Mutex<HashSet<i32>>>,
    cancel: CancellationToken,
    inproc_exec_cancel: Option<watch::Sender<u64>>,
    parent_stream: UnixStream,
    done_rx: oneshot::Receiver<()>,
) -> ChronusSessionHandle {
    let (mut reader, writer) = parent_stream.into_split();
    let pending: Arc<DashMap<u64, oneshot::Sender<ApiResult<AetherRpcResponse>>>> =
        Arc::new(DashMap::new());
    let alive = Arc::new(AtomicBool::new(true));

    let pending_bg = Arc::clone(&pending);
    let alive_bg = Arc::clone(&alive);
    let sid_bg = session_id.clone();

    tokio::spawn(async move {
        while let Ok(Some(resp_frame)) = read_rpc_response(&mut reader).await {
            if let Some((_, tx)) = pending_bg.remove(&resp_frame.request_id) {
                let _ = tx.send(Ok(resp_frame.response));
            }
        }
        alive_bg.store(false, Ordering::Release);
        let keys: Vec<u64> = pending_bg.iter().map(|e| *e.key()).collect();
        for k in keys {
            if let Some((_, tx)) = pending_bg.remove(&k) {
                let _ = tx.send(Err(ApiError::sandbox_failed(format!(
                    "chronus session '{sid_bg}' IPC disconnected unexpectedly"
                ))));
            }
        }
    });

    ChronusSessionHandle {
        session_id,
        chronus_pid,
        shared_pgids,
        cancel,
        inproc_exec_cancel,
        exec_lock: AsyncMutex::new(()),
        writer: AsyncMutex::new(writer),
        pending,
        next_req_id: AtomicU64::new(0),
        alive,
        reap_done: AsyncMutex::new(Some(done_rx)),
    }
}
