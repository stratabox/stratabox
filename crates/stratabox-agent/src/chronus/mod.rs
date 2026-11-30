//! `chronus` stateful per-session execution worker inside a StrataBox sandbox.
//!
//! Each [`ChronusWorker`] owns one shell session (`cwd`, exported `env`, bounded `command_log`,
//! and interactive streams). Foreground `Exec` requests serialize on `exec_serial_lock` so
//! directory and environment changes apply in deterministic order, while `StreamInput`,
//! `StreamPoll`, `FileOp`, and `HttpProxy` proceed concurrently. Every spawned command runs in
//! its own process group (`setpgid(0, 0)`) and is tracked in `tracked_pgids` so timeouts and
//! `CloseSession` terminate entire descendant process trees.

mod command_log;
mod exec;
mod passwd;
mod pipes;
pub(crate) mod pty;
mod shell;
mod stream;

pub use command_log::effective_replay_key;
pub(crate) use command_log::{BoundedCommandLog, MAX_SESSION_COMMAND_LOG_ENTRIES};
pub use shell::select_shell;

use crate::fs_ops::{download_tar, handle_file_op};
use crate::http_proxy::SandboxHttpProxy;
use crate::reaper::{
    kill_session_tree, kill_session_tree_async, set_cloexec, set_non_dumpable, spawn_zombie_reaper,
    ChildTracker,
};
use dashmap::DashMap;
use parking_lot::Mutex;
use shell::resolve_user;
use std::collections::{BTreeMap, HashSet};
use std::io;
use std::os::fd::FromRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use stratabox_proto::{
    read_rpc_request, write_rpc_response, AetherRpcRequest, AetherRpcResponse, ApiResult,
    CloseSessionResponse,
};
use stream::InteractiveStream;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{watch, Mutex as AsyncMutex};
use tokio_util::sync::CancellationToken;

#[derive(Debug, Clone)]
pub struct ChronusConfig {
    pub session_id: String,
    pub init_user: Option<String>,
    pub default_cwd: Option<PathBuf>,
    pub initial_env: Option<BTreeMap<String, String>>,
    /// Enable `PR_SET_CHILD_SUBREAPER` when running as a dedicated `chronus` process.
    pub enable_subreaper: bool,
}

impl Default for ChronusConfig {
    fn default() -> Self {
        Self {
            session_id: stratabox_proto::DEFAULT_SESSION_ID.to_string(),
            init_user: None,
            default_cwd: None,
            initial_env: None,
            enable_subreaper: false,
        }
    }
}

#[derive(Debug, Clone)]
struct SessionShellState {
    cwd: PathBuf,
    env: BTreeMap<String, String>,
}

/// Stateful per-session worker implementing shell `Exec`, interactive streams, native file I/O,
/// and localhost HTTP proxying.
pub struct ChronusWorker {
    session_id: String,
    init_user: Option<String>,
    shell_state: Mutex<SessionShellState>,
    exec_serial_lock: AsyncMutex<()>,
    exec_cancel_tx: watch::Sender<u64>,
    command_log: Mutex<BoundedCommandLog>,
    streams: Arc<DashMap<String, Arc<InteractiveStream>>>,
    tracked_pgids: Arc<Mutex<HashSet<i32>>>,
    child_tracker: ChildTracker,
    http_proxy: SandboxHttpProxy,
    cancel: CancellationToken,
    stream_counter: AtomicU64,
}

impl ChronusWorker {
    pub fn new(config: ChronusConfig) -> ApiResult<Arc<Self>> {
        Self::with_shared_pgids(
            config,
            Arc::new(Mutex::new(HashSet::new())),
            ChildTracker::new(),
            CancellationToken::new(),
        )
    }

    pub fn with_shared_pgids(
        config: ChronusConfig,
        tracked_pgids: Arc<Mutex<HashSet<i32>>>,
        child_tracker: ChildTracker,
        cancel: CancellationToken,
    ) -> ApiResult<Arc<Self>> {
        let resolved_init_user = resolve_user(config.init_user.as_deref())?;

        let initial_cwd = config
            .default_cwd
            .filter(|p| p.is_dir())
            .or_else(|| {
                let cur = std::env::current_dir().ok()?;
                // Start in `/` if the daemon inherited `/root` (`0700`) while `init_user` is unprivileged.
                if let Some(ref u) = resolved_init_user {
                    if u.uid != 0 && cur == Path::new("/root") {
                        return Some(PathBuf::from("/"));
                    }
                }
                Some(cur)
            })
            .unwrap_or_else(|| PathBuf::from("/"));

        let has_custom_env = config.initial_env.is_some();
        let mut env = config.initial_env.unwrap_or_else(|| {
            std::env::vars()
                .filter(|(k, _)| !k.starts_with("__STRATABOX_"))
                .collect()
        });
        env.entry("PATH".to_string()).or_insert_with(|| {
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string()
        });
        if !has_custom_env {
            if let Some(ref u) = resolved_init_user {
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
        } else if let Some(ref u) = resolved_init_user {
            if u.uid != 0
                && u.home.is_none()
                && env.get("HOME").map(String::as_str) == Some("/root")
            {
                env.insert("HOME".to_string(), "/tmp".to_string());
            }
        }

        let http_proxy = SandboxHttpProxy::new()?;

        if config.enable_subreaper {
            let _ = spawn_zombie_reaper(true, child_tracker.clone());
        }

        let (exec_cancel_tx, _rx) = watch::channel(0u64);

        Ok(Arc::new(Self {
            session_id: config.session_id,
            init_user: config.init_user,
            shell_state: Mutex::new(SessionShellState {
                cwd: initial_cwd,
                env,
            }),
            exec_serial_lock: AsyncMutex::new(()),
            exec_cancel_tx,
            command_log: Mutex::new(BoundedCommandLog::new(MAX_SESSION_COMMAND_LOG_ENTRIES)),
            streams: Arc::new(DashMap::new()),
            tracked_pgids,
            child_tracker,
            http_proxy,
            cancel,
            stream_counter: AtomicU64::new(0),
        }))
    }

    /// Signal any currently running foreground `Exec` command in this worker to abort and kill
    /// its process group (`-cmd_pgid`) without closing the session itself.
    pub fn cancel_current_exec(&self) {
        self.exec_cancel_tx
            .send_modify(|epoch| *epoch = epoch.wrapping_add(1));
    }

    /// Clone the watch sender used to cancel an in-flight `Exec` in `aether` in-process mode.
    pub fn exec_cancel_sender(&self) -> watch::Sender<u64> {
        self.exec_cancel_tx.clone()
    }

    /// Number of stream entries currently retained in `self.streams`.
    pub fn active_stream_count(&self) -> usize {
        self.streams.len()
    }

    /// Spawn a `SIGUSR1` listener (for standalone subprocess `chronus` workers) that aborts the
    /// currently running `Exec` command when `aether` detects a client EOF mid-`Exec`.
    pub fn spawn_sigusr1_cancel_listener(self: &Arc<Self>) -> Option<tokio::task::JoinHandle<()>> {
        let mut sigusr1 =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::user_defined1()).ok()?;
        let weak = Arc::downgrade(self);
        let cancel = self.cancel.clone();
        Some(tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    maybe = sigusr1.recv() => {
                        if maybe.is_none() {
                            break;
                        }
                        let Some(worker) = weak.upgrade() else {
                            break;
                        };
                        worker.cancel_current_exec();
                    }
                }
            }
        }))
    }

    pub fn current_cwd(&self) -> PathBuf {
        self.shell_state.lock().cwd.clone()
    }

    pub fn tracked_pgids(&self) -> Vec<i32> {
        self.tracked_pgids.lock().iter().copied().collect()
    }

    /// Terminate all active and background process groups spawned within this session.
    pub fn kill_all_processes(&self) -> usize {
        self.cancel.cancel();
        let pgids = self.tracked_pgids();
        let killed = kill_session_tree(None, &pgids);
        self.tracked_pgids.lock().clear();
        killed
    }

    /// Async variant of [`Self::kill_all_processes`] that avoids blocking Tokio worker threads.
    pub async fn kill_all_processes_async(&self) -> usize {
        self.cancel.cancel();
        let pgids = self.tracked_pgids();
        let killed = kill_session_tree_async(None, &pgids).await;
        self.tracked_pgids.lock().clear();
        killed
    }

    /// Serve multiplexed `RpcRequestFrame` messages over `stream` until peer EOF or `Shutdown`.
    pub async fn serve_stream<S>(self: Arc<Self>, stream: S) -> io::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (mut reader, writer) = tokio::io::split(stream);
        let writer = Arc::new(AsyncMutex::new(writer));
        let shutdown_local = CancellationToken::new();

        loop {
            let next_frame = tokio::select! {
                _ = self.cancel.cancelled() => break,
                _ = shutdown_local.cancelled() => break,
                res = read_rpc_request(&mut reader) => res,
            };

            let frame = match next_frame {
                Ok(Some(f)) => f,
                Ok(None) => break,
                Err(e) => {
                    tracing::debug!(session_id = %self.session_id, error = %e, "chronus IPC read ended");
                    break;
                }
            };

            let worker = Arc::clone(&self);
            let writer_clone = Arc::clone(&writer);
            let shutdown_trigger = shutdown_local.clone();

            tokio::spawn(async move {
                let is_shutdown = matches!(
                    frame.request,
                    AetherRpcRequest::Shutdown | AetherRpcRequest::CloseSession { .. }
                );
                let resp = worker.handle_rpc(frame.request).await;
                let mut w = writer_clone.lock().await;
                let _ = write_rpc_response(&mut *w, frame.request_id, resp).await;
                drop(w);
                if is_shutdown {
                    shutdown_trigger.cancel();
                }
            });
        }

        // Terminate any remaining child or grandchild processes when the session worker exits.
        self.kill_all_processes_async().await;
        Ok(())
    }

    /// Dispatch a single `AetherRpcRequest` inside this session worker.
    pub async fn handle_rpc(self: &Arc<Self>, req: AetherRpcRequest) -> AetherRpcResponse {
        match req {
            AetherRpcRequest::Ping => AetherRpcResponse::Pong {
                pid: std::process::id(),
                active_sessions: 1,
            },
            AetherRpcRequest::Exec(exec_req) => match self.exec_command(exec_req).await {
                Ok(resp) => AetherRpcResponse::Exec(resp),
                Err(err) => AetherRpcResponse::Error(err),
            },
            AetherRpcRequest::StreamStart(start_req) => match self.stream_start(start_req).await {
                Ok(resp) => AetherRpcResponse::StreamStart(resp),
                Err(err) => AetherRpcResponse::Error(err),
            },
            AetherRpcRequest::StreamInput(in_req) => match self.stream_input(in_req).await {
                Ok(resp) => AetherRpcResponse::StreamInput(resp),
                Err(err) => AetherRpcResponse::Error(err),
            },
            AetherRpcRequest::StreamPoll(poll_req) => match self.stream_poll(poll_req).await {
                Ok(resp) => AetherRpcResponse::StreamPoll(resp),
                Err(err) => AetherRpcResponse::Error(err),
            },
            AetherRpcRequest::StreamKill(kill_req) => match self.stream_kill(kill_req).await {
                Ok(resp) => AetherRpcResponse::StreamKill(resp),
                Err(err) => AetherRpcResponse::Error(err),
            },
            AetherRpcRequest::FileOp { req: fop, .. } => {
                let cwd = self.current_cwd();
                match handle_file_op(fop, &cwd).await {
                    Ok(resp) => AetherRpcResponse::FileOp(resp),
                    Err(err) => AetherRpcResponse::Error(err),
                }
            }
            AetherRpcRequest::DownloadTar { source_dir } => {
                let cwd = self.current_cwd();
                match download_tar(&source_dir, &cwd).await {
                    Ok(resp) => AetherRpcResponse::DownloadTar {
                        tar_b64: resp.tar_b64,
                        file_count: resp.file_count,
                        total_bytes: resp.total_bytes,
                    },
                    Err(err) => AetherRpcResponse::Error(err),
                }
            }
            AetherRpcRequest::HttpProxy { req: hreq, .. } => {
                match self.http_proxy.execute(hreq).await {
                    Ok(resp) => AetherRpcResponse::HttpProxy(resp),
                    Err(err) => AetherRpcResponse::Error(err),
                }
            }
            AetherRpcRequest::PtySessionStart(_)
            | AetherRpcRequest::TcpTunnel { .. }
            | AetherRpcRequest::FileReadRaw { .. }
            | AetherRpcRequest::FileWriteRaw { .. }
            | AetherRpcRequest::BatchWriteTarRaw { .. }
            | AetherRpcRequest::DownloadTarRaw { .. } => {
                AetherRpcResponse::Error(stratabox_proto::ApiError::invalid_argument(
                    "streaming PTY, TCP tunnel, and raw binary trailer RPCs require an Aether stream",
                ))
            }
            AetherRpcRequest::RebindSandboxContext { env_overrides, .. } => {
                if !env_overrides.is_empty() {
                    let mut state = self.shell_state.lock();
                    for (k, v) in env_overrides {
                        state.env.insert(k, v);
                    }
                }
                AetherRpcResponse::SandboxContextRebound
            }
            AetherRpcRequest::CloseSession { session_id } => {
                self.command_log.lock().clear();
                let killed = self.kill_all_processes_async().await;
                AetherRpcResponse::CloseSession(CloseSessionResponse {
                    session_id,
                    closed: true,
                    killed_processes: killed,
                })
            }
            AetherRpcRequest::Shutdown => {
                self.command_log.lock().clear();
                self.kill_all_processes_async().await;
                AetherRpcResponse::ShutdownAck
            }
        }
    }
}

/// Entrypoint for standalone `stratabox-agent chronus --session-id <id> --ipc-fd <fd>` child process.
pub async fn run_chronus_on_fd(raw_ipc_fd: i32, mut config: ChronusConfig) -> anyhow::Result<()> {
    // Mark `chronus` non-dumpable (`PR_SET_DUMPABLE = 0`) and set `FD_CLOEXEC` on the inherited
    // IPC socket before spawning any user commands so untrusted processes without `CAP_SYS_PTRACE`
    // cannot inspect `/proc/<pid>/fd/*` or inherit the control channel.
    let _ = set_non_dumpable();
    set_cloexec(raw_ipc_fd)?;
    config.enable_subreaper = true;

    // SAFETY: `raw_ipc_fd` is the inherited Unix stream socketpair endpoint passed by `aether`.
    let std_stream = unsafe { std::os::unix::net::UnixStream::from_raw_fd(raw_ipc_fd) };
    std_stream.set_nonblocking(true)?;
    let tokio_stream = tokio::net::UnixStream::from_std(std_stream)?;

    let worker = ChronusWorker::new(config)
        .map_err(|e| anyhow::anyhow!("failed initializing chronus worker: {e}"))?;
    let cancel_listener = worker.spawn_sigusr1_cancel_listener();
    let serve_res = worker.serve_stream(tokio_stream).await;
    if let Some(handle) = cancel_listener {
        handle.abort();
    }
    serve_res?;
    Ok(())
}
