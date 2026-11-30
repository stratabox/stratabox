//! `aether` in-sandbox session multiplexer and transport daemon.
//!
//! Routes multiplexed RPC frames from `edge` over `AF_UNIX`, pre-bound `--listen-fd`, `AF_VSOCK`,
//! TCP, or `virtio-serial` to per-session [`crate::chronus::ChronusWorker`] instances connected
//! over `SOCK_CLOEXEC` socketpairs. Request-ID correlation allows concurrent `StreamPoll`,
//! `StreamInput`, `FileOp`, and `HttpProxy` calls to pipeline without head-of-line blocking.

mod dispatch;
mod listeners;
mod rebind;
mod session;

pub use listeners::serve_aether_vsock_any;
pub use session::{AetherConfig, ChronusSessionHandle, ChronusSpawnMode};

use crate::chronus::BoundedCommandLog;
use crate::http_proxy::SandboxHttpProxy;
use crate::reaper::{kill_session_tree_async, spawn_zombie_reaper, ChildTracker};
use dashmap::DashMap;
use parking_lot::{Mutex, RwLock};
use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;
use stratabox_proto::ApiResult;
use tokio::sync::Mutex as AsyncMutex;
use tokio_util::sync::CancellationToken;

const MAX_AETHER_COMMAND_LOG_ENTRIES: usize = 2048;

/// Multiplexing session proxy inside each stateful sandbox (`Container`, `MicroVm`, `FullVm`).
pub struct AetherServer {
    config: AetherConfig,
    env_overrides: RwLock<BTreeMap<String, String>>,
    sessions: DashMap<String, Arc<ChronusSessionHandle>>,
    session_spawn_lock: AsyncMutex<()>,
    stream_owners: Arc<DashMap<String, String>>,
    pty_pgids: Arc<Mutex<HashSet<i32>>>,
    command_log: Mutex<BoundedCommandLog>,
    http_proxy: SandboxHttpProxy,
    child_tracker: ChildTracker,
    shutdown_token: CancellationToken,
}

impl AetherServer {
    pub fn new(config: AetherConfig) -> ApiResult<Arc<Self>> {
        let child_tracker = ChildTracker::new();
        if config.enable_reaper || std::process::id() == 1 {
            let _ = spawn_zombie_reaper(true, child_tracker.clone());
        }
        let http_proxy = SandboxHttpProxy::new()?;
        Ok(Arc::new(Self {
            config,
            env_overrides: RwLock::new(BTreeMap::new()),
            sessions: DashMap::new(),
            session_spawn_lock: AsyncMutex::new(()),
            stream_owners: Arc::new(DashMap::new()),
            pty_pgids: Arc::new(Mutex::new(HashSet::new())),
            command_log: Mutex::new(BoundedCommandLog::new(MAX_AETHER_COMMAND_LOG_ENTRIES)),
            http_proxy,
            child_tracker,
            shutdown_token: CancellationToken::new(),
        }))
    }

    pub fn shutdown_token(&self) -> CancellationToken {
        self.shutdown_token.clone()
    }

    pub fn active_session_count(&self) -> usize {
        self.sessions.iter().filter(|e| e.value().is_alive()).count()
    }

    /// Number of interactive stream routes currently tracked in `stream_owners`.
    pub fn tracked_stream_count(&self) -> usize {
        self.stream_owners.len()
    }

    /// Number of active dedicated PTY process groups currently tracked by `AetherServer`.
    pub fn active_pty_count(&self) -> usize {
        self.pty_pgids.lock().len()
    }

    /// Close and `SIGKILL` all active `chronus` sessions and dedicated PTY process groups.
    pub async fn close_all_sessions(&self) -> usize {
        let keys: Vec<String> = self.sessions.iter().map(|e| e.key().clone()).collect();
        self.stream_owners.clear();
        let mut total_killed = 0usize;
        for sid in keys {
            if let Some((_, handle)) = self.sessions.remove(&sid) {
                total_killed += handle.close_and_kill().await;
            }
        }
        let pty_pgids: Vec<i32> = self.pty_pgids.lock().drain().collect();
        if !pty_pgids.is_empty() {
            total_killed += kill_session_tree_async(None, &pty_pgids).await;
        }
        total_killed
    }
}
