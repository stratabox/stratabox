//! Per-sandbox state record, lifecycle mutex, Aether connection pool, and RAII transition guards.
//!
//! Strict locking hierarchy (acyclic, zero sync locks held across `.await`):
//! 1. `lifecycle_lock` (`tokio::sync::Mutex<()>`): async mutex serializing state transitions.
//! 2. `ops_drained_notify` (`tokio::sync::Notify`): woken when `in_flight_ops` drops to `0`.
//! 3. `runtime_state` (`parking_lot::Mutex<RuntimeState>`): linearizable sync gate unifying
//!    `(state, lifecycle_gen, pausing, in_flight_ops)`, never held across `.await`.
//! 4. `network_policy`, `idle_streams`, `command_log.store` (`parking_lot` sync locks): leaf locks.
//! 5. `command_log` per-key singleflight locks (`tokio::sync::Mutex<()>`).

mod lifecycle_gate;
mod persistence;

#[cfg(test)]
mod tests;

pub(crate) use lifecycle_gate::{
    ActiveOpGuard, ActiveStreamGuard, FastAcquireOutcome, FastLiveAcquireOutcome, PausingGuard,
};
pub use persistence::{
    write_persisted_state_atomic, PersistedSandboxState, SANDBOX_STATE_FILE_NAME,
    SANDBOX_STATE_TMP_FILE_NAME,
};

use crate::command_log::CommandLog;
use lifecycle_gate::RuntimeState;
use parking_lot::{Mutex, RwLock};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use stratabox_proto::{
    now_epoch_ms, AetherEndpoint, BackendKind, BoxedAetherStream, CreateSandboxRequest, GpuMode,
    MountedRootfs, QoSClass, SandboxId, SandboxInfo, SandboxState, SpawnedSandbox,
};
use tokio::sync::Notify;

const MAX_POOLED_AETHER_STREAMS: usize = 8;

/// Live state and runtime handles for one node-hosted sandbox.
pub struct SandboxRecord {
    pub sandbox_id: SandboxId,
    pub edge_id: String,
    pub backend: BackendKind,
    pub project_id: String,
    pub task_id: Option<String>,
    pub qos_class: QoSClass,
    pub gpu_mode: GpuMode,
    pub memory_limit_mb: u64,
    pub cpu_cores_limit: u32,
    pub(crate) reserved_vcpus: u32,
    pub ttl_running_stop: u64,
    pub ttl_max_lifetime: u64,
    pub idle_auto_pause_ms: Option<u64>,
    pub init_user: String,
    pub base_layer: Option<String>,
    pub workspace_layers: Vec<String>,
    pub toolkit_layers: Vec<String>,
    pub knowledge_cutoff: Option<String>,
    pub blocked_repos: Vec<String>,
    pub created_at_ms: u64,
    pub(crate) last_active_at_ms: AtomicU64,
    pub(crate) admission_released: AtomicBool,
    pub(crate) pause_count: AtomicU64,
    pub(crate) auto_pause_count: AtomicU64,
    pub(crate) resume_count: AtomicU64,
    pub(crate) auto_resume_count: AtomicU64,
    pub(crate) reclaimed_bytes: AtomicU64,
    pub(crate) last_pause_reclaimed_bytes: AtomicU64,
    pub(crate) paused_since_ms: AtomicU64,
    pub(crate) total_paused_ms: AtomicU64,
    pub(super) terminal_since_ms: AtomicU64,
    pub(super) active_streams: AtomicUsize,
    pub(crate) host_runtime_dir: PathBuf,
    runtime_state: Mutex<RuntimeState>,
    pub(super) ops_drained_notify: Notify,
    pub(super) state_changed_notify: Notify,
    pub(super) network_policy: RwLock<(BTreeMap<String, bool>, Vec<String>)>,
    pub(super) request: RwLock<CreateSandboxRequest>,
    pub(super) pid: RwLock<Option<u32>>,
    pub(super) cgroup_path: RwLock<Option<PathBuf>>,
    pub(super) allocated_gpus: RwLock<Vec<String>>,
    pub(super) rootfs: RwLock<Option<MountedRootfs>>,
    pub(super) aether_endpoint: RwLock<Option<AetherEndpoint>>,
    pub(super) restore_mode: RwLock<Option<String>>,
    pub(super) persist_lock: Mutex<()>,
    idle_streams: Mutex<Vec<BoxedAetherStream>>,
    pub(crate) lifecycle_lock: tokio::sync::Mutex<()>,
    pub(crate) command_log: CommandLog,
}

impl SandboxRecord {
    pub(crate) fn new_creating(
        sandbox_id: SandboxId,
        edge_id: String,
        req: &CreateSandboxRequest,
        host_runtime_dir: PathBuf,
    ) -> Arc<Self> {
        let now = now_epoch_ms();
        Arc::new(Self {
            sandbox_id,
            edge_id,
            backend: req.backend,
            project_id: req.project_id.clone().unwrap_or_else(|| "root".to_string()),
            task_id: req.task_id.clone(),
            qos_class: req.qos_class,
            gpu_mode: req.gpu_mode,
            memory_limit_mb: req.memory_limit_mb,
            cpu_cores_limit: req.cpu_cores_limit,
            reserved_vcpus: req.effective_cpu_cores_ceil(),
            ttl_running_stop: req.ttl_running_stop,
            ttl_max_lifetime: req.ttl_max_lifetime,
            idle_auto_pause_ms: req.idle_auto_pause_ms,
            init_user: req.init_user.clone(),
            base_layer: req.effective_base_layer().map(str::to_string),
            workspace_layers: req.workspace_layers.clone(),
            toolkit_layers: req.toolkit_layers.clone(),
            knowledge_cutoff: req.knowledge_cutoff.clone(),
            blocked_repos: req.blocked_repos.clone(),
            created_at_ms: now,
            last_active_at_ms: AtomicU64::new(now),
            admission_released: AtomicBool::new(false),
            pause_count: AtomicU64::new(0),
            auto_pause_count: AtomicU64::new(0),
            resume_count: AtomicU64::new(0),
            auto_resume_count: AtomicU64::new(0),
            reclaimed_bytes: AtomicU64::new(0),
            last_pause_reclaimed_bytes: AtomicU64::new(0),
            paused_since_ms: AtomicU64::new(0),
            total_paused_ms: AtomicU64::new(0),
            terminal_since_ms: AtomicU64::new(0),
            active_streams: AtomicUsize::new(0),
            host_runtime_dir,
            runtime_state: Mutex::new(RuntimeState {
                state: SandboxState::Creating,
                lifecycle_gen: 0,
                pausing: false,
                in_flight_ops: 0,
            }),
            ops_drained_notify: Notify::new(),
            state_changed_notify: Notify::new(),
            network_policy: RwLock::new((
                req.network_rules.clone(),
                req.custom_network_allowlist.clone(),
            )),
            request: RwLock::new(req.clone()),
            pid: RwLock::new(None),
            cgroup_path: RwLock::new(None),
            allocated_gpus: RwLock::new(Vec::new()),
            rootfs: RwLock::new(None),
            aether_endpoint: RwLock::new(None),
            restore_mode: RwLock::new(None),
            persist_lock: Mutex::new(()),
            idle_streams: Mutex::new(Vec::new()),
            lifecycle_lock: tokio::sync::Mutex::new(()),
            command_log: CommandLog::default(),
        })
    }

    /// Record mounted rootfs immediately upon `prepare_rootfs` completion so timeout/cancellation
    /// cleanup can never leak mounts if `runtime.spawn` hangs or fails.
    pub(crate) fn set_rootfs(&self, rootfs: Option<MountedRootfs>) {
        *self.rootfs.write() = rootfs;
    }

    /// Atomically take and clear any mounted rootfs so cleanup executes at most once.
    pub(crate) fn take_rootfs(&self) -> Option<MountedRootfs> {
        self.rootfs.write().take()
    }

    pub(crate) fn set_aether_endpoint(&self, endpoint: AetherEndpoint) {
        *self.aether_endpoint.write() = Some(endpoint);
    }

    pub(crate) fn set_request(&self, req: CreateSandboxRequest) {
        *self.request.write() = req;
    }

    pub(crate) fn set_spawned_metadata(&self, spawned: &SpawnedSandbox) {
        *self.pid.write() = spawned.pid;
        *self.cgroup_path.write() = spawned.cgroup_path.clone();
        if let Some(ref rf) = spawned.rootfs {
            *self.rootfs.write() = Some(rf.clone());
        }
        self.set_aether_endpoint(spawned.aether_endpoint.clone());
    }

    pub(crate) fn set_pid(&self, pid: Option<u32>) {
        *self.pid.write() = pid;
    }

    pub fn pid(&self) -> Option<u32> {
        *self.pid.read()
    }

    pub fn cgroup_path(&self) -> Option<PathBuf> {
        self.cgroup_path.read().clone()
    }

    pub fn state_file_path(&self) -> PathBuf {
        self.host_runtime_dir.join(SANDBOX_STATE_FILE_NAME)
    }

    pub(crate) fn set_allocated_gpus(&self, gpus: Vec<String>) {
        *self.allocated_gpus.write() = gpus;
    }

    pub(crate) fn set_restore_mode(&self, mode: Option<String>) {
        *self.restore_mode.write() = mode;
    }

    pub(crate) fn rootfs(&self) -> Option<MountedRootfs> {
        self.rootfs.read().clone()
    }

    pub(crate) fn aether_endpoint(&self) -> Option<AetherEndpoint> {
        self.aether_endpoint.read().clone()
    }

    pub(crate) fn pop_idle_stream(&self) -> Option<BoxedAetherStream> {
        self.idle_streams.lock().pop()
    }

    pub(crate) fn push_idle_stream(&self, stream: BoxedAetherStream) {
        let mut pool = self.idle_streams.lock();
        if pool.len() < MAX_POOLED_AETHER_STREAMS {
            pool.push(stream);
        }
    }

    pub(crate) fn clear_idle_streams(&self) {
        self.idle_streams.lock().clear();
    }

    pub(crate) fn update_network_policy(
        &self,
        rules: BTreeMap<String, bool>,
        allowlist: Vec<String>,
    ) {
        *self.network_policy.write() = (rules.clone(), allowlist.clone());
        {
            let mut req = self.request.write();
            req.network_rules = rules;
            req.custom_network_allowlist = allowlist;
        }
        if matches!(self.state(), SandboxState::Running | SandboxState::Paused) {
            let _ = self.persist_state_blocking();
        }
    }

    /// Refresh `last_active_at_ms` to the current epoch timestamp (resets `ttl_running_stop`).
    pub(crate) fn touch_active(&self) {
        self.last_active_at_ms
            .store(now_epoch_ms(), Ordering::Release);
    }

    pub fn last_active_ms(&self) -> u64 {
        self.last_active_at_ms.load(Ordering::Acquire)
    }

    /// Record entry into `SandboxState::Paused` with the physical `cgroup_reclaimed_bytes`.
    pub(crate) fn begin_pause_interval(&self, reclaimed_bytes: u64, now_ms: u64, is_auto: bool) {
        self.pause_count.fetch_add(1, Ordering::Relaxed);
        if is_auto {
            self.auto_pause_count.fetch_add(1, Ordering::Relaxed);
        }
        self.reclaimed_bytes
            .fetch_add(reclaimed_bytes, Ordering::Relaxed);
        self.last_pause_reclaimed_bytes
            .store(reclaimed_bytes, Ordering::Release);
        self.paused_since_ms.store(now_ms.max(1), Ordering::Release);
    }

    /// Close an active pause interval (if currently paused), folding elapsed milliseconds into
    /// `total_paused_ms` and returning `(elapsed_ms, reclaimed_bytes * elapsed_ms)`.
    pub(crate) fn finish_pause_interval(&self, now_ms: u64) -> (u64, u128) {
        let reclaimed = self.last_pause_reclaimed_bytes.load(Ordering::Acquire);
        let paused_since = self.paused_since_ms.swap(0, Ordering::AcqRel);
        if paused_since == 0 {
            return (0, 0);
        }
        self.last_pause_reclaimed_bytes.store(0, Ordering::Release);
        let elapsed_ms = now_ms.saturating_sub(paused_since);
        self.total_paused_ms.fetch_add(elapsed_ms, Ordering::AcqRel);
        let byte_ms = u128::from(reclaimed) * u128::from(elapsed_ms);
        (elapsed_ms, byte_ms)
    }

    /// Cumulative milliseconds spent in `PAUSED` state, including the live elapsed duration if paused.
    pub fn current_total_paused_ms(&self, now_ms: u64) -> u64 {
        let paused_since = self.paused_since_ms.load(Ordering::Acquire);
        let completed = self.total_paused_ms.load(Ordering::Acquire);
        if paused_since > 0 {
            completed.saturating_add(now_ms.saturating_sub(paused_since))
        } else {
            completed
        }
    }

    /// Live `(reclaimed_bytes * elapsed_ms)` for an ongoing pause interval (`0` if not paused).
    pub fn live_paused_byte_ms(&self, now_ms: u64) -> u128 {
        let paused_since = self.paused_since_ms.load(Ordering::Acquire);
        if paused_since == 0 {
            return 0;
        }
        let reclaimed = self.last_pause_reclaimed_bytes.load(Ordering::Acquire);
        u128::from(reclaimed) * u128::from(now_ms.saturating_sub(paused_since))
    }

    pub fn to_sandbox_info(&self) -> SandboxInfo {
        let (network_rules, custom_network_allowlist) = self.network_policy.read().clone();
        let now = now_epoch_ms();
        SandboxInfo {
            sandbox_id: self.sandbox_id.clone(),
            edge_id: self.edge_id.clone(),
            backend: self.backend,
            state: self.state(),
            project_id: self.project_id.clone(),
            task_id: self.task_id.clone(),
            qos_class: self.qos_class,
            gpu_mode: self.gpu_mode,
            allocated_gpus: self.allocated_gpus.read().clone(),
            memory_limit_mb: self.memory_limit_mb,
            cpu_cores_limit: self.cpu_cores_limit,
            ttl_running_stop: self.ttl_running_stop,
            ttl_max_lifetime: self.ttl_max_lifetime,
            init_user: self.request.read().init_user.clone(),
            base_layer: self.base_layer.clone(),
            workspace_layers: self.workspace_layers.clone(),
            toolkit_layers: self.toolkit_layers.clone(),
            network_rules,
            custom_network_allowlist,
            knowledge_cutoff: self.knowledge_cutoff.clone(),
            blocked_repos: self.blocked_repos.clone(),
            created_at_ms: self.created_at_ms,
            last_active_at_ms: self.last_active_ms(),
            idle_auto_pause_ms: self.idle_auto_pause_ms,
            pause_count: self.pause_count.load(Ordering::Acquire),
            auto_pause_count: self.auto_pause_count.load(Ordering::Acquire),
            resume_count: self.resume_count.load(Ordering::Acquire),
            auto_resume_count: self.auto_resume_count.load(Ordering::Acquire),
            reclaimed_bytes: self.reclaimed_bytes.load(Ordering::Acquire),
            total_paused_ms: self.current_total_paused_ms(now),
            restore_mode: self.restore_mode.read().clone(),
        }
    }
}
