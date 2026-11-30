//! Durable atomic `state.json` persistence and `SandboxRecord::from_persisted` reconstruction
//! for zero-downtime `EdgeDaemon` hot upgrades.

use super::lifecycle_gate::RuntimeState;
use super::SandboxRecord;
use crate::command_log::CommandLog;
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use stratabox_proto::{
    now_epoch_ms, AetherEndpoint, ApiError, ApiResult, CreateSandboxRequest, MountedRootfs,
    SandboxId, SandboxState,
};
use tokio::sync::Notify;

pub const SANDBOX_STATE_FILE_NAME: &str = "state.json";
pub const SANDBOX_STATE_TMP_FILE_NAME: &str = ".state.json.tmp";

/// Durable per-sandbox metadata persisted atomically at
/// `{runtime_base_dir}/sandboxes/{sandbox_id}/state.json` so `EdgeDaemon` can re-adopt live or
/// paused sandboxes across hot upgrades and crashes without restarting workloads.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedSandboxState {
    pub sandbox_id: SandboxId,
    pub edge_id: String,
    pub request: CreateSandboxRequest,
    pub state: SandboxState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aether_endpoint: Option<AetherEndpoint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgroup_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rootfs: Option<MountedRootfs>,
    pub created_at_ms: u64,
    pub last_active_at_ms: u64,
    #[serde(default)]
    pub pause_count: u64,
    #[serde(default)]
    pub auto_pause_count: u64,
    #[serde(default)]
    pub resume_count: u64,
    #[serde(default)]
    pub auto_resume_count: u64,
    #[serde(default)]
    pub reclaimed_bytes: u64,
    #[serde(default)]
    pub last_pause_reclaimed_bytes: u64,
    #[serde(default)]
    pub paused_since_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_paused_ms: Option<u64>,
    #[serde(default)]
    pub total_paused_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restore_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allocated_gpus: Vec<String>,
    #[serde(default)]
    pub persisted_at_ms: u64,
}

/// Atomically serialize `state` to `<sandbox_dir>/.state.json.tmp`, `fsync` the file, and
/// `rename(2)` over `<sandbox_dir>/state.json` (plus parent directory `fsync`).
pub fn write_persisted_state_atomic(
    sandbox_dir: &Path,
    state: &PersistedSandboxState,
) -> ApiResult<()> {
    fs::create_dir_all(sandbox_dir).map_err(|e| {
        ApiError::internal(format!(
            "failed creating sandbox runtime dir {}: {e}",
            sandbox_dir.display()
        ))
    })?;
    let payload = serde_json::to_vec_pretty(state)
        .map_err(|e| ApiError::internal(format!("failed serializing state.json: {e}")))?;
    let tmp_path = sandbox_dir.join(SANDBOX_STATE_TMP_FILE_NAME);
    let final_path = sandbox_dir.join(SANDBOX_STATE_FILE_NAME);

    let write_res: std::io::Result<()> = (|| {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp_path)?;
        f.write_all(&payload)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp_path, &final_path)?;
        if let Ok(dir_fd) = File::open(sandbox_dir) {
            let _ = dir_fd.sync_all();
        }
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(ApiError::internal(format!(
            "failed atomically writing {}: {err}",
            final_path.display()
        )));
    }
    Ok(())
}

impl SandboxRecord {
    /// Reconstruct a live (`Running` or `Paused`) [`SandboxRecord`] from on-disk `state.json`.
    pub(crate) fn from_persisted(
        persisted: &PersistedSandboxState,
        edge_id: String,
        host_runtime_dir: PathBuf,
    ) -> Arc<Self> {
        let now = now_epoch_ms();
        let req = &persisted.request;
        let (completed_paused_ms, paused_since_ms) = if persisted.state == SandboxState::Paused {
            match persisted.completed_paused_ms {
                Some(done) => {
                    let since = if persisted.paused_since_ms > 0 {
                        persisted.paused_since_ms
                    } else {
                        persisted.persisted_at_ms.max(now).max(1)
                    };
                    (done, since)
                }
                None => {
                    let since = if persisted.paused_since_ms > 0 {
                        persisted.paused_since_ms
                    } else {
                        now.max(1)
                    };
                    (persisted.total_paused_ms, since)
                }
            }
        } else {
            (
                persisted
                    .completed_paused_ms
                    .unwrap_or(persisted.total_paused_ms),
                0,
            )
        };

        Arc::new(Self {
            sandbox_id: persisted.sandbox_id.clone(),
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
            created_at_ms: persisted.created_at_ms,
            last_active_at_ms: AtomicU64::new(persisted.last_active_at_ms.max(1)),
            admission_released: AtomicBool::new(false),
            pause_count: AtomicU64::new(persisted.pause_count),
            auto_pause_count: AtomicU64::new(persisted.auto_pause_count),
            resume_count: AtomicU64::new(persisted.resume_count),
            auto_resume_count: AtomicU64::new(persisted.auto_resume_count),
            reclaimed_bytes: AtomicU64::new(persisted.reclaimed_bytes),
            last_pause_reclaimed_bytes: AtomicU64::new(persisted.last_pause_reclaimed_bytes),
            paused_since_ms: AtomicU64::new(paused_since_ms),
            total_paused_ms: AtomicU64::new(completed_paused_ms),
            terminal_since_ms: AtomicU64::new(0),
            active_streams: AtomicUsize::new(0),
            host_runtime_dir,
            runtime_state: Mutex::new(RuntimeState {
                state: persisted.state,
                lifecycle_gen: 1,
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
            pid: RwLock::new(persisted.pid),
            cgroup_path: RwLock::new(persisted.cgroup_path.clone()),
            allocated_gpus: RwLock::new(persisted.allocated_gpus.clone()),
            rootfs: RwLock::new(persisted.rootfs.clone()),
            aether_endpoint: RwLock::new(persisted.aether_endpoint.clone()),
            restore_mode: RwLock::new(persisted.restore_mode.clone()),
            persist_lock: Mutex::new(()),
            idle_streams: Mutex::new(Vec::new()),
            lifecycle_lock: tokio::sync::Mutex::new(()),
            command_log: CommandLog::default(),
        })
    }

    pub(crate) fn to_persisted_state(&self) -> PersistedSandboxState {
        let now = now_epoch_ms();
        let (network_rules, custom_network_allowlist) = self.network_policy.read().clone();
        let mut request = self.request.read().clone();
        request.network_rules = network_rules;
        request.custom_network_allowlist = custom_network_allowlist;
        let completed_paused = self.total_paused_ms.load(Ordering::Acquire);
        PersistedSandboxState {
            sandbox_id: self.sandbox_id.clone(),
            edge_id: self.edge_id.clone(),
            request,
            state: self.state(),
            pid: *self.pid.read(),
            aether_endpoint: self.aether_endpoint.read().clone(),
            cgroup_path: self.cgroup_path.read().clone(),
            rootfs: self.rootfs.read().clone(),
            created_at_ms: self.created_at_ms,
            last_active_at_ms: self.last_active_ms(),
            pause_count: self.pause_count.load(Ordering::Acquire),
            auto_pause_count: self.auto_pause_count.load(Ordering::Acquire),
            resume_count: self.resume_count.load(Ordering::Acquire),
            auto_resume_count: self.auto_resume_count.load(Ordering::Acquire),
            reclaimed_bytes: self.reclaimed_bytes.load(Ordering::Acquire),
            last_pause_reclaimed_bytes: self.last_pause_reclaimed_bytes.load(Ordering::Acquire),
            paused_since_ms: self.paused_since_ms.load(Ordering::Acquire),
            completed_paused_ms: Some(completed_paused),
            total_paused_ms: self.current_total_paused_ms(now),
            restore_mode: self.restore_mode.read().clone(),
            allocated_gpus: self.allocated_gpus.read().clone(),
            persisted_at_ms: now,
        }
    }

    /// Atomically persist `<host_runtime_dir>/state.json` if the sandbox is `Running` or `Paused`.
    pub(crate) fn persist_state_blocking(&self) -> ApiResult<()> {
        let _guard = self.persist_lock.lock();
        let snapshot = self.to_persisted_state();
        if !matches!(snapshot.state, SandboxState::Running | SandboxState::Paused) {
            return Ok(());
        }
        write_persisted_state_atomic(&self.host_runtime_dir, &snapshot)
    }

    /// Remove `<host_runtime_dir>/state.json` (and any `.state.json.tmp`) on stop or eviction.
    pub(crate) fn remove_persisted_state_blocking(&self) {
        let _guard = self.persist_lock.lock();
        let _ = fs::remove_file(self.host_runtime_dir.join(SANDBOX_STATE_TMP_FILE_NAME));
        let _ = fs::remove_file(self.host_runtime_dir.join(SANDBOX_STATE_FILE_NAME));
    }
}
