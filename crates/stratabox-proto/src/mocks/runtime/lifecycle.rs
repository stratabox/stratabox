//! Lifecycle, Aether connection, pause/resume, network rules, `FnCall`, and hot-upgrade
//! `reattach_sandbox` handlers for [`MockSandboxRuntime`].

use super::{MockSandboxEntry, MockSandboxRuntime};
use crate::error::{ApiError, ApiResult};
use crate::id::SandboxId;
use crate::models::{BackendKind, FnCallInvokeRequest, FnCallInvokeResponse, SandboxState};
use crate::traits::{
    AetherEndpoint, BoxedAetherStream, MountedRootfs, PauseMetrics, ResumeMetrics,
    SandboxReattachSpec, SandboxSpawnSpec, SpawnedSandbox,
};
use dashmap::DashMap;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

fn create_mock_init_dirs(merged_dir: &Path, init_dirs: &[String]) {
    for raw in init_dirs {
        if raw.is_empty()
            || !raw.starts_with('/')
            || raw.contains('\0')
            || raw.contains('\n')
            || raw.contains('\r')
        {
            continue;
        }
        let mut rel = PathBuf::new();
        let mut safe = true;
        for comp in Path::new(raw).components() {
            match comp {
                std::path::Component::RootDir | std::path::Component::CurDir => {}
                std::path::Component::Normal(seg) => rel.push(seg),
                std::path::Component::ParentDir | std::path::Component::Prefix(_) => {
                    safe = false;
                    break;
                }
            }
        }
        if safe && !rel.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(merged_dir.join(&rel));
        }
    }
}

impl MockSandboxRuntime {
    pub(super) async fn spawn_impl(
        &self,
        spec: &SandboxSpawnSpec,
        rootfs: &MountedRootfs,
    ) -> ApiResult<SpawnedSandbox> {
        if !self.supported.contains(&spec.request.backend) {
            return Err(ApiError::invalid_argument(format!(
                "backend {:?} not supported by mock runtime",
                spec.request.backend
            )));
        }
        create_mock_init_dirs(&rootfs.merged_dir, &spec.request.init_dirs);
        let pid = self.alloc_mock_pid();
        self.sandboxes.insert(
            spec.sandbox_id.clone(),
            MockSandboxEntry {
                alive: true,
                paused: false,
                pid,
                backend: spec.request.backend,
                memory_limit_mb: spec.request.memory_limit_mb,
                cpu_cores_limit: spec.request.cpu_cores_limit.max(1),
                merged_dir: rootfs.merged_dir.clone(),
                upper_dir: rootfs.upper_dir.clone(),
                lower_dirs: rootfs.lower_dirs.clone(),
                network_rules: spec.request.network_rules.clone(),
                custom_allowlist: spec.request.custom_network_allowlist.clone(),
                last_snapshot_id: None,
                sessions: Arc::new(DashMap::new()),
            },
        );
        Ok(SpawnedSandbox {
            sandbox_id: spec.sandbox_id.clone(),
            pid: Some(pid),
            aether_endpoint: AetherEndpoint::MockInMemory {
                key: spec.sandbox_id.to_string(),
            },
            cgroup_path: None,
            rootfs: (spec.request.backend == BackendKind::Container).then(|| rootfs.clone()),
        })
    }

    pub(super) async fn connect_aether_impl(
        &self,
        sandbox_id: &SandboxId,
        endpoint: &AetherEndpoint,
    ) -> ApiResult<BoxedAetherStream> {
        match endpoint {
            AetherEndpoint::UnixSocket { path } => {
                if let Some(entry) = self.sandboxes.get(sandbox_id) {
                    if !entry.alive {
                        return Err(ApiError::sandbox_failed(format!(
                            "sandbox {sandbox_id} is not alive"
                        )));
                    }
                }
                let s = tokio::net::UnixStream::connect(path).await.map_err(|e| {
                    ApiError::sandbox_failed(format!(
                        "failed connecting to aether UDS {}: {e}",
                        path.display()
                    ))
                })?;
                return Ok(Box::new(s));
            }
            AetherEndpoint::Tcp { addr } => {
                if let Some(entry) = self.sandboxes.get(sandbox_id) {
                    if !entry.alive {
                        return Err(ApiError::sandbox_failed(format!(
                            "sandbox {sandbox_id} is not alive"
                        )));
                    }
                }
                let s = tokio::net::TcpStream::connect(addr).await.map_err(|e| {
                    ApiError::sandbox_failed(format!("failed connecting to aether TCP {addr}: {e}"))
                })?;
                return Ok(Box::new(s));
            }
            AetherEndpoint::MockInMemory { .. } | AetherEndpoint::Vsock { .. } => {}
        }

        let entry = self
            .sandboxes
            .get(sandbox_id)
            .ok_or_else(|| ApiError::not_found(format!("sandbox {sandbox_id} not found")))?
            .clone();
        if !entry.alive {
            return Err(ApiError::sandbox_failed(format!(
                "sandbox {sandbox_id} is not alive"
            )));
        }

        let sandboxes = Arc::clone(&self.sandboxes);
        let id_clone = sandbox_id.clone();
        let (client, mut server) = tokio::io::duplex(256 * 1024);

        tokio::spawn(async move {
            crate::mocks::rpc_handler::serve_mock_aether_stream(sandboxes, id_clone, &mut server)
                .await;
        });

        Ok(Box::new(client))
    }

    pub(super) async fn pause_impl(&self, sandbox_id: &SandboxId) -> ApiResult<PauseMetrics> {
        let mut entry = self
            .sandboxes
            .get_mut(sandbox_id)
            .ok_or_else(|| ApiError::not_found(format!("sandbox {sandbox_id} not found")))?;
        if !entry.alive {
            return Err(ApiError::sandbox_failed("cannot pause failed sandbox"));
        }
        entry.paused = true;
        Ok(PauseMetrics {
            reclaimed_bytes: 16 * 1024 * 1024,
            cgroup_reclaimed_bytes: 16 * 1024 * 1024,
            advised_vma_bytes: 32 * 1024 * 1024,
            ..Default::default()
        })
    }

    pub(super) async fn resume_impl(&self, sandbox_id: &SandboxId) -> ApiResult<ResumeMetrics> {
        let mut entry = self
            .sandboxes
            .get_mut(sandbox_id)
            .ok_or_else(|| ApiError::not_found(format!("sandbox {sandbox_id} not found")))?;
        if !entry.alive {
            return Err(ApiError::sandbox_failed("cannot resume failed sandbox"));
        }
        if entry.paused && matches!(entry.backend, BackendKind::MicroVm | BackendKind::FullVm) {
            entry.pid = self.alloc_mock_pid();
        }
        entry.paused = false;
        Ok(ResumeMetrics {
            prefetched_bytes: 16 * 1024 * 1024,
            duration_ms: 2,
            ..Default::default()
        })
    }

    pub(super) async fn update_network_rules_impl(
        &self,
        sandbox_id: &SandboxId,
        rules: &BTreeMap<String, bool>,
        custom_allowlist: &[String],
    ) -> ApiResult<()> {
        let mut entry = self
            .sandboxes
            .get_mut(sandbox_id)
            .ok_or_else(|| ApiError::not_found(format!("sandbox {sandbox_id} not found")))?;
        entry.network_rules = rules.clone();
        entry.custom_allowlist = custom_allowlist.to_vec();
        Ok(())
    }

    pub(super) async fn invoke_fncall_impl(
        &self,
        req: &FnCallInvokeRequest,
    ) -> ApiResult<FnCallInvokeResponse> {
        let mut stdout = req.code.clone();
        let mut truncated = false;
        if stdout.len() > req.max_output_bytes {
            stdout.truncate(req.max_output_bytes);
            truncated = true;
        }
        Ok(FnCallInvokeResponse {
            exit_code: 0,
            stdout,
            stderr: String::new(),
            truncated,
            compile_duration_ms: 0,
            run_duration_ms: 1,
            warm_hit: req.use_warm_python,
            edge_id: String::new(),
            output_files_b64: BTreeMap::new(),
        })
    }

    pub(super) async fn sandbox_pid_impl(&self, sandbox_id: &SandboxId) -> Option<u32> {
        let entry = self.sandboxes.get(sandbox_id)?;
        if !entry.alive {
            return None;
        }
        if entry.paused && matches!(entry.backend, BackendKind::MicroVm | BackendKind::FullVm) {
            return None;
        }
        Some(entry.pid)
    }

    pub(super) async fn reattach_sandbox_impl(&self, spec: &SandboxReattachSpec) -> ApiResult<()> {
        if !self.supported.contains(&spec.request.backend) {
            return Err(ApiError::invalid_argument(format!(
                "backend {:?} not supported by mock runtime",
                spec.request.backend
            )));
        }

        if let Some(mut entry) = self.sandboxes.get_mut(&spec.sandbox_id) {
            if !entry.alive {
                return Err(ApiError::sandbox_failed(format!(
                    "sandbox {} is no longer alive",
                    spec.sandbox_id
                )));
            }
            if spec.state == SandboxState::Running
                && matches!(entry.backend, BackendKind::MicroVm | BackendKind::FullVm)
            {
                if let Some(persisted_pid) = spec.pid {
                    if persisted_pid != entry.pid {
                        return Err(ApiError::sandbox_failed(format!(
                            "VM {} persisted pid {persisted_pid} is stale (live VMM pid is {})",
                            spec.sandbox_id, entry.pid
                        )));
                    }
                }
            }
            entry.network_rules = spec.request.network_rules.clone();
            entry.custom_allowlist = spec.request.custom_network_allowlist.clone();
            if spec.state == SandboxState::Paused {
                entry.paused = true;
            }
            drop(entry);
            if let Some(ref mode) = spec.restore_mode {
                self.actual_restore_modes
                    .insert(spec.sandbox_id.clone(), mode.clone());
            }
            return Ok(());
        }

        match &spec.aether_endpoint {
            AetherEndpoint::UnixSocket { path } => {
                if spec.state == SandboxState::Paused && !path.exists() {
                    return Err(ApiError::sandbox_failed(format!(
                        "paused UDS sandbox {} socket {} missing",
                        spec.sandbox_id,
                        path.display()
                    )));
                }
                #[cfg(target_os = "linux")]
                if let Some(pid) = spec.pid.filter(|&p| p > 0 && p != 10_000) {
                    let proc_stat = PathBuf::from(format!("/proc/{pid}/stat"));
                    let alive = match std::fs::read_to_string(&proc_stat) {
                        Ok(stat) => !stat
                            .rfind(')')
                            .and_then(|idx| stat.get(idx + 2..))
                            .is_some_and(|rest| rest.starts_with('Z') || rest.starts_with('X')),
                        Err(_) => false,
                    };
                    if !alive {
                        return Err(ApiError::sandbox_failed(format!(
                            "sandbox {} pid {pid} is dead",
                            spec.sandbox_id
                        )));
                    }
                }
            }
            AetherEndpoint::Tcp { .. } => {}
            AetherEndpoint::MockInMemory { .. } | AetherEndpoint::Vsock { .. } => {
                return Err(ApiError::sandbox_failed(format!(
                    "mock in-memory sandbox {} did not survive runtime restart",
                    spec.sandbox_id
                )));
            }
        }

        let (merged_dir, upper_dir, lower_dirs) = match &spec.rootfs {
            Some(rf) => (
                rf.merged_dir.clone(),
                rf.upper_dir.clone(),
                rf.lower_dirs.clone(),
            ),
            None => (
                spec.host_runtime_dir.join("mock_merged"),
                spec.host_runtime_dir.join("mock_upper"),
                Vec::new(),
            ),
        };

        let pid = spec.pid.unwrap_or_else(|| self.alloc_mock_pid());
        self.sandboxes.insert(
            spec.sandbox_id.clone(),
            MockSandboxEntry {
                alive: true,
                paused: spec.state == SandboxState::Paused,
                pid,
                backend: spec.request.backend,
                memory_limit_mb: spec.request.memory_limit_mb,
                cpu_cores_limit: spec.request.cpu_cores_limit.max(1),
                merged_dir,
                upper_dir,
                lower_dirs,
                network_rules: spec.request.network_rules.clone(),
                custom_allowlist: spec.request.custom_network_allowlist.clone(),
                last_snapshot_id: spec.request.from_snapshot_id.clone(),
                sessions: Arc::new(DashMap::new()),
            },
        );
        if let Some(ref mode) = spec.restore_mode {
            self.actual_restore_modes
                .insert(spec.sandbox_id.clone(), mode.clone());
        }
        Ok(())
    }
}
