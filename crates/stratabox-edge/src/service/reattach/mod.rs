//! Zero-downtime `EdgeDaemon` hot-upgrade shutdown (`shutdown_for_hot_upgrade`) and startup
//! sandbox re-attachment / dead-orphan GC (`recover_sandboxes`).

mod host_check;

use super::EdgeDaemon;
use crate::config::EdgeConfig;
use crate::state::{
    PersistedSandboxState, SandboxRecord, SANDBOX_STATE_FILE_NAME, SANDBOX_STATE_TMP_FILE_NAME,
};
pub(crate) use host_check::extract_l7_capability_token;
use host_check::{extract_l7_gateway_port, verify_paused_sandbox_host_state};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use stratabox_proto::{
    ApiError, ApiResult, BackendKind, MountedRootfs, SandboxId, SandboxReattachSpec,
    SandboxRuntime, SandboxState, StorageProvider,
};

/// Bounded timeout per `Running` sandbox `AetherRpcRequest::Ping` during startup recovery.
const RECOVER_PING_TIMEOUT: Duration = Duration::from_secs(2);

/// Summary returned by [`EdgeDaemon::recover_sandboxes`] after scanning
/// `{runtime_base_dir}/sandboxes/*/state.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryReport {
    /// Total live sandboxes (`Running` + `Paused`) re-attached into `EdgeDaemon`.
    pub recovered_count: usize,
    /// Subset of `recovered_count` restored in `SandboxState::Running`.
    pub recovered_running_count: usize,
    /// Subset of `recovered_count` restored in `SandboxState::Paused` without unfreezing.
    pub recovered_paused_count: usize,
    /// Dead, unreachable, or corrupt sandbox directories cleaned up (`orphan_gc`).
    pub cleaned_orphans_count: usize,
    /// Ordered IDs of live sandboxes successfully re-attached.
    pub recovered_sandbox_ids: Vec<SandboxId>,
    /// Directory names / sandbox IDs cleaned up as dead or corrupt orphans.
    pub cleaned_orphan_ids: Vec<String>,
}

impl EdgeDaemon {
    /// Construct an `EdgeDaemon` and immediately run [`Self::recover_sandboxes`] before returning.
    pub async fn start_with_recovery(
        config: EdgeConfig,
        storage: Arc<dyn StorageProvider>,
        runtime: Arc<dyn SandboxRuntime>,
    ) -> ApiResult<(Self, RecoveryReport)> {
        let daemon = Self::new(config, storage, runtime);
        let report = daemon.recover_sandboxes().await?;
        Ok((daemon, report))
    }

    /// Returns `true` when this `EdgeDaemon` is configured to preserve live stateful sandboxes
    /// across shutdown / `Drop` (`EdgeConfig::preserve_sandboxes_on_shutdown` or
    /// [`Self::shutdown_for_hot_upgrade`]).
    pub fn is_preserving_sandboxes(&self) -> bool {
        self.inner
            .preserve_sandboxes_on_shutdown
            .load(Ordering::Acquire)
    }

    /// Gracefully stop HTTP serving and background sweeps for a zero-downtime `EdgeDaemon` hot
    /// upgrade without killing live sandboxes, unmounting their rootfses, or tearing down
    /// their cgroups / eBPF rules / `veth` / `tap` interfaces.
    pub fn shutdown_for_hot_upgrade(&self) {
        self.inner
            .preserve_sandboxes_on_shutdown
            .store(true, Ordering::Release);
        self.inner.runtime.set_preserve_sandboxes_on_drop(true);
        self.inner.storage.set_preserve_sandboxes_on_drop(true);
        self.shutdown();

        for entry in self.inner.sandboxes.iter() {
            let record = entry.value();
            record.clear_idle_streams();
            if matches!(record.state(), SandboxState::Running | SandboxState::Paused) {
                let _ = record.persist_state_blocking();
            }
        }
    }

    /// Scan `{runtime_base_dir}/sandboxes/*/state.json`, re-attach live (`Running` and `Paused`)
    /// sandboxes into `EdgeInner.sandboxes` + `AdmissionController`, and garbage-collect any dead,
    /// unreachable, or corrupt sandbox directories (`orphan_gc`).
    pub async fn recover_sandboxes(&self) -> ApiResult<RecoveryReport> {
        self.inner.recovered_once.store(true, Ordering::Release);

        let sandboxes_dir = self.inner.config.runtime_base_dir.join("sandboxes");
        if !tokio::fs::try_exists(&sandboxes_dir).await.unwrap_or(false) {
            return Ok(RecoveryReport::default());
        }

        let mut dir_entries: Vec<(String, PathBuf)> = Vec::new();
        let mut rd = tokio::fs::read_dir(&sandboxes_dir).await.map_err(|e| {
            ApiError::internal(format!(
                "failed reading sandboxes recovery directory {}: {e}",
                sandboxes_dir.display()
            ))
            .with_edge_id(&self.inner.config.edge_id)
        })?;

        while let Some(item) = rd.next_entry().await.map_err(|e| {
            ApiError::internal(format!(
                "failed iterating sandboxes recovery directory {}: {e}",
                sandboxes_dir.display()
            ))
            .with_edge_id(&self.inner.config.edge_id)
        })? {
            let Ok(ft) = item.file_type().await else {
                continue;
            };
            if !ft.is_dir() {
                continue;
            }
            let name = item.file_name().to_string_lossy().into_owned();
            dir_entries.push((name, item.path()));
        }
        dir_entries.sort_by(|a, b| a.0.cmp(&b.0));

        let mut report = RecoveryReport::default();

        for (dir_name, sandbox_dir) in dir_entries {
            let _ = tokio::fs::remove_file(sandbox_dir.join(SANDBOX_STATE_TMP_FILE_NAME)).await;
            let parsed_id_opt = SandboxId::parse(&dir_name).ok();

            if let Some(ref sid) = parsed_id_opt {
                if self
                    .inner
                    .sandboxes
                    .get(sid)
                    .is_some_and(|r| !r.state().is_terminal())
                {
                    continue;
                }
            }

            let state_path = sandbox_dir.join(SANDBOX_STATE_FILE_NAME);
            let raw_bytes = match tokio::fs::read(&state_path).await {
                Ok(b) => b,
                Err(err) => {
                    tracing::warn!(
                        edge_id = %self.inner.config.edge_id,
                        sandbox_dir = %sandbox_dir.display(),
                        error = %err,
                        "missing or unreadable state.json during recovery; cleaning orphan dir"
                    );
                    self.cleanup_orphan_sandbox(
                        &dir_name,
                        parsed_id_opt.as_ref(),
                        None,
                        &sandbox_dir,
                        &mut report,
                    )
                    .await;
                    continue;
                }
            };

            let persisted: PersistedSandboxState = match serde_json::from_slice(&raw_bytes) {
                Ok(p) => p,
                Err(err) => {
                    tracing::warn!(
                        edge_id = %self.inner.config.edge_id,
                        state_path = %state_path.display(),
                        error = %err,
                        "corrupt state.json during recovery; cleaning orphan dir"
                    );
                    self.cleanup_orphan_sandbox(
                        &dir_name,
                        parsed_id_opt.as_ref(),
                        None,
                        &sandbox_dir,
                        &mut report,
                    )
                    .await;
                    continue;
                }
            };

            if parsed_id_opt.as_ref() != Some(&persisted.sandbox_id)
                || !matches!(
                    persisted.state,
                    SandboxState::Running | SandboxState::Paused
                )
                || persisted.aether_endpoint.is_none()
            {
                tracing::warn!(
                    edge_id = %self.inner.config.edge_id,
                    sandbox_id = %persisted.sandbox_id,
                    state = ?persisted.state,
                    "invalid or terminal state.json entry during recovery; cleaning orphan"
                );
                self.cleanup_orphan_sandbox(
                    &dir_name,
                    Some(&persisted.sandbox_id),
                    persisted.rootfs.as_ref(),
                    &sandbox_dir,
                    &mut report,
                )
                .await;
                continue;
            }

            let endpoint = persisted
                .aether_endpoint
                .clone()
                .expect("checked aether_endpoint.is_some()");

            if persisted.state == SandboxState::Paused {
                let p_check = persisted.clone();
                let ep_check = endpoint.clone();
                let host_check = tokio::task::spawn_blocking(move || {
                    verify_paused_sandbox_host_state(&p_check, &ep_check)
                })
                .await
                .map_err(|e| ApiError::internal(e.to_string()))?;
                if let Err(reason) = host_check {
                    tracing::warn!(
                        edge_id = %self.inner.config.edge_id,
                        sandbox_id = %persisted.sandbox_id,
                        reason = %reason,
                        "paused sandbox failed host/cgroup liveness check; cleaning orphan"
                    );
                    self.cleanup_orphan_sandbox(
                        &dir_name,
                        Some(&persisted.sandbox_id),
                        persisted.rootfs.as_ref(),
                        &sandbox_dir,
                        &mut report,
                    )
                    .await;
                    continue;
                }
            }

            let reservation = match self
                .inner
                .admission
                .reserve_recovered_sandbox(&persisted.request)
            {
                Ok(res) => res,
                Err(err) => {
                    tracing::warn!(
                        edge_id = %self.inner.config.edge_id,
                        sandbox_id = %persisted.sandbox_id,
                        error = %err,
                        "failed reserving admission capacity for recovered sandbox; cleaning orphan"
                    );
                    self.cleanup_orphan_sandbox(
                        &dir_name,
                        Some(&persisted.sandbox_id),
                        persisted.rootfs.as_ref(),
                        &sandbox_dir,
                        &mut report,
                    )
                    .await;
                    continue;
                }
            };

            let reattach_spec = SandboxReattachSpec {
                sandbox_id: persisted.sandbox_id.clone(),
                request: persisted.request.clone(),
                state: persisted.state,
                pid: persisted.pid,
                aether_endpoint: endpoint.clone(),
                cgroup_path: persisted.cgroup_path.clone(),
                rootfs: persisted.rootfs.clone(),
                host_runtime_dir: sandbox_dir.clone(),
                restore_mode: persisted.restore_mode.clone(),
                allocated_gpus: persisted.allocated_gpus.clone(),
            };

            if let Err(err) = self.inner.runtime.reattach_sandbox(&reattach_spec).await {
                drop(reservation);
                tracing::warn!(
                    edge_id = %self.inner.config.edge_id,
                    sandbox_id = %persisted.sandbox_id,
                    error = %err,
                    "runtime.reattach_sandbox failed; cleaning dead orphan"
                );
                self.cleanup_orphan_sandbox(
                    &dir_name,
                    Some(&persisted.sandbox_id),
                    persisted.rootfs.as_ref(),
                    &sandbox_dir,
                    &mut report,
                )
                .await;
                continue;
            }

            let record = SandboxRecord::from_persisted(
                &persisted,
                self.inner.config.edge_id.clone(),
                sandbox_dir.clone(),
            );

            if persisted.state == SandboxState::Running
                && persisted.request.backend != BackendKind::FnCall
            {
                let ping_res = tokio::time::timeout(
                    RECOVER_PING_TIMEOUT,
                    self.verify_initial_aether_ping(&persisted.sandbox_id, &endpoint, &record),
                )
                .await;

                if let Err(_) | Ok(Err(_)) = ping_res {
                    drop(reservation);
                    tracing::warn!(
                        edge_id = %self.inner.config.edge_id,
                        sandbox_id = %persisted.sandbox_id,
                        "running sandbox failed Aether Ping during recovery; cleaning dead orphan"
                    );
                    self.cleanup_orphan_sandbox(
                        &dir_name,
                        Some(&persisted.sandbox_id),
                        persisted.rootfs.as_ref(),
                        &sandbox_dir,
                        &mut report,
                    )
                    .await;
                    continue;
                }
            }

            if let Some(ref rf) = persisted.rootfs {
                self.inner
                    .storage
                    .register_recovered_rootfs_with_layers(rf, &persisted.request.all_requested_layers());
            }

            if let Ok(Some(l7_policy)) = crate::time_machine::SandboxL7Policy::from_request_fields(
                persisted.request.knowledge_cutoff.as_deref(),
                &persisted.request.blocked_repos,
            ) {
                if let Some(tok) = extract_l7_capability_token(&persisted.request.env) {
                    let pref_port = extract_l7_gateway_port(&persisted.request.env);
                    let _ = self
                        .inner
                        .time_machine
                        .restore_sandbox_session_with_port(
                            &persisted.sandbox_id,
                            tok,
                            l7_policy,
                            pref_port,
                        )
                        .await;
                }
            }

            reservation.commit();

            if persisted.auto_pause_count > 0 {
                self.inner
                    .total_auto_pause_count
                    .fetch_add(persisted.auto_pause_count, Ordering::Relaxed);
            }
            if persisted.auto_resume_count > 0 {
                self.inner
                    .total_auto_resume_count
                    .fetch_add(persisted.auto_resume_count, Ordering::Relaxed);
            }
            if persisted.reclaimed_bytes > 0 {
                self.inner
                    .total_reclaimed_bytes
                    .fetch_add(persisted.reclaimed_bytes, Ordering::Relaxed);
            }

            self.inner
                .sandboxes
                .insert(persisted.sandbox_id.clone(), Arc::clone(&record));

            let rec_persist = Arc::clone(&record);
            let _ = tokio::task::spawn_blocking(move || rec_persist.persist_state_blocking()).await;

            report.recovered_count += 1;
            match persisted.state {
                SandboxState::Running => report.recovered_running_count += 1,
                SandboxState::Paused => report.recovered_paused_count += 1,
                _ => {}
            }
            report.recovered_sandbox_ids.push(persisted.sandbox_id);
            self.inner
                .total_recovered_sandboxes
                .fetch_add(1, Ordering::Relaxed);
        }

        Ok(report)
    }

    async fn cleanup_orphan_sandbox(
        &self,
        dir_label: &str,
        sandbox_id: Option<&SandboxId>,
        rootfs: Option<&MountedRootfs>,
        sandbox_dir: &Path,
        report: &mut RecoveryReport,
    ) {
        if let Some(sid) = sandbox_id {
            let _ = self.inner.runtime.stop(sid).await;
            if let Some(rf) = rootfs {
                let _ = self.inner.storage.cleanup_rootfs(sid, rf).await;
            }
        }
        let _ = tokio::fs::remove_file(sandbox_dir.join(SANDBOX_STATE_TMP_FILE_NAME)).await;
        let _ = tokio::fs::remove_file(sandbox_dir.join(SANDBOX_STATE_FILE_NAME)).await;
        let _ = tokio::fs::remove_dir_all(sandbox_dir).await;

        report.cleaned_orphans_count += 1;
        report.cleaned_orphan_ids.push(dir_label.to_string());
        self.inner
            .total_cleaned_orphans
            .fetch_add(1, Ordering::Relaxed);
    }
}
