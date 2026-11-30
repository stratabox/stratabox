//! Sandbox provisioning, inspection, listing, and deterministic teardown.

use super::EdgeDaemon;
use crate::admission::SandboxReservationGuard;
use crate::state::SandboxRecord;
use crate::time_machine::SandboxL7Policy;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use stratabox_proto::{
    ApiError, ApiResult, BackendKind, CreateSandboxRequest, ErrorCode, ListSandboxesQuery,
    ListSandboxesResponse, RootfsSpec, SandboxId, SandboxInfo, SandboxSpawnSpec, SandboxState,
    StopSandboxResponse, DEFAULT_CREATE_TIMEOUT_MS,
};

const STOP_OPS_DRAIN_TIMEOUT: Duration = Duration::from_secs(10);

/// RAII rollback guard owning a `Creating` sandbox's map entry and node admission slot until
/// `Creating -> Running` commits under `lifecycle_lock`.
///
/// Guarantees that even if the HTTP client disconnects and cancels the `create_sandbox` future
/// mid-flight, or if `stop_sandbox` races concurrently against `Creating`, the `Creating` record
/// is removed and `(1 slot, memory_limit_mb)` is released at most once via `admission_released`.
struct CreatingSandboxGuard<'a> {
    daemon: &'a EdgeDaemon,
    sandbox_id: SandboxId,
    record: Arc<SandboxRecord>,
    committed_running: bool,
}

impl Drop for CreatingSandboxGuard<'_> {
    fn drop(&mut self) {
        if !self.committed_running {
            self.daemon
                .inner
                .time_machine
                .unregister_sandbox(&self.sandbox_id);
            self.daemon
                .inner
                .sandboxes
                .remove_if(&self.sandbox_id, |_, cur| Arc::ptr_eq(cur, &self.record));
            self.daemon.release_admission_once(&self.record);
        }
    }
}

impl EdgeDaemon {
    /// Shared admission, `Creating` state registration, timeout enforcement, and rollback/commit
    /// state machine for both cold sandbox creation and VM snapshot cloning.
    pub(super) async fn run_sandbox_provisioning<F, Fut>(
        &self,
        req: CreateSandboxRequest,
        timeout_kind_label: &str,
        provision_fn: F,
    ) -> ApiResult<SandboxInfo>
    where
        F: FnOnce(SandboxId, CreateSandboxRequest, PathBuf, Arc<SandboxRecord>) -> Fut,
        Fut: Future<Output = ApiResult<()>>,
    {
        SandboxL7Policy::from_request_fields(req.knowledge_cutoff.as_deref(), &req.blocked_repos)
            .map_err(|e| self.tag_err(e))?;
        let reservation = self.inner.admission.try_admit_sandbox(&req)?;
        self.run_sandbox_provisioning_with_reservation(
            reservation,
            req,
            timeout_kind_label,
            provision_fn,
        )
        .await
    }

    pub(super) async fn run_sandbox_provisioning_with_reservation<F, Fut>(
        &self,
        reservation: SandboxReservationGuard,
        mut req: CreateSandboxRequest,
        timeout_kind_label: &str,
        provision_fn: F,
    ) -> ApiResult<SandboxInfo>
    where
        F: FnOnce(SandboxId, CreateSandboxRequest, PathBuf, Arc<SandboxRecord>) -> Fut,
        Fut: Future<Output = ApiResult<()>>,
    {
        let l7_policy = SandboxL7Policy::from_request_fields(
            req.knowledge_cutoff.as_deref(),
            &req.blocked_repos,
        )
        .map_err(|e| self.tag_err(e))?;

        let sandbox_id =
            SandboxId::generate(&self.inner.config.edge_id, req.backend).map_err(|e| {
                ApiError::invalid_argument(format!("failed generating sandbox_id: {e}"))
                    .with_edge_id(&self.inner.config.edge_id)
            })?;

        if let Some(policy) = l7_policy {
            req.knowledge_cutoff = policy
                .knowledge_cutoff
                .as_ref()
                .map(|c| c.as_str().to_string());
            req.blocked_repos = policy.blocked_repos.normalized_entries().to_vec();
            let existing_no_proxy = req
                .env
                .get("NO_PROXY")
                .or_else(|| req.env.get("no_proxy"))
                .cloned();
            let reg = self
                .inner
                .time_machine
                .register_sandbox(&sandbox_id, policy, existing_no_proxy.as_deref())
                .await
                .map_err(|e| self.tag_err(e))?;
            for (k, v) in reg.env_overrides {
                req.env.insert(k, v);
            }
            if !req
                .custom_network_allowlist
                .iter()
                .any(|item| item.trim() == reg.gateway_host_port)
            {
                req.custom_network_allowlist.push(reg.gateway_host_port);
            }
        }

        let host_runtime_dir = self
            .inner
            .config
            .runtime_base_dir
            .join("sandboxes")
            .join(sandbox_id.as_str());
        let record = SandboxRecord::new_creating(
            sandbox_id.clone(),
            self.inner.config.edge_id.clone(),
            &req,
            host_runtime_dir.clone(),
        );
        self.inner
            .sandboxes
            .insert(sandbox_id.clone(), Arc::clone(&record));
        // Transfer admission ownership atomically to `record.admission_released` (`CreatingSandboxGuard`)
        // so concurrent `stop_sandbox` racing `Creating` can never double-release node capacity.
        reservation.commit();

        let mut creating_guard = CreatingSandboxGuard {
            daemon: self,
            sandbox_id: sandbox_id.clone(),
            record: Arc::clone(&record),
            committed_running: false,
        };

        let create_timeout = Duration::from_millis(
            req.create_timeout_ms
                .unwrap_or(DEFAULT_CREATE_TIMEOUT_MS)
                .max(1),
        );

        let provision_res = tokio::time::timeout(
            create_timeout,
            provision_fn(
                sandbox_id.clone(),
                req,
                host_runtime_dir.clone(),
                Arc::clone(&record),
            ),
        )
        .await;

        match provision_res {
            Ok(Ok(())) => {
                let _guard = record.lifecycle_lock.lock().await;
                if record.state() != SandboxState::Creating {
                    // A concurrent `stop_sandbox` stopped this sandbox while provisioning completed;
                    // tear down any newly spawned runtime/rootfs instead of reviving a zombie.
                    let _ = self.inner.runtime.stop(&sandbox_id).await;
                    if let Some(rootfs) = record.take_rootfs() {
                        let _ = self
                            .inner
                            .storage
                            .cleanup_rootfs(&sandbox_id, &rootfs)
                            .await;
                    }
                    let _ = tokio::fs::remove_dir_all(&host_runtime_dir).await;
                    return Err(self.stopped_err(&sandbox_id));
                }
                record.set_state(SandboxState::Running);
                record.touch_active();
                let rec_for_persist = Arc::clone(&record);
                let _ = tokio::task::spawn_blocking(move || rec_for_persist.persist_state_blocking())
                    .await;
                creating_guard.committed_running = true;
                Ok(record.to_sandbox_info())
            }
            Ok(Err(err)) => {
                let _guard = record.lifecycle_lock.lock().await;
                if let Some(rootfs) = record.take_rootfs() {
                    let _ = self
                        .inner
                        .storage
                        .cleanup_rootfs(&sandbox_id, &rootfs)
                        .await;
                }
                let _ = tokio::fs::remove_dir_all(&host_runtime_dir).await;
                Err(self.tag_err(err))
            }
            Err(_) => {
                // Timed out during provisioning: clean up any partially created runtime/rootfs
                // (including rootfses mounted just before a stalled `runtime.spawn`).
                let _guard = record.lifecycle_lock.lock().await;
                let _ = self.inner.runtime.stop(&sandbox_id).await;
                if let Some(rootfs) = record.take_rootfs() {
                    let _ = self
                        .inner
                        .storage
                        .cleanup_rootfs(&sandbox_id, &rootfs)
                        .await;
                }
                let _ = tokio::fs::remove_dir_all(&host_runtime_dir).await;
                Err(ApiError::timeout(format!(
                    "sandbox '{}' {} timed out after {} ms",
                    sandbox_id,
                    timeout_kind_label,
                    create_timeout.as_millis()
                ))
                .with_edge_id(&self.inner.config.edge_id))
            }
        }
    }

    /// Provision rootfs, spawn backend runtime, verify initial `Aether` connectivity (`Ping`),
    /// and transition `Creating -> Running` (rolling back cleanly on any failure).
    ///
    /// When `req.from_snapshot_id` is set, delegates to the snapshot-clone fast path so the
    /// sandbox boots directly from the reusable VM snapshot template without mounting a new rootfs.
    pub async fn create_sandbox(&self, req: CreateSandboxRequest) -> ApiResult<SandboxInfo> {
        self.create_sandbox_with_source(req, None).await
    }

    /// Like [`Self::create_sandbox`], with an optional peer edge HTTP endpoint hint for cold
    /// `from_snapshot_id` pulls (`x-stratabox-snapshot-source`).
    pub async fn create_sandbox_with_source(
        &self,
        mut req: CreateSandboxRequest,
        peer_source_endpoint: Option<&str>,
    ) -> ApiResult<SandboxInfo> {
        SandboxL7Policy::from_request_fields(req.knowledge_cutoff.as_deref(), &req.blocked_repos)
            .map_err(|e| self.tag_err(e))?;

        if let Some(raw_snap_id) = req.from_snapshot_id.clone() {
            let snapshot_id = self.validate_snapshot_id(&raw_snap_id)?.to_string();
            let restore_mode = req.snapshot_restore_mode.unwrap_or_default();
            req.from_snapshot_id = Some(snapshot_id.clone());
            req.snapshot_restore_mode = Some(restore_mode);
            return self
                .create_sandbox_from_snapshot_resolved(
                    &snapshot_id,
                    req,
                    restore_mode,
                    peer_source_endpoint,
                )
                .await;
        }

        let mut oci_config_applied = false;
        if req.apply_oci_config {
            if let Some(base_layer) = req.effective_base_layer().map(str::to_string) {
                if let Some(oci_cfg) = self.inner.storage.get_layer_oci_config(&base_layer) {
                    oci_cfg.apply_to_sandbox_request(&mut req);
                    oci_config_applied = true;
                }
            }
        }

        self.run_sandbox_provisioning(
            req,
            "creation",
            |sandbox_id, req, host_dir, record| async move {
                self.provision_and_verify(&sandbox_id, &req, oci_config_applied, &host_dir, &record)
                    .await
            },
        )
        .await
    }

    async fn provision_and_verify(
        &self,
        sandbox_id: &SandboxId,
        req: &CreateSandboxRequest,
        oci_config_applied: bool,
        host_runtime_dir: &Path,
        record: &Arc<SandboxRecord>,
    ) -> ApiResult<()> {
        tokio::fs::create_dir_all(host_runtime_dir)
            .await
            .map_err(|e| {
                ApiError::internal(format!(
                    "failed creating host_runtime_dir {}: {e}",
                    host_runtime_dir.display()
                ))
            })?;

        let rootfs_spec = RootfsSpec {
            sandbox_id: sandbox_id.clone(),
            backend: req.backend,
            base_layer: req.effective_base_layer().map(str::to_string),
            workspace_layers: req.workspace_layers.clone(),
            toolkit_layers: req.toolkit_layers.clone(),
            scratch_quota_mb: req.scratch_quota_mb,
            enable_docker_disk: req.enable_docker_disk,
        };

        let rootfs = self.inner.storage.prepare_rootfs(&rootfs_spec).await?;
        // Register `rootfs` on `record` before `runtime.spawn` so a `create_timeout` or future
        // cancellation during `spawn` is guaranteed to unmount `rootfs` without leaking mounts.
        record.set_rootfs(Some(rootfs.clone()));

        // Re-check OCI config after `prepare_rootfs` in case the base layer was lazily synced
        // from shared 3FS during `prepare_rootfs`.
        let mut spawn_req = req.clone();
        if spawn_req.apply_oci_config && !oci_config_applied {
            if let Some(base_layer) = spawn_req.effective_base_layer().map(str::to_string) {
                if let Some(oci_cfg) = self.inner.storage.get_layer_oci_config(&base_layer) {
                    oci_cfg.apply_to_sandbox_request(&mut spawn_req);
                }
            }
        }

        let spawn_spec = SandboxSpawnSpec {
            sandbox_id: sandbox_id.clone(),
            request: spawn_req,
            host_runtime_dir: host_runtime_dir.to_path_buf(),
        };

        record.set_request(spawn_spec.request.clone());
        let spawned = match self.inner.runtime.spawn(&spawn_spec, &rootfs).await {
            Ok(s) => s,
            Err(spawn_err) => {
                if let Some(rf) = record.take_rootfs() {
                    let _ = self.inner.storage.cleanup_rootfs(sandbox_id, &rf).await;
                }
                return Err(spawn_err);
            }
        };

        record.set_spawned_metadata(&spawned);
        record.set_allocated_gpus(self.inner.runtime.sandbox_allocated_gpus(sandbox_id));

        // Verify initial Aether control-channel connectivity for all stateful backends.
        if req.backend != BackendKind::FnCall {
            if let Err(ping_err) = self
                .verify_initial_aether_ping(sandbox_id, &spawned.aether_endpoint, record)
                .await
            {
                let _ = self.inner.runtime.stop(sandbox_id).await;
                if let Some(rf) = record.take_rootfs() {
                    let _ = self.inner.storage.cleanup_rootfs(sandbox_id, &rf).await;
                }
                return Err(ping_err);
            }
        }

        Ok(())
    }

    pub fn get_sandbox(&self, raw_id: &str) -> ApiResult<SandboxInfo> {
        let record = self.lookup_record(raw_id)?;
        Ok(record.to_sandbox_info())
    }

    /// List sandboxes hosted on this edge node, filtered by optional query criteria.
    pub fn list_sandboxes(&self, query: &ListSandboxesQuery) -> ListSandboxesResponse {
        let mut sandboxes = Vec::new();
        for entry in self.inner.sandboxes.iter() {
            let info = entry.value().to_sandbox_info();
            if info.state == SandboxState::Stopped
                && !query.include_stopped
                && query.state != Some(SandboxState::Stopped)
            {
                continue;
            }
            if let Some(ref pid) = query.project_id {
                if &info.project_id != pid {
                    continue;
                }
            }
            if let Some(st) = query.state {
                if info.state != st {
                    continue;
                }
            }
            if let Some(bk) = query.backend {
                if info.backend != bk {
                    continue;
                }
            }
            if let Some(ref tid) = query.task_id {
                if info.task_id.as_deref() != Some(tid.as_str()) {
                    continue;
                }
            }
            sandboxes.push(info);
        }
        sandboxes.sort_by(|a, b| {
            b.created_at_ms
                .cmp(&a.created_at_ms)
                .then_with(|| a.sandbox_id.as_str().cmp(b.sandbox_id.as_str()))
        });
        ListSandboxesResponse { sandboxes }
    }

    /// Deterministic teardown (`DELETE /v1/edge/sandboxes/{id}` and TTL reaper):
    /// transitions `Stopping -> Stopped`, calls `runtime.stop`, drains any in-flight host ops
    /// (`pack_diff`/`diff_files`), calls `storage.cleanup_rootfs`, and releases node admission
    /// counters exactly once.
    pub async fn stop_sandbox(&self, raw_id: &str) -> ApiResult<StopSandboxResponse> {
        let record = self.lookup_record(raw_id)?;
        self.stop_record(&record).await
    }

    pub(super) async fn stop_record(
        &self,
        record: &Arc<SandboxRecord>,
    ) -> ApiResult<StopSandboxResponse> {
        let _guard = record.lifecycle_lock.lock().await;
        self.inner
            .time_machine
            .unregister_sandbox(&record.sandbox_id);
        if record.state() == SandboxState::Stopped {
            self.release_admission_once(record);
            return Ok(StopSandboxResponse {
                sandbox_id: record.sandbox_id.clone(),
                state: SandboxState::Stopped,
            });
        }

        self.close_pause_interval(record);
        record.set_state(SandboxState::Stopping);
        record.clear_idle_streams();

        let stop_res = self.inner.runtime.stop(&record.sandbox_id).await;
        // Wait for any in-flight host-side operations (`pack_diff`, `diff_files`) to drop their
        // `ActiveOpGuard` before unmounting `rootfs.upper_dir`.
        let _ = tokio::time::timeout(STOP_OPS_DRAIN_TIMEOUT, record.wait_ops_drained()).await;

        let cleanup_res = if let Some(rootfs) = record.take_rootfs() {
            self.inner
                .storage
                .cleanup_rootfs(&record.sandbox_id, &rootfs)
                .await
        } else {
            Ok(())
        };
        record.remove_persisted_state_blocking();
        let _ = tokio::fs::remove_dir_all(&record.host_runtime_dir).await;

        self.release_admission_once(record);
        record.set_state(SandboxState::Stopped);

        if let Err(err) = stop_res {
            if err.code != ErrorCode::NotFound && err.code != ErrorCode::SandboxFailed {
                tracing::warn!(sandbox_id = %record.sandbox_id, error = %err, "runtime.stop warning");
            }
        }
        if let Err(err) = cleanup_res {
            tracing::warn!(
                sandbox_id = %record.sandbox_id,
                error = %err,
                "storage.cleanup_rootfs warning"
            );
        }

        Ok(StopSandboxResponse {
            sandbox_id: record.sandbox_id.clone(),
            state: SandboxState::Stopped,
        })
    }
}
