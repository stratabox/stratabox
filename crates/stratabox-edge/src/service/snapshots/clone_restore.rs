//! Snapshot cloning (`clone_from_snapshot`) and cold-node two-stage restore (1st clone instant
//! `UFFD` demand paging over 256 KiB remote chunks + singleflight background materialization ->
//! 2nd..Nth clones `File` `MAP_PRIVATE`).

use crate::admission::SandboxReservationGuard;
use crate::service::dataplane::STREAM_RPC_TIMEOUT;
use crate::service::{EdgeDaemon, EdgeInner};
use crate::state::SandboxRecord;
use serde::Deserialize;
use std::path::Path;
use std::sync::{Arc, Weak};
use stratabox_proto::{
    AetherRpcRequest, AetherRpcResponse, ApiError, ApiResult, BackendKind, CloneSnapshotRequest,
    CreateSandboxRequest, ErrorCode, QoSClass, RemoteChunkFetcher, SandboxId, SandboxInfo,
    SandboxSpawnSpec, SnapshotChunkManifest, SnapshotInfo, SnapshotRestoreMode,
    DEFAULT_TTL_MAX_LIFETIME_SECS, DEFAULT_TTL_RUNNING_STOP_SECS,
};
use tokio::sync::Notify;

#[derive(Deserialize)]
struct PersistedTapProbe {
    host_ip: String,
    guest_ip: String,
}

#[derive(Deserialize)]
struct PersistedRuntimeProbe {
    #[serde(default)]
    tap: Option<PersistedTapProbe>,
}

impl EdgeDaemon {
    fn spawn_edge_background_materialization(
        &self,
        manifest: SnapshotChunkManifest,
        fetcher: Arc<dyn RemoteChunkFetcher>,
    ) {
        let snap_id = manifest.info.snapshot_id.clone();
        let mut started_here = false;
        let notify = self
            .inner
            .materializing_snapshots
            .entry(snap_id.clone())
            .or_insert_with(|| {
                started_here = true;
                Arc::new(Notify::new())
            })
            .clone();

        if !started_here {
            return;
        }

        let weak: Weak<EdgeInner> = Arc::downgrade(&self.inner);
        tokio::spawn(async move {
            struct CleanupGuard {
                snap_id: String,
                weak: Weak<EdgeInner>,
                notify: Arc<Notify>,
            }
            impl Drop for CleanupGuard {
                fn drop(&mut self) {
                    if let Some(strong) = self.weak.upgrade() {
                        strong.materializing_snapshots.remove(&self.snap_id);
                    }
                    self.notify.notify_waiters();
                }
            }
            let _guard = CleanupGuard {
                snap_id: snap_id.clone(),
                weak: weak.clone(),
                notify,
            };

            let Some(strong) = weak.upgrade() else {
                return;
            };
            if *strong.shutdown_tx.borrow() {
                return;
            }
            let daemon = EdgeDaemon { inner: strong };

            let _io_permit = match daemon
                .acquire_snapshot_io_permit("materialize_snapshot")
                .await
            {
                Ok(p) => p,
                Err(err) => {
                    tracing::warn!(
                        snapshot_id = %snap_id,
                        error = %err,
                        "failed acquiring semaphore permit for background snapshot materialization"
                    );
                    return;
                }
            };

            match daemon
                .inner
                .runtime
                .materialize_remote_snapshot(&manifest, fetcher)
                .await
            {
                Ok(info) => {
                    daemon.record_cached_snapshot(&info.snapshot_id);
                    tracing::info!(
                        edge_id = %daemon.edge_id(),
                        snapshot_id = %info.snapshot_id,
                        "completed background cold-snapshot local materialization; subsequent Auto clones switched to File mode"
                    );
                }
                Err(err) => {
                    tracing::warn!(
                        edge_id = %daemon.edge_id(),
                        snapshot_id = %snap_id,
                        error = %err,
                        "background cold-snapshot materialization failed"
                    );
                }
            }
        });
    }

    /// Clone a new sandbox from a VM snapshot template (`Auto`, `File`, or `Uffd`), supporting
    /// both locally cached snapshots (`Auto` -> `File` `MAP_PRIVATE`) and cold-node two-stage
    /// restore (1st clone `Auto` -> `Uffd` over 256 KiB remote chunks + singleflight background
    /// local materialization -> 2nd..Nth clones `File`).
    pub async fn clone_from_snapshot(
        &self,
        snapshot_id: &str,
        req: CloneSnapshotRequest,
    ) -> ApiResult<SandboxInfo> {
        self.clone_from_snapshot_with_source(snapshot_id, req, None)
            .await
    }

    /// Like [`Self::clone_from_snapshot`], accepting an optional peer source endpoint hint
    /// (`x-stratabox-snapshot-source`) for zero-config peer-edge HTTP Range chunk pulling.
    pub async fn clone_from_snapshot_with_source(
        &self,
        snapshot_id: &str,
        req: CloneSnapshotRequest,
        peer_source_endpoint: Option<&str>,
    ) -> ApiResult<SandboxInfo> {
        let valid_id = self.validate_snapshot_id(snapshot_id)?.to_string();
        let restore_mode = req.restore_mode;
        let synthetic_req = CreateSandboxRequest {
            qos_class: req.qos_class.unwrap_or(QoSClass::BE),
            ttl_running_stop: req
                .ttl_running_stop
                .unwrap_or(DEFAULT_TTL_RUNNING_STOP_SECS),
            ttl_max_lifetime: req
                .ttl_max_lifetime
                .unwrap_or(DEFAULT_TTL_MAX_LIFETIME_SECS),
            network_rules: req.network_rules,
            custom_network_allowlist: req.custom_network_allowlist,
            knowledge_cutoff: req.knowledge_cutoff,
            blocked_repos: req.blocked_repos,
            project_id: req.project_id,
            task_id: req.task_id,
            idle_auto_pause_ms: req.idle_auto_pause_ms,
            from_snapshot_id: Some(valid_id.clone()),
            snapshot_restore_mode: Some(restore_mode),
            ..CreateSandboxRequest::default()
        };

        self.create_sandbox_from_snapshot_resolved(
            &valid_id,
            synthetic_req,
            restore_mode,
            peer_source_endpoint,
        )
        .await
    }

    pub(crate) async fn create_sandbox_from_snapshot_resolved(
        &self,
        snapshot_id: &str,
        mut req: CreateSandboxRequest,
        restore_mode: SnapshotRestoreMode,
        peer_source_endpoint: Option<&str>,
    ) -> ApiResult<SandboxInfo> {
        match self.inner.runtime.get_snapshot(snapshot_id).await {
            Ok(local_snap) => {
                self.record_cached_snapshot(snapshot_id);
                req.backend = local_snap.backend;
                req.memory_limit_mb = local_snap.memory_limit_mb;
                req.cpu_cores_limit = local_snap.cpu_cores_limit.max(1);
                let effective_mode = match restore_mode {
                    SnapshotRestoreMode::Auto => SnapshotRestoreMode::File,
                    explicit => explicit,
                };
                self.clone_from_snapshot_inner(&local_snap, req, effective_mode, None)
                    .await
            }
            Err(err) if err.code == ErrorCode::NotFound => {
                let mut found: Option<(SnapshotChunkManifest, Arc<dyn RemoteChunkFetcher>)> = None;
                for store in self.candidate_pull_stores(peer_source_endpoint) {
                    if let Ok(manifest) = store.get_manifest(snapshot_id).await {
                        let fetcher: Arc<dyn RemoteChunkFetcher> = Arc::new(store);
                        found = Some((manifest, fetcher));
                        break;
                    }
                }
                let Some((remote_manifest, fetcher)) = found else {
                    return Err(self.tag_err(err));
                };

                req.backend = remote_manifest.info.backend;
                req.memory_limit_mb = remote_manifest.info.memory_limit_mb;
                req.cpu_cores_limit = remote_manifest.info.cpu_cores_limit.max(1);

                if matches!(
                    restore_mode,
                    SnapshotRestoreMode::Auto | SnapshotRestoreMode::Uffd
                ) {
                    let bg_manifest = remote_manifest.clone();
                    let bg_fetcher = Arc::clone(&fetcher);
                    let info = self
                        .clone_from_remote_manifest_uffd(&remote_manifest, req, fetcher)
                        .await?;
                    self.spawn_edge_background_materialization(bg_manifest, bg_fetcher);
                    Ok(info)
                } else {
                    self.spawn_edge_background_materialization(remote_manifest, fetcher);
                    self.wait_snapshot_materialized(snapshot_id).await;
                    let local_snap = self
                        .inner
                        .runtime
                        .get_snapshot(snapshot_id)
                        .await
                        .map_err(|e| self.tag_err(e))?;
                    self.clone_from_snapshot_inner(
                        &local_snap,
                        req,
                        SnapshotRestoreMode::File,
                        None,
                    )
                    .await
                }
            }
            Err(other) => Err(self.tag_err(other)),
        }
    }

    pub(super) async fn clone_from_snapshot_inner(
        &self,
        snap: &SnapshotInfo,
        mut req: CreateSandboxRequest,
        restore_mode: SnapshotRestoreMode,
        pre_reserved: Option<SandboxReservationGuard>,
    ) -> ApiResult<SandboxInfo> {
        req.backend = snap.backend;
        let snapshot_id = snap.snapshot_id.clone();
        let reservation = match pre_reserved {
            Some(r) => r,
            None => self.inner.admission.try_admit_sandbox(&req)?,
        };
        self.run_sandbox_provisioning_with_reservation(
            reservation,
            req,
            "snapshot clone",
            move |sandbox_id, req, host_dir, record| async move {
                self.provision_cloned_and_verify(
                    &sandbox_id,
                    &req,
                    &snapshot_id,
                    restore_mode,
                    &host_dir,
                    &record,
                )
                .await
            },
        )
        .await
    }

    async fn clone_from_remote_manifest_uffd(
        &self,
        manifest: &SnapshotChunkManifest,
        mut req: CreateSandboxRequest,
        fetcher: Arc<dyn RemoteChunkFetcher>,
    ) -> ApiResult<SandboxInfo> {
        req.backend = manifest.info.backend;
        let manifest_owned = manifest.clone();
        self.run_sandbox_provisioning(
            req,
            "cold snapshot UFFD clone",
            move |sandbox_id, req, host_dir, record| async move {
                tokio::fs::create_dir_all(&host_dir).await.map_err(|e| {
                    ApiError::internal(format!(
                        "failed creating host_runtime_dir {}: {e}",
                        host_dir.display()
                    ))
                })?;
                let spawn_spec = SandboxSpawnSpec {
                    sandbox_id: sandbox_id.clone(),
                    request: req.clone(),
                    host_runtime_dir: host_dir.clone(),
                };
                let spawned = self
                    .inner
                    .runtime
                    .clone_from_remote_chunks_uffd(&spawn_spec, &manifest_owned, fetcher)
                    .await?;
                record.set_spawned_metadata(&spawned);
                record.set_allocated_gpus(self.inner.runtime.sandbox_allocated_gpus(&sandbox_id));
                record.set_restore_mode(Some("uffd".to_string()));

                if req.backend != BackendKind::FnCall {
                    if let Err(ping_err) = self
                        .verify_initial_aether_ping(&sandbox_id, &spawned.aether_endpoint, &record)
                        .await
                    {
                        let _ = self.inner.runtime.stop(&sandbox_id).await;
                        return Err(ping_err);
                    }
                    if req.backend == BackendKind::MicroVm {
                        self.rebind_cloned_microvm_context(&req, &host_dir, &record)
                            .await;
                    }
                }
                Ok(())
            },
        )
        .await
    }

    async fn provision_cloned_and_verify(
        &self,
        sandbox_id: &SandboxId,
        req: &CreateSandboxRequest,
        snapshot_id: &str,
        restore_mode: SnapshotRestoreMode,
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

        let spawn_spec = SandboxSpawnSpec {
            sandbox_id: sandbox_id.clone(),
            request: req.clone(),
            host_runtime_dir: host_runtime_dir.to_path_buf(),
        };

        let spawned = self
            .inner
            .runtime
            .clone_from_snapshot(&spawn_spec, snapshot_id, restore_mode)
            .await?;

        let mode_str = self
            .inner
            .runtime
            .sandbox_restore_mode(sandbox_id)
            .await
            .or_else(|| {
                Some(
                    match restore_mode {
                        SnapshotRestoreMode::Uffd => "uffd",
                        SnapshotRestoreMode::File | SnapshotRestoreMode::Auto => "file",
                    }
                    .to_string(),
                )
            });
        record.set_restore_mode(mode_str);
        record.set_spawned_metadata(&spawned);
        record.set_allocated_gpus(self.inner.runtime.sandbox_allocated_gpus(sandbox_id));

        if req.backend != BackendKind::FnCall {
            if let Err(ping_err) = self
                .verify_initial_aether_ping(sandbox_id, &spawned.aether_endpoint, record)
                .await
            {
                let _ = self.inner.runtime.stop(sandbox_id).await;
                return Err(ping_err);
            }
            if req.backend == BackendKind::MicroVm {
                self.rebind_cloned_microvm_context(req, host_runtime_dir, record)
                    .await;
            }
        }

        Ok(())
    }

    async fn rebind_cloned_microvm_context(
        &self,
        req: &CreateSandboxRequest,
        host_runtime_dir: &Path,
        record: &Arc<SandboxRecord>,
    ) {
        let mut guest_ipv4_cidr = None;
        let mut gateway_ipv4 = None;
        if let Ok(raw) = tokio::fs::read(host_runtime_dir.join("linux_runtime.json")).await {
            if let Ok(meta) = serde_json::from_slice::<PersistedRuntimeProbe>(&raw) {
                if let Some(tap) = meta.tap {
                    if !tap.guest_ip.is_empty() && !tap.host_ip.is_empty() {
                        guest_ipv4_cidr = Some(format!("{}/30", tap.guest_ip));
                        gateway_ipv4 = Some(tap.host_ip);
                    }
                }
            }
        }
        let resolv_conf = (!req.dns_servers.is_empty()).then(|| {
            req.dns_servers
                .iter()
                .map(|ip| format!("nameserver {ip}\n"))
                .collect::<String>()
        });
        let env_overrides = req.env.clone();

        if guest_ipv4_cidr.is_none() && resolv_conf.is_none() && env_overrides.is_empty() {
            return;
        }

        match self
            .send_aether_rpc(
                record,
                AetherRpcRequest::RebindSandboxContext {
                    guest_ipv4_cidr,
                    gateway_ipv4,
                    resolv_conf,
                    env_overrides,
                },
                STREAM_RPC_TIMEOUT,
            )
            .await
        {
            Ok(AetherRpcResponse::SandboxContextRebound) => {}
            Ok(other) => {
                tracing::warn!(
                    sandbox_id = %record.sandbox_id,
                    response = ?other,
                    "unexpected response to RebindSandboxContext on cloned microVM"
                );
            }
            Err(err) => {
                tracing::warn!(
                    sandbox_id = %record.sandbox_id,
                    error = %err,
                    "RebindSandboxContext skipped or failed on cloned microVM"
                );
            }
        }
    }
}
