//! First-class `sandbox.fork(count)` (`POST /v1/edge/sandboxes/{id}/fork`) parallel universe
//! forking with independent L7 capability tokens, `fork_rootfs`, and GPU policy propagation.

use crate::service::reattach::extract_l7_capability_token;
use crate::service::EdgeDaemon;
use futures::future::join_all;
use std::time::Instant;
use stratabox_proto::{
    ApiError, ApiResult, CreateSandboxRequest, CreateSnapshotRequest, ForkSandboxRequest,
    ForkSandboxResponse, SandboxState, SnapshotKind, SnapshotRestoreMode, MAX_FORK_COUNT,
};

const L7_MANAGED_ENV_KEYS: &[&str] = &[
    "PIP_INDEX_URL",
    "UV_INDEX_URL",
    "NPM_CONFIG_REGISTRY",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "http_proxy",
    "https_proxy",
    "NO_PROXY",
    "no_proxy",
];

impl EdgeDaemon {
    /// First-class `sandbox.fork(count)` (`POST /v1/edge/sandboxes/{id}/fork`):
    /// momentarily pauses parent -> captures incremental `Diff` (or initial `Full`) snapshot +
    /// CoW writable disk/upperdir -> immediately resumes parent -> spawns `count` independent
    /// live sandboxes in parallel.
    pub async fn fork_sandbox(
        &self,
        raw_id: &str,
        req: ForkSandboxRequest,
    ) -> ApiResult<ForkSandboxResponse> {
        if req.count == 0 || req.count > MAX_FORK_COUNT {
            return Err(ApiError::invalid_argument(format!(
                "fork count must be between 1 and {MAX_FORK_COUNT} (got {})",
                req.count
            ))
            .with_edge_id(&self.inner.config.edge_id));
        }

        let started = Instant::now();
        let parent_record = self.lookup_record(raw_id)?;
        let parent_state = parent_record.state();
        if !matches!(parent_state, SandboxState::Running | SandboxState::Paused) {
            return Err(self.reject_non_live_state(&parent_record, parent_state));
        }

        let parent_info = parent_record.to_sandbox_info();
        let ttl_running_stop = req.ttl_secs.unwrap_or(parent_info.ttl_running_stop);
        let ttl_max_lifetime = parent_info.ttl_max_lifetime.max(ttl_running_stop);
        let idle_auto_pause_ms = match req.auto_pause_idle_secs {
            Some(0) => None,
            Some(secs) => Some(secs.saturating_mul(1000)),
            None => parent_info.idle_auto_pause_ms,
        };

        let parent_req = parent_record.request.read().clone();
        let mut child_env = parent_req.env.clone();
        let had_l7_session = parent_info.knowledge_cutoff.is_some()
            || !parent_info.blocked_repos.is_empty()
            || extract_l7_capability_token(&child_env).is_some();
        if had_l7_session {
            for k in L7_MANAGED_ENV_KEYS {
                child_env.remove(*k);
            }
        }
        let gpu_count = (!parent_info.allocated_gpus.is_empty())
            .then_some(parent_info.allocated_gpus.len() as u32)
            .or(parent_req.gpu_count);

        let child_template_req = CreateSandboxRequest {
            backend: parent_info.backend,
            base_layer: parent_info.base_layer.clone(),
            workspace_layers: parent_info.workspace_layers.clone(),
            toolkit_layers: parent_info.toolkit_layers.clone(),
            memory_limit_mb: parent_info.memory_limit_mb,
            cpu_cores_limit: parent_info.cpu_cores_limit.max(1),
            qos_class: parent_info.qos_class,
            gpu_mode: parent_info.gpu_mode,
            gpu_count,
            ttl_running_stop,
            ttl_max_lifetime,
            network_rules: parent_info.network_rules.clone(),
            custom_network_allowlist: parent_info.custom_network_allowlist.clone(),
            knowledge_cutoff: parent_info.knowledge_cutoff.clone(),
            blocked_repos: parent_info.blocked_repos.clone(),
            init_user: parent_info.init_user.clone(),
            env: child_env,
            dns_servers: parent_req.dns_servers.clone(),
            scratch_quota_mb: parent_req.scratch_quota_mb,
            enable_docker_disk: parent_req.enable_docker_disk,
            apply_oci_config: false,
            project_id: Some(parent_info.project_id.clone()),
            task_id: parent_info.task_id.clone(),
            idle_auto_pause_ms,
            ..CreateSandboxRequest::default()
        };

        // Pre-reserve all `req.count` node admission slots before pausing the parent sandbox so
        // if this edge lacks capacity for `count`, we immediately return `503 RESOURCE_EXHAUSTED`
        // (allowing `ApiServer` to overflow excess clones onto peer edges) with zero side effects.
        let mut reservations = Vec::with_capacity(req.count);
        for _ in 0..req.count {
            reservations.push(
                self.inner
                    .admission
                    .try_admit_sandbox(&child_template_req)?,
            );
        }

        let snap_resp = self
            .create_sandbox_snapshot(
                raw_id,
                CreateSnapshotRequest {
                    snapshot_id: None,
                    snapshot_kind: SnapshotKind::Diff,
                    keep_running: true,
                    labels: req.labels.clone(),
                },
            )
            .await?;
        let snap = snap_resp.snapshot;

        let effective_mode = match req.restore_mode {
            SnapshotRestoreMode::Auto => SnapshotRestoreMode::File,
            explicit => explicit,
        };

        let clone_futs = reservations.into_iter().map(|reservation| {
            let mut clone_req = child_template_req.clone();
            clone_req.from_snapshot_id = Some(snap.snapshot_id.clone());
            clone_req.snapshot_restore_mode = Some(effective_mode);
            let snap_ref = &snap;
            async move {
                self.clone_from_snapshot_inner(
                    snap_ref,
                    clone_req,
                    effective_mode,
                    Some(reservation),
                )
                .await
            }
        });

        let results = join_all(clone_futs).await;
        let mut spawned_sandboxes = Vec::with_capacity(req.count);
        let mut first_err: Option<ApiError> = None;

        for res in results {
            match res {
                Ok(info) => spawned_sandboxes.push(info),
                Err(e) => {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
            }
        }

        if let Some(err) = first_err {
            for sbx in &spawned_sandboxes {
                let _ = self.stop_sandbox(sbx.sandbox_id.as_str()).await;
            }
            return Err(err);
        }

        Ok(ForkSandboxResponse {
            parent_id: parent_record.sandbox_id.to_string(),
            snapshot_id: snap.snapshot_id,
            sandboxes: spawned_sandboxes,
            duration_ms: started.elapsed().as_millis() as u64,
        })
    }
}
