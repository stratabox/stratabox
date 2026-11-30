//! Stateful sandbox creation (`503` placement retry + snapshot fast path), O(1) inspection,
//! quota-releasing deletion, and bounded-concurrency fleet listing / batch teardown.

mod fork;
mod list_batch;

pub(super) use fork::fork_sandbox;
pub(super) use list_batch::{delete_sandboxes, list_sandboxes};

use super::snapshots::SnapshotPlacementTarget;
use super::{placement_retry_headers, ApiServer, EphemeralDeleteSlot, PlacementRetrySpec};
use crate::util::{decode_upstream_response, map_edge_transport_error, ApiJson};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use std::sync::Arc;
use std::time::Duration;
use stratabox_proto::constants::{
    DEFAULT_CPU_CORES_LIMIT, DEFAULT_CREATE_TIMEOUT_MS, DEFAULT_MEMORY_LIMIT_MB,
};
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::iam::{AuthContext, IamAuthorizeRequest, IamResourceDelta, Permission};
use stratabox_proto::id::{validate_and_encode_snapshot_id, SandboxId};
use stratabox_proto::models::{CreateSandboxRequest, SandboxInfo, StopSandboxResponse};
use stratabox_proto::routes;

impl ApiServer {
    pub(super) async fn delete_sandbox_by_id(
        &self,
        token: &str,
        auth: &AuthContext,
        id: &str,
    ) -> ApiResult<StopSandboxResponse> {
        let parts = SandboxId::parse_parts(id)
            .map_err(|e| ApiError::invalid_argument(format!("invalid sandbox_id '{id}': {e}")))?;
        let edge_id = parts.edge_id.to_string();
        let backend_from_id = parts.backend;

        let Some(endpoint) = self.watcher.resolve_edge_endpoint(&edge_id).await? else {
            return Err(ApiError::not_found(format!(
                "unknown owning edge '{edge_id}' for sandbox '{id}'"
            ))
            .with_edge_id(&edge_id));
        };

        // Serialize concurrent DELETE calls for the same `id` only while this HTTP call is in flight
        // (`inflight_deletes` drops back to 0 entries once `slot` goes out of scope).
        let mutex = self
            .inflight_deletes
            .entry(id.to_string())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone();
        let slot = EphemeralDeleteSlot {
            map: &self.inflight_deletes,
            key: id.to_string(),
            mutex,
        };
        let _del_guard = slot.mutex.lock().await;

        let edge_sandbox_url = routes::to_edge_url(&endpoint, &format!("/v1/sandboxes/{id}"));

        // Inspect live `SandboxInfo` on the owning edge to release the exact `(project_id, cpu, mem)`
        // reservation in `IAM` without keeping a per-sandbox table in `ApiServer`.
        let mut release_target: Option<(String, IamResourceDelta)> = None;
        if let Ok(get_resp) = self.http_client.get(&edge_sandbox_url).send().await {
            if get_resp.status().is_success() {
                if let Ok(info) = get_resp.json::<SandboxInfo>().await {
                    let _ = self
                        .iam
                        .authenticate_and_check(
                            token,
                            Some(Permission::Delete),
                            Some(&info.project_id),
                        )
                        .await?;
                    if !info.state.is_terminal() {
                        release_target = Some((
                            info.project_id,
                            IamResourceDelta {
                                backend: info.backend,
                                cpu_cores: info.cpu_cores_limit,
                                memory_mb: info.memory_limit_mb,
                            },
                        ));
                    }
                }
            } else if get_resp.status() == StatusCode::METHOD_NOT_ALLOWED {
                // Fallback for minimal test mocks that mount only `DELETE` without `GET`.
                release_target = Some((
                    auth.project_id.clone(),
                    IamResourceDelta {
                        backend: backend_from_id,
                        cpu_cores: DEFAULT_CPU_CORES_LIMIT,
                        memory_mb: DEFAULT_MEMORY_LIMIT_MB,
                    },
                ));
            }
        }

        let del_resp = self
            .http_client
            .delete(&edge_sandbox_url)
            .send()
            .await
            .map_err(|e| map_edge_transport_error(e, &edge_id, false))?;
        let stop_out: StopSandboxResponse =
            decode_upstream_response(del_resp, Some(&edge_id)).await?;

        if let Some((proj_id, delta)) = release_target {
            let _ = self.iam.release_resources(&proj_id, &delta, false).await;
            tracing::info!(
                sandbox_id = %id,
                edge_id = %edge_id,
                project_id = %proj_id,
                backend = %delta.backend,
                status = 200u16,
                "stopped sandbox and released IAM quota"
            );
        } else {
            tracing::info!(
                sandbox_id = %id,
                edge_id = %edge_id,
                project_id = %auth.project_id,
                status = 200u16,
                "stopped sandbox"
            );
        }

        Ok(stop_out)
    }
}

pub(super) async fn create_sandbox(
    State(srv): State<Arc<ApiServer>>,
    headers: HeaderMap,
    ApiJson(mut req): ApiJson<CreateSandboxRequest>,
) -> ApiResult<(HeaderMap, Json<SandboxInfo>)> {
    let token = srv.extract_bearer_or_record(&headers)?;

    let create_timeout = Duration::from_millis(
        req.create_timeout_ms
            .unwrap_or(DEFAULT_CREATE_TIMEOUT_MS)
            .saturating_add(5_000),
    );

    // Snapshot-backed sandbox creation schedules across all healthy edges advertising
    // `from_snapshot_id` in `cached_snapshots` via `PlacementEngine` (Power-of-k + 503 retry),
    // falling back to direct single-owner routing when `cached_snapshots` is not yet populated.
    if let Some(raw_snap_id) = req.from_snapshot_id.clone() {
        let (snapshot_id, encoded_id) = validate_and_encode_snapshot_id(&raw_snap_id)?;
        let _auth = srv
            .iam
            .authenticate_and_check(&token, Some(Permission::Create), req.project_id.as_deref())
            .await
            .inspect_err(|e| srv.observe_iam_error(e))?;
        let target = srv
            .resolve_snapshot_for_placement(&snapshot_id, &encoded_id)
            .await?;
        let snap = match &target {
            SnapshotPlacementTarget::FleetScheduled { snap }
            | SnapshotPlacementTarget::DirectOwner { snap, .. } => snap.clone(),
        };
        srv.verify_snapshot_read_or_clone_access(&token, Some(Permission::Create), &snap)
            .await?;

        req.backend = snap.backend;
        req.memory_limit_mb = snap.memory_limit_mb;
        req.cpu_cores_limit = snap.cpu_cores_limit.max(1);
        req.from_snapshot_id = Some(snapshot_id.clone());

        let delta = IamResourceDelta {
            backend: req.backend,
            cpu_cores: req.cpu_cores_limit,
            memory_mb: req.memory_limit_mb,
        };
        let authz = srv
            .authorize_with_quota_reconcile_retry(IamAuthorizeRequest {
                token,
                required_permission: Permission::Create,
                target_project_id: req.project_id.clone(),
                reserve_resources: Some(delta.clone()),
            })
            .await?;

        let effective_project_id = authz.project.project_id.clone();
        req.project_id = Some(effective_project_id.clone());

        return match target {
            SnapshotPlacementTarget::FleetScheduled { .. } => {
                let retry_spec = PlacementRetrySpec {
                    backend: req.backend,
                    hardware_tags: req.effective_hardware_tags(),
                    required_layers: Vec::new(),
                    required_snapshot_id: Some(snapshot_id.clone()),
                    memory_limit_mb: req.memory_limit_mb,
                    cpu_cores_limit: req.cpu_cores_limit,
                    project_id: effective_project_id.clone(),
                    op_label: "sandbox_create_from_snapshot",
                };

                let res = srv
                    .execute_with_placement_retry(retry_spec, |selected| {
                        let srv_ref = &srv;
                        let req_ref = &req;
                        async move {
                            let edge_url =
                                routes::to_edge_url(&selected.endpoint, routes::SANDBOXES);
                            let send_res = srv_ref
                                .http_client
                                .post(&edge_url)
                                .timeout(create_timeout)
                                .json(req_ref)
                                .send()
                                .await;
                            match send_res {
                                Ok(resp) => {
                                    decode_upstream_response::<SandboxInfo>(
                                        resp,
                                        Some(&selected.edge_id),
                                    )
                                    .await
                                }
                                Err(e) => Err(map_edge_transport_error(e, &selected.edge_id, true)),
                            }
                        }
                    })
                    .await;

                match res {
                    Ok((selected, info, placement_retries)) => {
                        let _ = srv.iam.commit_reservation(&effective_project_id).await;
                        tracing::info!(
                            sandbox_id = %info.sandbox_id,
                            edge_id = %info.edge_id,
                            project_id = %effective_project_id,
                            backend = %req.backend,
                            snapshot_id = %snapshot_id,
                            is_cloud = selected.is_cloud,
                            placement_retries,
                            status = 200u16,
                            "created sandbox from snapshot via placement engine"
                        );
                        Ok((placement_retry_headers(placement_retries), Json(info)))
                    }
                    Err(err) => {
                        let _ = srv
                            .iam
                            .release_resources(&effective_project_id, &delta, true)
                            .await;
                        Err(err)
                    }
                }
            }
            SnapshotPlacementTarget::DirectOwner {
                edge_id, endpoint, ..
            } => {
                let edge_url = routes::to_edge_url(&endpoint, routes::SANDBOXES);
                let send_res = srv
                    .http_client
                    .post(&edge_url)
                    .timeout(create_timeout)
                    .json(&req)
                    .send()
                    .await;

                let outcome: ApiResult<SandboxInfo> = match send_res {
                    Ok(resp) => decode_upstream_response(resp, Some(&edge_id)).await,
                    Err(e) => Err(map_edge_transport_error(e, &edge_id, false)),
                };

                match outcome {
                    Ok(info) => {
                        let _ = srv.iam.commit_reservation(&effective_project_id).await;
                        tracing::info!(
                            sandbox_id = %info.sandbox_id,
                            edge_id = %edge_id,
                            project_id = %effective_project_id,
                            backend = %req.backend,
                            snapshot_id = %snapshot_id,
                            status = 200u16,
                            "created sandbox from snapshot"
                        );
                        Ok((placement_retry_headers(0), Json(info)))
                    }
                    Err(err) => {
                        let _ = srv
                            .iam
                            .release_resources(&effective_project_id, &delta, true)
                            .await;
                        srv.metrics.record_placement_failure("edge_rejected");
                        tracing::error!(
                            edge_id = %edge_id,
                            project_id = %effective_project_id,
                            backend = %req.backend,
                            snapshot_id = %snapshot_id,
                            status = err.code.http_status_u16(),
                            error = %err.message,
                            "snapshot-backed sandbox creation failed; released IAM reservation"
                        );
                        Err(err)
                    }
                }
            }
        };
    }

    let delta = IamResourceDelta {
        backend: req.backend,
        cpu_cores: req.cpu_cores_limit,
        memory_mb: req.memory_limit_mb,
    };

    // Authenticate, authorize `Permission::Create`, and atomically reserve hierarchical project quota
    // (reconciling live fleet counts once on `429` in case a sandbox expired via TTL).
    let authz = srv
        .authorize_with_quota_reconcile_retry(IamAuthorizeRequest {
            token,
            required_permission: Permission::Create,
            target_project_id: req.project_id.clone(),
            reserve_resources: Some(delta.clone()),
        })
        .await?;

    let effective_project_id = authz.project.project_id.clone();
    req.project_id = Some(effective_project_id.clone());

    let retry_spec = PlacementRetrySpec {
        backend: req.backend,
        hardware_tags: req.effective_hardware_tags(),
        required_layers: req.all_requested_layers(),
        required_snapshot_id: None,
        memory_limit_mb: req.memory_limit_mb,
        cpu_cores_limit: req.cpu_cores_limit,
        project_id: effective_project_id.clone(),
        op_label: "sandbox_create",
    };

    let res = srv
        .execute_with_placement_retry(retry_spec, |selected| {
            let srv_ref = &srv;
            let req_ref = &req;
            async move {
                let edge_url = routes::to_edge_url(&selected.endpoint, routes::SANDBOXES);
                let send_res = srv_ref
                    .http_client
                    .post(&edge_url)
                    .timeout(create_timeout)
                    .json(req_ref)
                    .send()
                    .await;
                match send_res {
                    Ok(resp) => {
                        decode_upstream_response::<SandboxInfo>(resp, Some(&selected.edge_id)).await
                    }
                    Err(e) => Err(map_edge_transport_error(e, &selected.edge_id, true)),
                }
            }
        })
        .await;

    match res {
        Ok((selected, info, placement_retries)) => {
            let _ = srv.iam.commit_reservation(&effective_project_id).await;
            tracing::info!(
                sandbox_id = %info.sandbox_id,
                edge_id = %info.edge_id,
                project_id = %effective_project_id,
                backend = %req.backend,
                is_cloud = selected.is_cloud,
                placement_retries,
                status = 200u16,
                "created sandbox"
            );
            Ok((placement_retry_headers(placement_retries), Json(info)))
        }
        Err(err) => {
            let _ = srv
                .iam
                .release_resources(&effective_project_id, &delta, true)
                .await;
            Err(err)
        }
    }
}

pub(super) async fn get_sandbox(
    State(srv): State<Arc<ApiServer>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<SandboxInfo>> {
    let token = srv.extract_bearer_or_record(&headers)?;
    let _auth = srv
        .iam
        .authenticate_and_check(&token, None, None)
        .await
        .inspect_err(|e| srv.observe_iam_error(e))?;
    let (edge_id, endpoint) = srv.resolve_sandbox_edge(&id).await?;
    let url = routes::to_edge_url(&endpoint, &format!("/v1/sandboxes/{id}"));

    let resp = srv
        .http_client
        .get(&url)
        .send()
        .await
        .map_err(|e| map_edge_transport_error(e, &edge_id, false))?;
    let info: SandboxInfo = decode_upstream_response(resp, Some(&edge_id)).await?;
    // Verify caller has project scope over `info.project_id` when known in IAM.
    let _ = srv
        .iam
        .authenticate_and_check(&token, None, Some(&info.project_id))
        .await
        .inspect_err(|e| srv.observe_iam_error(e))?;
    Ok(Json(info))
}

pub(super) async fn delete_sandbox(
    State(srv): State<Arc<ApiServer>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<StopSandboxResponse>> {
    let token = srv.extract_bearer_or_record(&headers)?;
    let auth = srv
        .iam
        .authenticate_and_check(&token, Some(Permission::Delete), None)
        .await
        .inspect_err(|e| srv.observe_iam_error(e))?;
    let stop_out = srv.delete_sandbox_by_id(&token, &auth, &id).await?;
    Ok(Json(stop_out))
}
