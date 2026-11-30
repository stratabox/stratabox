//! Parallel branch `POST /v1/sandboxes/{id}/fork` handler with multi-edge cluster overflow.

use crate::apiserver::snapshots::ResolvedClusterSnapshot;
use crate::apiserver::ApiServer;
use crate::util::{decode_upstream_response, map_edge_transport_error};
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::Json;
use futures::future::join_all;
use std::sync::Arc;
use std::time::{Duration, Instant};
use stratabox_proto::constants::DEFAULT_CREATE_TIMEOUT_MS;
use stratabox_proto::error::{ApiError, ApiResult, ErrorCode};
use stratabox_proto::iam::{IamAuthorizeRequest, IamResourceDelta, Permission};
use stratabox_proto::id::validate_and_encode_snapshot_id;
use stratabox_proto::models::{
    CloneSnapshotRequest, CreateSnapshotRequest, CreateSnapshotResponse, ForkSandboxRequest,
    ForkSandboxResponse, SandboxInfo, SnapshotKind, MAX_FORK_COUNT,
};
use stratabox_proto::routes;

pub(in crate::apiserver) async fn fork_sandbox(
    State(srv): State<Arc<ApiServer>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> ApiResult<Json<ForkSandboxResponse>> {
    let token = srv.extract_bearer_or_record(&headers)?;
    let _auth = srv
        .iam
        .authenticate_and_check(&token, Some(Permission::Create), None)
        .await
        .inspect_err(|e| srv.observe_iam_error(e))?;

    let slice = if body.is_empty() {
        b"{}".as_slice()
    } else {
        body.as_ref()
    };
    let req: ForkSandboxRequest = serde_json::from_slice(slice)
        .map_err(|e| ApiError::invalid_argument(format!("invalid JSON payload: {e}")))?;

    if req.count == 0 || req.count > MAX_FORK_COUNT {
        return Err(ApiError::invalid_argument(format!(
            "fork count must be between 1 and {MAX_FORK_COUNT} (got {})",
            req.count
        )));
    }

    let started = Instant::now();
    let (parent_edge_id, parent_endpoint) = srv.resolve_sandbox_edge(&id).await?;
    let parent_url = routes::to_edge_url(&parent_endpoint, &format!("/v1/sandboxes/{id}"));
    let parent_resp = srv
        .http_client
        .get(&parent_url)
        .send()
        .await
        .map_err(|e| map_edge_transport_error(e, &parent_edge_id, false))?;
    let parent_info: SandboxInfo =
        decode_upstream_response(parent_resp, Some(&parent_edge_id)).await?;

    let _ = srv
        .iam
        .authenticate_and_check(
            &token,
            Some(Permission::Create),
            Some(&parent_info.project_id),
        )
        .await
        .inspect_err(|e| srv.observe_iam_error(e))?;

    let unit_delta = IamResourceDelta {
        backend: parent_info.backend,
        cpu_cores: parent_info.cpu_cores_limit.max(1),
        memory_mb: parent_info.memory_limit_mb,
    };
    let effective_project_id = parent_info.project_id.clone();

    let mut reserved_count = 0usize;
    for _ in 0..req.count {
        match srv
            .authorize_with_quota_reconcile_retry(IamAuthorizeRequest {
                token: token.clone(),
                required_permission: Permission::Create,
                target_project_id: Some(effective_project_id.clone()),
                reserve_resources: Some(unit_delta.clone()),
            })
            .await
        {
            Ok(_) => reserved_count += 1,
            Err(err) => {
                for _ in 0..reserved_count {
                    let _ = srv
                        .iam
                        .release_resources(&effective_project_id, &unit_delta, true)
                        .await;
                }
                return Err(err);
            }
        }
    }

    let fork_timeout = Duration::from_millis(DEFAULT_CREATE_TIMEOUT_MS.saturating_add(15_000));
    let edge_fork_url = routes::to_edge_url(&parent_endpoint, &format!("/v1/sandboxes/{id}/fork"));
    let fast_res: ApiResult<ForkSandboxResponse> = match srv
        .http_client
        .post(&edge_fork_url)
        .timeout(fork_timeout)
        .json(&req)
        .send()
        .await
    {
        Ok(resp) => decode_upstream_response(resp, Some(&parent_edge_id)).await,
        Err(e) => Err(map_edge_transport_error(e, &parent_edge_id, false)),
    };

    match fast_res {
        Ok(fork_resp) => {
            for _ in 0..req.count {
                let _ = srv.iam.commit_reservation(&effective_project_id).await;
            }
            srv.cache_snapshot_edge(fork_resp.snapshot_id.clone(), parent_edge_id);
            Ok(Json(fork_resp))
        }
        Err(edge_err) if edge_err.code == ErrorCode::ResourceExhausted => {
            let snap_url =
                routes::to_edge_url(&parent_endpoint, &format!("/v1/sandboxes/{id}/snapshots"));
            let snap_req = CreateSnapshotRequest {
                snapshot_id: None,
                snapshot_kind: SnapshotKind::Diff,
                keep_running: true,
                labels: req.labels.clone(),
            };
            let snap_res: ApiResult<CreateSnapshotResponse> = match srv
                .http_client
                .post(&snap_url)
                .timeout(fork_timeout)
                .json(&snap_req)
                .send()
                .await
            {
                Ok(resp) => decode_upstream_response(resp, Some(&parent_edge_id)).await,
                Err(e) => Err(map_edge_transport_error(e, &parent_edge_id, false)),
            };

            let mut snap_out = match snap_res {
                Ok(s) => s,
                Err(snap_err) => {
                    for _ in 0..req.count {
                        let _ = srv
                            .iam
                            .release_resources(&effective_project_id, &unit_delta, true)
                            .await;
                    }
                    return Err(snap_err);
                }
            };
            if snap_out.snapshot.edge_id.is_empty() {
                snap_out.snapshot.edge_id = parent_edge_id.clone();
            }
            let snap_id = snap_out.snapshot.snapshot_id.clone();
            let (_, encoded_snap_id) = validate_and_encode_snapshot_id(&snap_id)?;
            srv.cache_snapshot_edge(snap_id.clone(), parent_edge_id.clone());

            let _ = srv.watcher.poll_fleet_now().await;

            let resolved = ResolvedClusterSnapshot {
                owner_edge_id: Some(parent_edge_id),
                owner_endpoint: Some(parent_endpoint),
                snap: snap_out.snapshot,
                advertised_in_fleet: true,
            };

            let ttl_running_stop = req.ttl_secs.unwrap_or(parent_info.ttl_running_stop);
            let ttl_max_lifetime = parent_info.ttl_max_lifetime.max(ttl_running_stop);
            let idle_auto_pause_ms = match req.auto_pause_idle_secs {
                Some(0) => None,
                Some(secs) => Some(secs.saturating_mul(1000)),
                None => parent_info.idle_auto_pause_ms,
            };

            let clone_req = CloneSnapshotRequest {
                restore_mode: req.restore_mode,
                project_id: Some(effective_project_id.clone()),
                task_id: parent_info.task_id.clone(),
                ttl_running_stop: Some(ttl_running_stop),
                ttl_max_lifetime: Some(ttl_max_lifetime),
                network_rules: parent_info.network_rules.clone(),
                custom_network_allowlist: parent_info.custom_network_allowlist.clone(),
                qos_class: Some(parent_info.qos_class),
                idle_auto_pause_ms,
                knowledge_cutoff: parent_info.knowledge_cutoff.clone(),
                blocked_repos: parent_info.blocked_repos.clone(),
            };

            let clone_futs = (0..req.count).map(|_| {
                let srv_ref = &srv;
                let snap_id_ref = &snap_id;
                let encoded_ref = &encoded_snap_id;
                let resolved_ref = &resolved;
                let clone_req_ref = &clone_req;
                let proj_ref = &effective_project_id;
                async move {
                    srv_ref
                        .execute_cluster_snapshot_clone(
                            snap_id_ref,
                            encoded_ref,
                            resolved_ref,
                            clone_req_ref,
                            proj_ref,
                            false,
                        )
                        .await
                }
            });

            let outcomes = join_all(clone_futs).await;
            let mut spawned = Vec::with_capacity(req.count);
            let mut first_err: Option<ApiError> = None;
            for res in outcomes {
                match res {
                    Ok((info, _retries)) => spawned.push(info),
                    Err(e) => {
                        if first_err.is_none() {
                            first_err = Some(e);
                        }
                    }
                }
            }

            if let Some(err) = first_err {
                for sbx in &spawned {
                    if let Ok(Some(ep)) = srv.watcher.resolve_edge_endpoint(&sbx.edge_id).await {
                        let del_url = routes::to_edge_url(
                            &ep,
                            &format!("/v1/sandboxes/{}", sbx.sandbox_id),
                        );
                        let _ = srv.http_client.delete(&del_url).send().await;
                    }
                }
                for _ in 0..req.count {
                    let _ = srv
                        .iam
                        .release_resources(&effective_project_id, &unit_delta, true)
                        .await;
                }
                return Err(err);
            }

            for _ in 0..req.count {
                let _ = srv.iam.commit_reservation(&effective_project_id).await;
            }

            Ok(Json(ForkSandboxResponse {
                parent_id: parent_info.sandbox_id.to_string(),
                snapshot_id: snap_id,
                sandboxes: spawned,
                duration_ms: started.elapsed().as_millis() as u64,
            }))
        }
        Err(other_err) => {
            for _ in 0..req.count {
                let _ = srv
                    .iam
                    .release_resources(&effective_project_id, &unit_delta, true)
                    .await;
            }
            Err(other_err)
        }
    }
}
