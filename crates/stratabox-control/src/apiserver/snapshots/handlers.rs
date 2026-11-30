//! HTTP route handlers for `/v1/sandboxes/{id}/snapshots` and `/v1/snapshots/*`.

use super::{parse_optional_json, read_shared_catalog_snapshot_info};
use crate::apiserver::{placement_retry_headers, ApiServer};
use crate::iam::DEFAULT_ROOT_PROJECT_ID;
use crate::util::{decode_upstream_response, map_edge_transport_error};
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::Json;
use std::collections::BTreeMap;
use std::sync::Arc;
use stratabox_proto::error::{ApiResult, ErrorCode};
use stratabox_proto::iam::{IamAuthorizeRequest, IamResourceDelta, Permission};
use stratabox_proto::id::validate_and_encode_snapshot_id;
use stratabox_proto::models::{
    CloneSnapshotRequest, CreateSnapshotRequest, CreateSnapshotResponse, DeleteSnapshotResponse,
    ListSnapshotsResponse, SandboxInfo, SnapshotInfo,
};
use stratabox_proto::routes;

pub(in crate::apiserver) async fn create_sandbox_snapshot(
    State(srv): State<Arc<ApiServer>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> ApiResult<Json<CreateSnapshotResponse>> {
    let token = srv.extract_bearer_or_record(&headers)?;
    let _auth = srv.require_snapshot_create_auth(&headers).await?;
    let req: CreateSnapshotRequest = parse_optional_json(body)?;
    if let Some(ref custom_id) = req.snapshot_id {
        let _ = validate_and_encode_snapshot_id(custom_id)?;
    }

    let (auth, edge_id, endpoint) = srv.authorize_sandbox_access(&token, None, &id).await?;
    let url = routes::to_edge_url(&endpoint, &format!("/v1/sandboxes/{id}/snapshots"));

    let resp = srv
        .http_client
        .post(&url)
        .json(&req)
        .send()
        .await
        .map_err(|e| map_edge_transport_error(e, &edge_id, false))?;
    let mut out: CreateSnapshotResponse = decode_upstream_response(resp, Some(&edge_id)).await?;
    if out.snapshot.edge_id.is_empty() {
        out.snapshot.edge_id = edge_id.clone();
    }
    if out.snapshot.project_id.is_none() {
        out.snapshot.project_id = Some(auth.project_id);
    }
    srv.cache_snapshot_edge(out.snapshot.snapshot_id.clone(), edge_id);
    Ok(Json(out))
}

pub(in crate::apiserver) async fn list_snapshots(
    State(srv): State<Arc<ApiServer>>,
    headers: HeaderMap,
) -> ApiResult<Json<ListSnapshotsResponse>> {
    let token = srv.extract_bearer_or_record(&headers)?;
    let (_auth, allowed_projects) = srv
        .iam
        .authorized_project_subtree(&token, None)
        .await
        .inspect_err(|e| srv.observe_iam_error(e))?;

    let timeout = srv.fanout_timeout();
    let results = srv
        .fanout_healthy_edges(|(edge_id, endpoint)| {
            let client = srv.http_client.clone();
            let url = routes::to_edge_url(&endpoint, routes::SNAPSHOTS);
            async move {
                match client.get(&url).timeout(timeout).send().await {
                    Ok(resp) if resp.status().is_success() => resp
                        .json::<ListSnapshotsResponse>()
                        .await
                        .ok()
                        .map(|r| (edge_id, r)),
                    _ => None,
                }
            }
        })
        .await?;

    let mut by_id: BTreeMap<String, SnapshotInfo> = BTreeMap::new();
    for (edge_id, resp) in results {
        for mut info in resp.snapshots {
            if info.edge_id.is_empty() {
                info.edge_id = edge_id.clone();
            }
            srv.cache_snapshot_edge(info.snapshot_id.clone(), info.edge_id.clone());
            by_id.insert(info.snapshot_id.clone(), info);
        }
    }

    let mut snapshots: Vec<SnapshotInfo> = by_id
        .into_values()
        .filter(|info| match (&allowed_projects, info.project_id.as_deref()) {
            (Some(subtree), Some(pid)) => pid == DEFAULT_ROOT_PROJECT_ID || subtree.contains(pid),
            _ => true,
        })
        .collect();
    snapshots.sort_by(|a, b| {
        b.created_at_ms
            .cmp(&a.created_at_ms)
            .then_with(|| a.snapshot_id.cmp(&b.snapshot_id))
    });
    Ok(Json(ListSnapshotsResponse { snapshots }))
}

pub(in crate::apiserver) async fn get_snapshot(
    State(srv): State<Arc<ApiServer>>,
    headers: HeaderMap,
    Path(raw_snapshot_id): Path<String>,
) -> ApiResult<Json<SnapshotInfo>> {
    let token = srv.extract_bearer_or_record(&headers)?;
    let _auth = srv
        .iam
        .authenticate_and_check(&token, None, None)
        .await
        .inspect_err(|e| srv.observe_iam_error(e))?;
    let (snapshot_id, encoded_id) = validate_and_encode_snapshot_id(&raw_snapshot_id)?;
    let info = match srv.locate_snapshot_owner(&snapshot_id, &encoded_id).await {
        Ok((_edge_id, _endpoint, info)) => info,
        Err(err) if err.code == ErrorCode::NotFound => {
            if let Some(shared_info) = read_shared_catalog_snapshot_info(&snapshot_id) {
                shared_info
            } else {
                return Err(err);
            }
        }
        Err(other) => return Err(other),
    };
    srv.verify_snapshot_read_or_clone_access(&token, None, &info)
        .await?;
    Ok(Json(info))
}

pub(in crate::apiserver) async fn delete_snapshot(
    State(srv): State<Arc<ApiServer>>,
    headers: HeaderMap,
    Path(raw_snapshot_id): Path<String>,
) -> ApiResult<Json<DeleteSnapshotResponse>> {
    let token = srv.extract_bearer_or_record(&headers)?;
    let _auth = srv
        .iam
        .authenticate_and_check(&token, Some(Permission::Delete), None)
        .await
        .inspect_err(|e| srv.observe_iam_error(e))?;
    let (snapshot_id, encoded_id) = validate_and_encode_snapshot_id(&raw_snapshot_id)?;
    let (edge_id, endpoint, info) = srv.locate_snapshot_owner(&snapshot_id, &encoded_id).await?;
    srv.verify_snapshot_delete_access(&token, &info).await?;

    let url = routes::to_edge_url(&endpoint, &format!("/v1/snapshots/{encoded_id}"));
    let resp = srv
        .http_client
        .delete(&url)
        .send()
        .await
        .map_err(|e| map_edge_transport_error(e, &edge_id, false))?;
    let decoded: DeleteSnapshotResponse = decode_upstream_response(resp, Some(&edge_id)).await?;
    srv.snapshot_edges.remove(&snapshot_id);
    Ok(Json(decoded))
}

pub(in crate::apiserver) async fn clone_snapshot(
    State(srv): State<Arc<ApiServer>>,
    headers: HeaderMap,
    Path(raw_snapshot_id): Path<String>,
    body: Bytes,
) -> ApiResult<(HeaderMap, Json<SandboxInfo>)> {
    let token = srv.extract_bearer_or_record(&headers)?;
    let mut req: CloneSnapshotRequest = parse_optional_json(body)?;
    let (snapshot_id, encoded_id) = validate_and_encode_snapshot_id(&raw_snapshot_id)?;

    let _auth = srv
        .iam
        .authenticate_and_check(&token, Some(Permission::Create), req.project_id.as_deref())
        .await
        .inspect_err(|e| srv.observe_iam_error(e))?;

    let resolved = srv
        .resolve_snapshot_for_cluster_clone(&snapshot_id, &encoded_id)
        .await?;
    srv.verify_snapshot_read_or_clone_access(&token, Some(Permission::Create), &resolved.snap)
        .await?;

    let delta = IamResourceDelta {
        backend: resolved.snap.backend,
        cpu_cores: resolved.snap.cpu_cores_limit.max(1),
        memory_mb: resolved.snap.memory_limit_mb,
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

    match srv
        .execute_cluster_snapshot_clone(
            &snapshot_id,
            &encoded_id,
            &resolved,
            &req,
            &effective_project_id,
            true,
        )
        .await
    {
        Ok((info, placement_retries)) => {
            let _ = srv.iam.commit_reservation(&effective_project_id).await;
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
