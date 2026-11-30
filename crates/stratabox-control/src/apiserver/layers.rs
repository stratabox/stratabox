//! Immutable layer catalog fanout, metadata merging, OCI import, and O(1)-RAM streaming upload.

use super::ApiServer;
use crate::util::{decode_upstream_response, map_edge_transport_error, ApiJson, ApiQuery};
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap};
use axum::Json;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::iam::{AuthContext, Permission};
use stratabox_proto::models::{
    DeleteLayerResponse, EdgeHeartbeatSnapshot, ImportOciLayerRequest, LayerInfo, ListLayersQuery,
    ListLayersResponse, UploadLayerRequest, UploadLayerStreamQuery,
};
use stratabox_proto::routes;

const LAYER_IMPORT_TIMEOUT: Duration = Duration::from_secs(600);

/// Merge a `LayerInfo` observed on `edge_id` into an existing `(LayerInfo, edge_ids_set)` accumulator.
fn merge_layer_entry(
    acc: &mut Option<(LayerInfo, BTreeSet<String>)>,
    edge_id: String,
    info: LayerInfo,
) {
    match acc {
        None => {
            let mut set = BTreeSet::new();
            set.insert(edge_id);
            for eid in &info.edge_ids {
                if !eid.is_empty() {
                    set.insert(eid.clone());
                }
            }
            *acc = Some((info, set));
        }
        Some((ref mut base, ref mut set)) => {
            set.insert(edge_id);
            for eid in &info.edge_ids {
                if !eid.is_empty() {
                    set.insert(eid.clone());
                }
            }
            if base.size_bytes == 0 && info.size_bytes > 0 {
                base.size_bytes = info.size_bytes;
            }
            if base.sha256.is_empty() && !info.sha256.is_empty() {
                base.sha256 = info.sha256;
            }
            if base.oci_config.is_none() && info.oci_config.is_some() {
                base.oci_config = info.oci_config;
            }
        }
    }
}

impl ApiServer {
    async fn require_layer_write_auth(&self, headers: &HeaderMap) -> ApiResult<AuthContext> {
        let token = self.extract_bearer_or_record(headers)?;
        let auth = self
            .iam
            .authenticate_and_check(&token, None, None)
            .await
            .inspect_err(|e| self.observe_iam_error(e))?;
        if !auth.permissions.contains(&Permission::PackDiff)
            && !auth.permissions.contains(&Permission::Create)
        {
            self.metrics.record_iam_auth_failure("forbidden");
            tracing::warn!(
                reason = "forbidden",
                project_id = %auth.project_id,
                principal = %auth.principal,
                status = 403u16,
                "rejected layer write: principal lacks PackDiff or Create permission"
            );
            return Err(ApiError::forbidden(format!(
                "principal '{}' lacks PackDiff or Create permission required to upload or import layers",
                auth.principal
            )));
        }
        Ok(auth)
    }

    async fn select_layer_target_edge(
        &self,
        operation: &str,
    ) -> ApiResult<EdgeHeartbeatSnapshot> {
        let fleet = self.watcher.fleet_snapshot().await?;
        let mut candidates: Vec<_> = fleet
            .edges
            .into_iter()
            .filter(|e| e.healthy && !e.endpoint.is_empty())
            .collect();
        if candidates.is_empty() {
            return Err(ApiError::resource_exhausted(format!(
                "no healthy edge node available to accept {operation}"
            )));
        }
        // Prefer non-cloud edges with the lowest current load ratio, breaking ties by `edge_id`.
        candidates.sort_by(|a, b| {
            a.is_cloud
                .cmp(&b.is_cloud)
                .then_with(|| a.load_ratio().total_cmp(&b.load_ratio()))
                .then_with(|| a.edge_id.cmp(&b.edge_id))
        });
        Ok(candidates.remove(0))
    }
}

pub(super) async fn list_layers(
    State(srv): State<Arc<ApiServer>>,
    headers: HeaderMap,
    ApiQuery(query): ApiQuery<ListLayersQuery>,
) -> ApiResult<Json<ListLayersResponse>> {
    let token = srv.extract_bearer_or_record(&headers)?;
    let _auth = srv
        .iam
        .authenticate_and_check(&token, None, None)
        .await
        .inspect_err(|e| srv.observe_iam_error(e))?;

    let timeout = srv.fanout_timeout();
    let results = srv
        .fanout_healthy_edges(|(edge_id, endpoint)| {
            let client = srv.http_client.clone();
            let url = routes::to_edge_url(&endpoint, routes::LAYERS);
            let q = query.clone();
            async move {
                match client.get(&url).query(&q).timeout(timeout).send().await {
                    Ok(resp) if resp.status().is_success() => resp
                        .json::<ListLayersResponse>()
                        .await
                        .ok()
                        .map(|r| (edge_id, r)),
                    _ => None,
                }
            }
        })
        .await?;

    let mut merged: BTreeMap<String, Option<(LayerInfo, BTreeSet<String>)>> = BTreeMap::new();
    for (edge_id, resp) in results {
        for info in resp.layers {
            if let Some(kind) = query.kind {
                if info.kind != kind {
                    continue;
                }
            }
            if let Some(ref prefix) = query.prefix {
                if !prefix.is_empty() && !info.layer_id.starts_with(prefix) {
                    continue;
                }
            }
            let slot = merged.entry(info.layer_id.clone()).or_insert(None);
            merge_layer_entry(slot, edge_id.clone(), info);
        }
    }

    let layers = merged
        .into_values()
        .flatten()
        .map(|(mut info, edge_set)| {
            info.edge_ids = edge_set.into_iter().collect();
            info
        })
        .collect();
    Ok(Json(ListLayersResponse { layers }))
}

pub(super) async fn upload_layer(
    State(srv): State<Arc<ApiServer>>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<UploadLayerRequest>,
) -> ApiResult<Json<LayerInfo>> {
    let _auth = srv.require_layer_write_auth(&headers).await?;
    let target = srv.select_layer_target_edge("layer upload").await?;
    let url = routes::to_edge_url(&target.endpoint, routes::LAYERS);

    let resp = srv
        .http_client
        .post(&url)
        .json(&req)
        .send()
        .await
        .map_err(|e| map_edge_transport_error(e, &target.edge_id, false))?;
    let mut info: LayerInfo = decode_upstream_response(resp, Some(&target.edge_id)).await?;
    if !info.edge_ids.iter().any(|e| e == &target.edge_id) {
        info.edge_ids.push(target.edge_id.clone());
        info.edge_ids.sort();
    }
    Ok(Json(info))
}

pub(super) async fn import_oci_layer(
    State(srv): State<Arc<ApiServer>>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<ImportOciLayerRequest>,
) -> ApiResult<Json<LayerInfo>> {
    let _auth = srv.require_layer_write_auth(&headers).await?;
    if req.layer_id.trim().is_empty() {
        return Err(ApiError::invalid_argument("layer_id must not be empty"));
    }
    if req.source.trim().is_empty() {
        return Err(ApiError::invalid_argument("source must not be empty"));
    }
    let target = srv.select_layer_target_edge("OCI layer import").await?;
    let url = routes::to_edge_url(&target.endpoint, routes::LAYERS_IMPORT_OCI);

    let resp = srv
        .http_client
        .post(&url)
        .timeout(LAYER_IMPORT_TIMEOUT)
        .json(&req)
        .send()
        .await
        .map_err(|e| map_edge_transport_error(e, &target.edge_id, false))?;
    let mut info: LayerInfo = decode_upstream_response(resp, Some(&target.edge_id)).await?;
    if !info.edge_ids.iter().any(|e| e == &target.edge_id) {
        info.edge_ids.push(target.edge_id.clone());
        info.edge_ids.sort();
    }
    Ok(Json(info))
}

pub(super) async fn upload_layer_stream(
    State(srv): State<Arc<ApiServer>>,
    headers: HeaderMap,
    ApiQuery(query): ApiQuery<UploadLayerStreamQuery>,
    body: Body,
) -> ApiResult<Json<LayerInfo>> {
    let _auth = srv.require_layer_write_auth(&headers).await?;
    if query.layer_id.trim().is_empty() {
        return Err(ApiError::invalid_argument("layer_id must not be empty"));
    }
    if !matches!(query.format.as_str(), "rootfs_tar" | "oci_tar") {
        return Err(ApiError::invalid_argument(format!(
            "unsupported upload format '{}'; expected 'rootfs_tar' or 'oci_tar'",
            query.format
        )));
    }
    let target = srv
        .select_layer_target_edge("streaming layer upload")
        .await?;
    let url = routes::to_edge_url(&target.endpoint, routes::LAYERS_UPLOAD);

    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/octet-stream");

    let stream_body = reqwest::Body::wrap_stream(body.into_data_stream());
    let resp = srv
        .http_client
        .post(&url)
        .query(&query)
        .header(header::CONTENT_TYPE, content_type)
        .timeout(LAYER_IMPORT_TIMEOUT)
        .body(stream_body)
        .send()
        .await
        .map_err(|e| map_edge_transport_error(e, &target.edge_id, false))?;
    let mut info: LayerInfo = decode_upstream_response(resp, Some(&target.edge_id)).await?;
    if !info.edge_ids.iter().any(|e| e == &target.edge_id) {
        info.edge_ids.push(target.edge_id.clone());
        info.edge_ids.sort();
    }
    Ok(Json(info))
}

pub(super) async fn get_layer(
    State(srv): State<Arc<ApiServer>>,
    headers: HeaderMap,
    Path(raw_id): Path<String>,
) -> ApiResult<Json<LayerInfo>> {
    let token = srv.extract_bearer_or_record(&headers)?;
    let _auth = srv
        .iam
        .authenticate_and_check(&token, None, None)
        .await
        .inspect_err(|e| srv.observe_iam_error(e))?;
    let layer_id = routes::decode_layer_id_path(&raw_id)?;
    let encoded_path = format!(
        "/v1/layers/{}",
        routes::encode_layer_id_for_edge_path(&layer_id)
    );

    let timeout = srv.fanout_timeout();
    let results = srv
        .fanout_healthy_edges(|(edge_id, endpoint)| {
            let client = srv.http_client.clone();
            let url = routes::to_edge_url(&endpoint, &encoded_path);
            async move {
                match client.get(&url).timeout(timeout).send().await {
                    Ok(resp) if resp.status().is_success() => {
                        resp.json::<LayerInfo>().await.ok().map(|info| (edge_id, info))
                    }
                    _ => None,
                }
            }
        })
        .await?;

    let mut found: Option<(LayerInfo, BTreeSet<String>)> = None;
    for (edge_id, info) in results {
        merge_layer_entry(&mut found, edge_id, info);
    }

    match found {
        Some((mut info, edge_set)) => {
            info.edge_ids = edge_set.into_iter().collect();
            Ok(Json(info))
        }
        None => Err(ApiError::not_found(format!("layer '{layer_id}' not found"))),
    }
}

pub(super) async fn delete_layer(
    State(srv): State<Arc<ApiServer>>,
    headers: HeaderMap,
    Path(raw_id): Path<String>,
) -> ApiResult<Json<DeleteLayerResponse>> {
    let token = srv.extract_bearer_or_record(&headers)?;
    let _auth = srv
        .iam
        .authenticate_and_check(&token, Some(Permission::Delete), None)
        .await
        .inspect_err(|e| srv.observe_iam_error(e))?;
    let layer_id = routes::decode_layer_id_path(&raw_id)?;
    let encoded_path = format!(
        "/v1/layers/{}",
        routes::encode_layer_id_for_edge_path(&layer_id)
    );

    let timeout = srv.fanout_timeout();
    let results = srv
        .fanout_healthy_edges(|(edge_id, endpoint)| {
            let client = srv.http_client.clone();
            let url = routes::to_edge_url(&endpoint, &encoded_path);
            async move {
                match client.delete(&url).timeout(timeout).send().await {
                    Ok(resp) if resp.status().is_success() => resp
                        .json::<DeleteLayerResponse>()
                        .await
                        .ok()
                        .map(|r| (edge_id, r)),
                    _ => None,
                }
            }
        })
        .await?;

    let mut deleted_edges = BTreeSet::new();
    let mut any_deleted = false;
    for (edge_id, resp) in results {
        if resp.deleted {
            any_deleted = true;
            if resp.deleted_edges.is_empty() {
                deleted_edges.insert(edge_id);
            } else {
                for eid in resp.deleted_edges {
                    if !eid.is_empty() {
                        deleted_edges.insert(eid);
                    }
                }
            }
        }
    }

    Ok(Json(DeleteLayerResponse {
        layer_id,
        deleted: any_deleted,
        deleted_edges: deleted_edges.into_iter().collect(),
    }))
}
