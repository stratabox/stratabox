//! Axum HTTP router (`/v1/edge/*`, `/healthz`, and `/metrics`) wired to `stratabox_proto::routes`.
//!
//! `EdgeJson` and `EdgeQuery` map request deserialization failures to structured
//! `400 INVALID_ARGUMENT` `ApiError` responses rather than plain-text rejections.

mod dataplane_routes;
mod snapshot_routes;

#[cfg(test)]
mod tests;

use crate::service::EdgeDaemon;
use axum::body::{Body, Bytes};
use axum::extract::rejection::QueryRejection;
use axum::extract::{
    DefaultBodyLimit, FromRequest, FromRequestParts, MatchedPath, Path, Query, Request, State,
};
use axum::http::header::{self, HeaderMap, HeaderName};
use axum::http::request::Parts;
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::{any, get, patch, post};
use axum::{Json, Router};
use dataplane_routes::{
    handle_close_session, handle_diff_files, handle_download_tar, handle_exec,
    handle_file_batch_write, handle_file_delete, handle_file_list, handle_file_raw_get,
    handle_file_raw_put, handle_file_read, handle_file_stat, handle_file_write, handle_http_proxy,
    handle_pack_diff, handle_stream_input, handle_stream_kill, handle_stream_poll,
    handle_stream_start, handle_tar_stream_get,
};
use serde::de::DeserializeOwned;
use snapshot_routes::{
    handle_clone_snapshot, handle_create_sandbox_snapshot, handle_delete_snapshot,
    handle_fork_sandbox, handle_get_snapshot, handle_get_snapshot_artifact,
    handle_get_snapshot_remote_manifest, handle_list_snapshots,
};
use std::time::Instant;
use stratabox_proto::metrics::PROMETHEUS_CONTENT_TYPE;
use stratabox_proto::routes;
use stratabox_proto::{
    ApiError, ApiResult, CreateSandboxRequest, DeleteLayerResponse, EdgeHeartbeatSnapshot,
    FnCallInvokeRequest, FnCallInvokeResponse, ImportOciLayerRequest, LayerInfo, ListLayersQuery,
    ListLayersResponse, ListSandboxesQuery, ListSandboxesResponse, PauseResponse, ResumeResponse,
    SandboxInfo, StopSandboxResponse, UpdateNetworkRulesRequest, UpdateNetworkRulesResponse,
    UploadLayerRequest, UploadLayerStreamQuery, HEADER_SNAPSHOT_SOURCE, MAX_RPC_FRAME_BYTES,
};
use tower_http::trace::TraceLayer;

/// JSON request-body extractor mapping parse failures into `ApiError::invalid_argument` (`400`).
pub struct EdgeJson<T>(pub T);

impl<S, T> FromRequest<S> for EdgeJson<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let bytes = Bytes::from_request(req, state)
            .await
            .map_err(|e| ApiError::invalid_argument(format!("failed reading request body: {e}")))?;
        let slice = if bytes.is_empty() {
            b"{}".as_slice()
        } else {
            bytes.as_ref()
        };
        let parsed = serde_json::from_slice::<T>(slice)
            .map_err(|e| ApiError::invalid_argument(format!("invalid JSON payload: {e}")))?;
        Ok(Self(parsed))
    }
}

/// Query-string extractor mapping parse failures into `ApiError::invalid_argument` (`400`).
pub struct EdgeQuery<T>(pub T);

impl<S, T> FromRequestParts<S> for EdgeQuery<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        match Query::<T>::from_request_parts(parts, state).await {
            Ok(Query(val)) => Ok(Self(val)),
            Err(rejection) => {
                let msg = match rejection {
                    QueryRejection::FailedToDeserializeQueryString(e) => {
                        format!("invalid query parameters: {}", e.body_text())
                    }
                    other => other.body_text(),
                };
                Err(ApiError::invalid_argument(msg))
            }
        }
    }
}

/// Construct the complete Axum router for a StrataBox `EdgeDaemon`.
pub fn build_edge_router(daemon: EdgeDaemon) -> Router {
    let standard_routes = Router::new()
        .route(routes::HEALTHZ, get(handle_healthz))
        .route(routes::METRICS, get(handle_metrics))
        .route(routes::EDGE_HEARTBEAT, get(handle_heartbeat))
        .route(
            routes::EDGE_LAYERS,
            get(handle_list_layers).post(handle_upload_layer),
        )
        .route(
            routes::EDGE_LAYERS_IMPORT_OCI,
            post(handle_import_oci_layer),
        )
        .route(
            routes::EDGE_LAYER_BY_ID,
            get(handle_get_layer).delete(handle_delete_layer),
        )
        .route(
            routes::EDGE_SANDBOXES,
            get(handle_list_sandboxes).post(handle_create_sandbox),
        )
        .route(
            routes::EDGE_SANDBOX_BY_ID,
            get(handle_get_sandbox).delete(handle_stop_sandbox),
        )
        .route(routes::EDGE_SANDBOX_EXEC, post(handle_exec))
        .route(routes::EDGE_SANDBOX_STREAM_START, post(handle_stream_start))
        .route(routes::EDGE_SANDBOX_STREAM_INPUT, post(handle_stream_input))
        .route(routes::EDGE_SANDBOX_STREAM_POLL, post(handle_stream_poll))
        .route(routes::EDGE_SANDBOX_STREAM_KILL, post(handle_stream_kill))
        .route(routes::EDGE_SANDBOX_FILE_READ, post(handle_file_read))
        .route(routes::EDGE_SANDBOX_FILE_WRITE, post(handle_file_write))
        .route(
            routes::EDGE_SANDBOX_FILES_BATCH_WRITE,
            post(handle_file_batch_write),
        )
        .route(
            routes::EDGE_SANDBOX_FILES_DOWNLOAD_TAR,
            post(handle_download_tar),
        )
        .route(routes::EDGE_SANDBOX_FILE_LIST, post(handle_file_list))
        .route(routes::EDGE_SANDBOX_FILE_STAT, post(handle_file_stat))
        .route(routes::EDGE_SANDBOX_FILE_DELETE, post(handle_file_delete))
        .route(routes::EDGE_SANDBOX_DIFF_FILES, get(handle_diff_files))
        .route(routes::EDGE_SANDBOX_HTTP_PROXY, post(handle_http_proxy))
        .route(
            routes::EDGE_SANDBOX_PTY_WS,
            get(crate::service::dataplane::handle_pty_ws),
        )
        .route(
            routes::EDGE_SANDBOX_PORT_TUNNEL,
            any(crate::service::dataplane::handle_port_tunnel),
        )
        .route(
            routes::EDGE_SANDBOX_SESSION_CLOSE,
            post(handle_close_session),
        )
        .route(routes::EDGE_SANDBOX_PAUSE, post(handle_pause))
        .route(routes::EDGE_SANDBOX_RESUME, post(handle_resume))
        .route(routes::EDGE_SANDBOX_PACK_DIFF, post(handle_pack_diff))
        .route(
            routes::EDGE_SANDBOX_NETWORK_RULES,
            patch(handle_update_network_rules),
        )
        .route(
            routes::EDGE_SANDBOX_SNAPSHOTS,
            post(handle_create_sandbox_snapshot),
        )
        .route(routes::EDGE_SNAPSHOTS, get(handle_list_snapshots))
        .route(
            routes::EDGE_SNAPSHOT_BY_ID,
            get(handle_get_snapshot).delete(handle_delete_snapshot),
        )
        .route(routes::EDGE_SNAPSHOT_CLONE, post(handle_clone_snapshot))
        .route(
            routes::EDGE_SNAPSHOT_REMOTE_MANIFEST,
            get(handle_get_snapshot_remote_manifest),
        )
        .route(
            routes::EDGE_SNAPSHOT_ARTIFACT,
            get(handle_get_snapshot_artifact),
        )
        .route(routes::EDGE_SANDBOX_FORK, post(handle_fork_sandbox))
        .route(routes::EDGE_FNCALL_INVOKE, post(handle_fncall_invoke))
        .layer(DefaultBodyLimit::max(MAX_RPC_FRAME_BYTES));

    let streaming_routes = Router::new()
        .route(routes::EDGE_LAYERS_UPLOAD, post(handle_upload_layer_stream))
        .route(
            routes::EDGE_SANDBOX_FILE_RAW,
            get(handle_file_raw_get).put(handle_file_raw_put),
        )
        .route(routes::EDGE_SANDBOX_TAR_STREAM, get(handle_tar_stream_get))
        .layer(DefaultBodyLimit::disable());

    standard_routes
        .merge(streaming_routes)
        .route_layer(middleware::from_fn_with_state(
            daemon.clone(),
            track_http_metrics,
        ))
        .layer(TraceLayer::new_for_http())
        .with_state(daemon)
}

async fn track_http_metrics(State(edge): State<EdgeDaemon>, req: Request, next: Next) -> Response {
    let method = req.method().as_str().to_string();
    let route = req
        .extensions()
        .get::<MatchedPath>()
        .map(|p| p.as_str().to_string())
        .unwrap_or_else(|| "unmatched".to_string());
    let started = Instant::now();
    let resp = next.run(req).await;
    edge.record_http_request(&method, &route, resp.status().as_u16(), started.elapsed());
    resp
}

pub(super) fn log_5xx_if_needed(
    edge: &EdgeDaemon,
    op: &'static str,
    resource_id: Option<&str>,
    err: &ApiError,
) {
    if err.status_code().is_server_error() {
        tracing::error!(
            edge_id = %edge.edge_id(),
            op,
            resource_id = resource_id.unwrap_or(""),
            status = err.status_code().as_u16(),
            code = ?err.code,
            message = %err.message,
            "edge {op} failed"
        );
    }
}

pub(super) fn extract_snapshot_source_header(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(HEADER_SNAPSHOT_SOURCE)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

async fn handle_list_layers(
    State(edge): State<EdgeDaemon>,
    EdgeQuery(query): EdgeQuery<ListLayersQuery>,
) -> ApiResult<Json<ListLayersResponse>> {
    Ok(Json(edge.list_layers(&query)))
}

async fn handle_upload_layer(
    State(edge): State<EdgeDaemon>,
    EdgeJson(req): EdgeJson<UploadLayerRequest>,
) -> ApiResult<Json<LayerInfo>> {
    let info = edge
        .upload_layer(req)
        .await
        .inspect_err(|err| log_5xx_if_needed(&edge, "upload_layer", None, err))?;
    Ok(Json(info))
}

async fn handle_import_oci_layer(
    State(edge): State<EdgeDaemon>,
    EdgeJson(req): EdgeJson<ImportOciLayerRequest>,
) -> ApiResult<Json<LayerInfo>> {
    let info = edge
        .import_oci_layer(req)
        .await
        .inspect_err(|err| log_5xx_if_needed(&edge, "import_oci_layer", None, err))?;
    Ok(Json(info))
}

async fn handle_upload_layer_stream(
    State(edge): State<EdgeDaemon>,
    EdgeQuery(q): EdgeQuery<UploadLayerStreamQuery>,
    body: Body,
) -> ApiResult<Json<LayerInfo>> {
    let info = edge
        .upload_layer_stream(&q.layer_id, q.kind, &q.format, q.overwrite, body)
        .await
        .inspect_err(|err| {
            log_5xx_if_needed(&edge, "upload_layer_stream", Some(&q.layer_id), err)
        })?;
    Ok(Json(info))
}

async fn handle_get_layer(
    State(edge): State<EdgeDaemon>,
    Path(raw_id): Path<String>,
) -> ApiResult<Json<LayerInfo>> {
    let layer_id = routes::decode_layer_id_path(&raw_id)?;
    Ok(Json(edge.get_layer(&layer_id)?))
}

async fn handle_delete_layer(
    State(edge): State<EdgeDaemon>,
    Path(raw_id): Path<String>,
) -> ApiResult<Json<DeleteLayerResponse>> {
    let layer_id = routes::decode_layer_id_path(&raw_id)?;
    Ok(Json(edge.delete_layer(&layer_id).await?))
}

async fn handle_list_sandboxes(
    State(edge): State<EdgeDaemon>,
    EdgeQuery(query): EdgeQuery<ListSandboxesQuery>,
) -> ApiResult<Json<ListSandboxesResponse>> {
    Ok(Json(edge.list_sandboxes(&query)))
}

async fn handle_healthz(State(edge): State<EdgeDaemon>) -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "status": "ok",
        "edge_id": edge.edge_id(),
    }))
}

async fn handle_metrics(
    State(edge): State<EdgeDaemon>,
) -> (StatusCode, [(HeaderName, &'static str); 1], String) {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, PROMETHEUS_CONTENT_TYPE)],
        edge.render_prometheus_metrics(),
    )
}

async fn handle_heartbeat(State(edge): State<EdgeDaemon>) -> Json<EdgeHeartbeatSnapshot> {
    Json(edge.heartbeat_snapshot())
}

async fn handle_create_sandbox(
    State(edge): State<EdgeDaemon>,
    headers: HeaderMap,
    EdgeJson(req): EdgeJson<CreateSandboxRequest>,
) -> ApiResult<Json<SandboxInfo>> {
    let src = extract_snapshot_source_header(&headers);
    let info = edge
        .create_sandbox_with_source(req, src)
        .await
        .inspect_err(|err| log_5xx_if_needed(&edge, "create_sandbox", None, err))?;
    Ok(Json(info))
}

async fn handle_get_sandbox(
    State(edge): State<EdgeDaemon>,
    Path(id): Path<String>,
) -> ApiResult<Json<SandboxInfo>> {
    Ok(Json(edge.get_sandbox(&id)?))
}

async fn handle_stop_sandbox(
    State(edge): State<EdgeDaemon>,
    Path(id): Path<String>,
) -> ApiResult<Json<StopSandboxResponse>> {
    let resp = edge
        .stop_sandbox(&id)
        .await
        .inspect_err(|err| log_5xx_if_needed(&edge, "stop_sandbox", Some(&id), err))?;
    Ok(Json(resp))
}

async fn handle_pause(
    State(edge): State<EdgeDaemon>,
    Path(id): Path<String>,
) -> ApiResult<Json<PauseResponse>> {
    let resp = edge
        .pause_sandbox(&id)
        .await
        .inspect_err(|err| log_5xx_if_needed(&edge, "pause_sandbox", Some(&id), err))?;
    Ok(Json(resp))
}

async fn handle_resume(
    State(edge): State<EdgeDaemon>,
    Path(id): Path<String>,
) -> ApiResult<Json<ResumeResponse>> {
    let resp = edge
        .resume_sandbox(&id)
        .await
        .inspect_err(|err| log_5xx_if_needed(&edge, "resume_sandbox", Some(&id), err))?;
    Ok(Json(resp))
}

async fn handle_update_network_rules(
    State(edge): State<EdgeDaemon>,
    Path(id): Path<String>,
    EdgeJson(req): EdgeJson<UpdateNetworkRulesRequest>,
) -> ApiResult<Json<UpdateNetworkRulesResponse>> {
    Ok(Json(edge.update_network_rules(&id, req).await?))
}

async fn handle_fncall_invoke(
    State(edge): State<EdgeDaemon>,
    EdgeJson(req): EdgeJson<FnCallInvokeRequest>,
) -> ApiResult<Json<FnCallInvokeResponse>> {
    let resp = edge
        .invoke_fncall(req)
        .await
        .inspect_err(|err| log_5xx_if_needed(&edge, "fncall_invoke", None, err))?;
    Ok(Json(resp))
}
