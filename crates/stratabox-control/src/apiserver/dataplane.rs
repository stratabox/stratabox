//! O(1) stateless sandbox data-plane proxy handlers (`exec`, `stream/*`, `files/*`,
//! `/files/raw`, `/files/tar_stream`, `/transfer_ticket`, `http`, `pause`, `resume`,
//! `pack_diff`, `network_rules`) and stateless `FnCall` fast path.

mod fncall_pty;
pub(super) use fncall_pty::{invoke_fncall, pty_ws_sandbox, strip_token_from_raw_query};

use super::ApiServer;
use crate::util::{decode_upstream_response, map_edge_transport_error, ApiJson};
use axum::body::{Body, Bytes};
use axum::extract::{OriginalUri, Path, State};
use axum::http::HeaderMap;
use axum::response::Response;
use axum::Json;
use std::sync::Arc;
use std::time::Duration;
use stratabox_proto::constants::{
    DEFAULT_EXEC_TIMEOUT_MS, DEFAULT_HTTP_PROXY_TIMEOUT_MS, MAX_TRANSFER_TICKET_TTL_SECS,
};
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::iam::Permission;
use stratabox_proto::models::{
    CloseSessionResponse, ExecRequest, ExecResponse, HttpProxyRequest, HttpProxyResponse,
    PackDiffRequest, PackDiffResponse, PauseResponse, ResumeResponse, StreamInputRequest,
    StreamInputResponse, StreamKillRequest, StreamKillResponse, StreamPollRequest,
    StreamPollResponse, StreamStartRequest, StreamStartResponse, TransferTicketRequest,
    TransferTicketResponse, UpdateNetworkRulesRequest, UpdateNetworkRulesResponse,
};
use stratabox_proto::{now_epoch_ms, routes};

pub(super) async fn exec_sandbox(
    State(srv): State<Arc<ApiServer>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    ApiJson(mut req): ApiJson<ExecRequest>,
) -> ApiResult<(HeaderMap, Json<ExecResponse>)> {
    if req.timeout_ms == 0 {
        req.timeout_ms = DEFAULT_EXEC_TIMEOUT_MS;
    }
    let timeout = Duration::from_millis(req.timeout_ms.saturating_add(10_000));
    srv.proxy_sandbox_post_json(
        &headers,
        None,
        &id,
        &format!("/v1/sandboxes/{id}/exec"),
        &req,
        Some(timeout),
    )
    .await
}

pub(super) async fn stream_start(
    State(srv): State<Arc<ApiServer>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    ApiJson(req): ApiJson<StreamStartRequest>,
) -> ApiResult<(HeaderMap, Json<StreamStartResponse>)> {
    srv.proxy_sandbox_post_json(
        &headers,
        None,
        &id,
        &format!("/v1/sandboxes/{id}/stream/start"),
        &req,
        None,
    )
    .await
}

pub(super) async fn stream_input(
    State(srv): State<Arc<ApiServer>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    ApiJson(req): ApiJson<StreamInputRequest>,
) -> ApiResult<(HeaderMap, Json<StreamInputResponse>)> {
    srv.proxy_sandbox_post_json(
        &headers,
        None,
        &id,
        &format!("/v1/sandboxes/{id}/stream/input"),
        &req,
        None,
    )
    .await
}

pub(super) async fn stream_poll(
    State(srv): State<Arc<ApiServer>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    ApiJson(req): ApiJson<StreamPollRequest>,
) -> ApiResult<(HeaderMap, Json<StreamPollResponse>)> {
    let timeout = req
        .wait_ms
        .map(|ms| Duration::from_millis(ms.saturating_add(5_000)));
    srv.proxy_sandbox_post_json(
        &headers,
        None,
        &id,
        &format!("/v1/sandboxes/{id}/stream/poll"),
        &req,
        timeout,
    )
    .await
}

pub(super) async fn stream_kill(
    State(srv): State<Arc<ApiServer>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    ApiJson(req): ApiJson<StreamKillRequest>,
) -> ApiResult<(HeaderMap, Json<StreamKillResponse>)> {
    srv.proxy_sandbox_post_json(
        &headers,
        None,
        &id,
        &format!("/v1/sandboxes/{id}/stream/kill"),
        &req,
        Some(Duration::from_secs(35)),
    )
    .await
}

pub(super) async fn file_read(
    State(srv): State<Arc<ApiServer>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Body,
) -> ApiResult<Response> {
    srv.proxy_sandbox_raw_stream(
        reqwest::Method::POST,
        &headers,
        None,
        &id,
        &format!("/v1/sandboxes/{id}/files/read"),
        "application/json",
        body,
        None,
    )
    .await
}

pub(super) async fn file_write(
    State(srv): State<Arc<ApiServer>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Body,
) -> ApiResult<Response> {
    srv.proxy_sandbox_raw_stream(
        reqwest::Method::POST,
        &headers,
        None,
        &id,
        &format!("/v1/sandboxes/{id}/files/write"),
        "application/json",
        body,
        None,
    )
    .await
}

pub(super) async fn file_raw_get(
    State(srv): State<Arc<ApiServer>>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let path_and_query = match uri.query() {
        Some(q) if !q.is_empty() => format!("/v1/sandboxes/{id}/files/raw?{q}"),
        _ => format!("/v1/sandboxes/{id}/files/raw"),
    };
    srv.proxy_sandbox_raw_stream(
        reqwest::Method::GET,
        &headers,
        None,
        &id,
        &path_and_query,
        "application/octet-stream",
        Body::empty(),
        None,
    )
    .await
}

pub(super) async fn file_raw_put(
    State(srv): State<Arc<ApiServer>>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    Path(id): Path<String>,
    body: Body,
) -> ApiResult<Response> {
    let path_and_query = match uri.query() {
        Some(q) if !q.is_empty() => format!("/v1/sandboxes/{id}/files/raw?{q}"),
        _ => format!("/v1/sandboxes/{id}/files/raw"),
    };
    srv.proxy_sandbox_raw_stream(
        reqwest::Method::PUT,
        &headers,
        None,
        &id,
        &path_and_query,
        "application/octet-stream",
        body,
        None,
    )
    .await
}

pub(super) async fn file_tar_stream_get(
    State(srv): State<Arc<ApiServer>>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let path_and_query = match uri.query() {
        Some(q) if !q.is_empty() => format!("/v1/sandboxes/{id}/files/tar_stream?{q}"),
        _ => format!("/v1/sandboxes/{id}/files/tar_stream"),
    };
    srv.proxy_sandbox_raw_stream(
        reqwest::Method::GET,
        &headers,
        None,
        &id,
        &path_and_query,
        "application/octet-stream",
        Body::empty(),
        None,
    )
    .await
}

pub(super) async fn create_transfer_ticket(
    State(srv): State<Arc<ApiServer>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> ApiResult<Json<TransferTicketResponse>> {
    let token = srv.extract_bearer_or_record(&headers)?;
    let req: TransferTicketRequest = if body.iter().all(u8::is_ascii_whitespace) {
        TransferTicketRequest::default()
    } else {
        serde_json::from_slice(&body)
            .map_err(|e| ApiError::invalid_argument(format!("invalid JSON payload: {e}")))?
    };

    let (_auth, _edge_id, edge_endpoint) = srv.authorize_sandbox_access(&token, None, &id).await?;
    let ttl_secs = req
        .ttl_secs
        .unwrap_or(srv.config.default_transfer_ticket_ttl_secs)
        .clamp(1, MAX_TRANSFER_TICKET_TTL_SECS);
    let expires_at_ms = now_epoch_ms().saturating_add(ttl_secs.saturating_mul(1_000));
    let ticket = srv.sign_transfer_ticket(&id, expires_at_ms, req.scope)?;

    Ok(Json(TransferTicketResponse {
        sandbox_id: id,
        edge_endpoint,
        ticket,
        expires_at_ms,
    }))
}

pub(super) async fn file_list(
    State(srv): State<Arc<ApiServer>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Body,
) -> ApiResult<Response> {
    srv.proxy_sandbox_raw_stream(
        reqwest::Method::POST,
        &headers,
        None,
        &id,
        &format!("/v1/sandboxes/{id}/files/list"),
        "application/json",
        body,
        None,
    )
    .await
}

pub(super) async fn file_stat(
    State(srv): State<Arc<ApiServer>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Body,
) -> ApiResult<Response> {
    srv.proxy_sandbox_raw_stream(
        reqwest::Method::POST,
        &headers,
        None,
        &id,
        &format!("/v1/sandboxes/{id}/files/stat"),
        "application/json",
        body,
        None,
    )
    .await
}

pub(super) async fn file_delete(
    State(srv): State<Arc<ApiServer>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Body,
) -> ApiResult<Response> {
    srv.proxy_sandbox_raw_stream(
        reqwest::Method::POST,
        &headers,
        None,
        &id,
        &format!("/v1/sandboxes/{id}/files/delete"),
        "application/json",
        body,
        None,
    )
    .await
}

pub(super) async fn file_batch_write(
    State(srv): State<Arc<ApiServer>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Body,
) -> ApiResult<Response> {
    srv.proxy_sandbox_raw_stream(
        reqwest::Method::POST,
        &headers,
        None,
        &id,
        &format!("/v1/sandboxes/{id}/files/batch_write"),
        "application/json",
        body,
        None,
    )
    .await
}

pub(super) async fn file_download_tar(
    State(srv): State<Arc<ApiServer>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Body,
) -> ApiResult<Response> {
    srv.proxy_sandbox_raw_stream(
        reqwest::Method::POST,
        &headers,
        None,
        &id,
        &format!("/v1/sandboxes/{id}/files/download_tar"),
        "application/json",
        body,
        None,
    )
    .await
}

pub(super) async fn diff_files(
    State(srv): State<Arc<ApiServer>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    srv.proxy_sandbox_raw_stream(
        reqwest::Method::GET,
        &headers,
        None,
        &id,
        &format!("/v1/sandboxes/{id}/diff_files"),
        "application/json",
        Body::empty(),
        None,
    )
    .await
}

pub(super) async fn http_proxy(
    State(srv): State<Arc<ApiServer>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    ApiJson(mut req): ApiJson<HttpProxyRequest>,
) -> ApiResult<(HeaderMap, Json<HttpProxyResponse>)> {
    if req.timeout_ms == 0 {
        req.timeout_ms = DEFAULT_HTTP_PROXY_TIMEOUT_MS;
    }
    let timeout = Duration::from_millis(req.timeout_ms.saturating_add(10_000));
    srv.proxy_sandbox_post_json(
        &headers,
        None,
        &id,
        &format!("/v1/sandboxes/{id}/http"),
        &req,
        Some(timeout),
    )
    .await
}

pub(super) async fn close_session(
    State(srv): State<Arc<ApiServer>>,
    headers: HeaderMap,
    Path((id, session_id)): Path<(String, String)>,
    body: Bytes,
) -> ApiResult<(HeaderMap, Json<CloseSessionResponse>)> {
    srv.proxy_sandbox_post_empty_or_json(
        &headers,
        None,
        &id,
        &format!("/v1/sandboxes/{id}/sessions/{session_id}/close"),
        body,
    )
    .await
}

pub(super) async fn pause_sandbox(
    State(srv): State<Arc<ApiServer>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> ApiResult<(HeaderMap, Json<PauseResponse>)> {
    srv.proxy_sandbox_post_empty_or_json(
        &headers,
        Some(Permission::Pause),
        &id,
        &format!("/v1/sandboxes/{id}/pause"),
        body,
    )
    .await
}

pub(super) async fn resume_sandbox(
    State(srv): State<Arc<ApiServer>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> ApiResult<(HeaderMap, Json<ResumeResponse>)> {
    srv.proxy_sandbox_post_empty_or_json(
        &headers,
        Some(Permission::Pause),
        &id,
        &format!("/v1/sandboxes/{id}/resume"),
        body,
    )
    .await
}

pub(super) async fn pack_diff_sandbox(
    State(srv): State<Arc<ApiServer>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    ApiJson(req): ApiJson<PackDiffRequest>,
) -> ApiResult<(HeaderMap, Json<PackDiffResponse>)> {
    srv.proxy_sandbox_post_json(
        &headers,
        Some(Permission::PackDiff),
        &id,
        &format!("/v1/sandboxes/{id}/pack_diff"),
        &req,
        None,
    )
    .await
}

pub(super) async fn update_network_rules(
    State(srv): State<Arc<ApiServer>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    ApiJson(req): ApiJson<UpdateNetworkRulesRequest>,
) -> ApiResult<Json<UpdateNetworkRulesResponse>> {
    let token = srv.extract_bearer_or_record(&headers)?;
    let (auth, edge_id, endpoint) = srv
        .authorize_sandbox_access(&token, Some(Permission::UpdateNetwork), &id)
        .await?;
    let url = routes::to_edge_url(&endpoint, &format!("/v1/sandboxes/{id}/network_rules"));

    let resp = srv
        .http_client
        .patch(&url)
        .json(&req)
        .send()
        .await
        .map_err(|e| map_edge_transport_error(e, &edge_id, false))?;
    let decoded: UpdateNetworkRulesResponse =
        decode_upstream_response(resp, Some(&edge_id)).await?;
    tracing::info!(
        sandbox_id = %id,
        edge_id = %edge_id,
        project_id = %auth.project_id,
        allowlist_len = decoded.custom_network_allowlist.len(),
        status = 200u16,
        "updated sandbox network rules"
    );
    Ok(Json(decoded))
}

