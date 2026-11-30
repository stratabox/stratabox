//! Axum route handlers for sandbox command execution, interactive streams, file/tar operations,
//! HTTP proxy, and session management.

use super::{log_5xx_if_needed, EdgeJson, EdgeQuery};
use crate::service::{AutoResumeOutcome, EdgeDaemon};
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::header::{self, HeaderMap, HeaderName, HeaderValue};
use axum::http::StatusCode;
use axum::response::Response;
use axum::Json;
use stratabox_proto::{
    ApiResult, BatchFileWriteRequest, BatchFileWriteResponse, CloseSessionResponse,
    DownloadTarRequest, DownloadTarResponse, ExecRequest, ExecResponse, FileDeleteRequest,
    FileDeleteResponse, FileListRequest, FileListResponse, FileReadRequest, FileReadResponse,
    FileStatRequest, FileStatResponse, FileWriteRequest, FileWriteResponse, HttpProxyRequest,
    HttpProxyResponse, ListModifiedFilesResponse, PackDiffRequest, PackDiffResponse,
    RawFileReadQuery, RawFileWriteQuery, RawTarStreamQuery, StreamInputRequest,
    StreamInputResponse, StreamKillRequest, StreamKillResponse, StreamPollRequest,
    StreamPollResponse, StreamStartRequest, StreamStartResponse, HEADER_AUTO_RESUMED,
    HEADER_AUTO_RESUME_MS,
};

fn apply_auto_resume_headers_to_map(headers: &mut HeaderMap, outcome: AutoResumeOutcome) {
    headers.insert(
        HeaderName::from_static(HEADER_AUTO_RESUMED),
        HeaderValue::from_static(if outcome.auto_resumed {
            "true"
        } else {
            "false"
        }),
    );
    if let Ok(ms_val) = HeaderValue::from_str(&outcome.auto_resume_ms.to_string()) {
        headers.insert(HeaderName::from_static(HEADER_AUTO_RESUME_MS), ms_val);
    }
}

fn with_auto_resume_headers<T>(payload: T, outcome: AutoResumeOutcome) -> (HeaderMap, Json<T>) {
    let mut headers = HeaderMap::new();
    apply_auto_resume_headers_to_map(&mut headers, outcome);
    (headers, Json(payload))
}

pub(super) async fn handle_exec(
    State(edge): State<EdgeDaemon>,
    Path(id): Path<String>,
    EdgeJson(req): EdgeJson<ExecRequest>,
) -> ApiResult<(HeaderMap, Json<ExecResponse>)> {
    let resp = edge
        .exec(&id, req)
        .await
        .inspect_err(|err| log_5xx_if_needed(&edge, "exec", Some(&id), err))?;
    let outcome = AutoResumeOutcome {
        auto_resumed: resp.auto_resumed,
        auto_resume_ms: resp.auto_resume_ms,
    };
    Ok(with_auto_resume_headers(resp, outcome))
}

pub(super) async fn handle_stream_start(
    State(edge): State<EdgeDaemon>,
    Path(id): Path<String>,
    EdgeJson(req): EdgeJson<StreamStartRequest>,
) -> ApiResult<(HeaderMap, Json<StreamStartResponse>)> {
    let (resp, outcome) = edge.stream_start_with_outcome(&id, req).await?;
    Ok(with_auto_resume_headers(resp, outcome))
}

pub(super) async fn handle_stream_input(
    State(edge): State<EdgeDaemon>,
    Path(id): Path<String>,
    EdgeJson(req): EdgeJson<StreamInputRequest>,
) -> ApiResult<(HeaderMap, Json<StreamInputResponse>)> {
    let (resp, outcome) = edge.stream_input_with_outcome(&id, req).await?;
    Ok(with_auto_resume_headers(resp, outcome))
}

pub(super) async fn handle_stream_poll(
    State(edge): State<EdgeDaemon>,
    Path(id): Path<String>,
    EdgeJson(req): EdgeJson<StreamPollRequest>,
) -> ApiResult<(HeaderMap, Json<StreamPollResponse>)> {
    let (resp, outcome) = edge.stream_poll_with_outcome(&id, req).await?;
    Ok(with_auto_resume_headers(resp, outcome))
}

pub(super) async fn handle_stream_kill(
    State(edge): State<EdgeDaemon>,
    Path(id): Path<String>,
    EdgeJson(req): EdgeJson<StreamKillRequest>,
) -> ApiResult<(HeaderMap, Json<StreamKillResponse>)> {
    let (resp, outcome) = edge.stream_kill_with_outcome(&id, req).await?;
    Ok(with_auto_resume_headers(resp, outcome))
}

pub(super) async fn handle_file_read(
    State(edge): State<EdgeDaemon>,
    headers: HeaderMap,
    Path(id): Path<String>,
    EdgeJson(req): EdgeJson<FileReadRequest>,
) -> ApiResult<(HeaderMap, Json<FileReadResponse>)> {
    edge.check_transfer_ticket(&headers, &id, false)?;
    let (resp, outcome) = edge.file_read_with_outcome(&id, req).await?;
    Ok(with_auto_resume_headers(resp, outcome))
}

pub(super) async fn handle_file_write(
    State(edge): State<EdgeDaemon>,
    headers: HeaderMap,
    Path(id): Path<String>,
    EdgeJson(req): EdgeJson<FileWriteRequest>,
) -> ApiResult<(HeaderMap, Json<FileWriteResponse>)> {
    edge.check_transfer_ticket(&headers, &id, true)?;
    let (resp, outcome) = edge.file_write_with_outcome(&id, req).await?;
    Ok(with_auto_resume_headers(resp, outcome))
}

pub(super) async fn handle_file_raw_get(
    State(edge): State<EdgeDaemon>,
    headers: HeaderMap,
    Path(id): Path<String>,
    EdgeQuery(query): EdgeQuery<RawFileReadQuery>,
) -> ApiResult<Response> {
    edge.check_transfer_ticket(&headers, &id, false)?;
    let (body, content_len, outcome) = edge
        .file_read_raw_stream(&id, query)
        .await
        .inspect_err(|err| log_5xx_if_needed(&edge, "file_raw_get", Some(&id), err))?;
    let mut resp = Response::new(body);
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    if let Some(len) = content_len {
        if let Ok(hv) = HeaderValue::from_str(&len.to_string()) {
            resp.headers_mut().insert(header::CONTENT_LENGTH, hv);
        }
    }
    apply_auto_resume_headers_to_map(resp.headers_mut(), outcome);
    Ok(resp)
}

pub(super) async fn handle_file_raw_put(
    State(edge): State<EdgeDaemon>,
    headers: HeaderMap,
    Path(id): Path<String>,
    EdgeQuery(query): EdgeQuery<RawFileWriteQuery>,
    body: Body,
) -> ApiResult<(HeaderMap, Json<FileWriteResponse>)> {
    edge.check_transfer_ticket(&headers, &id, true)?;
    let (resp, outcome) = edge
        .file_write_raw_stream(&id, query, body)
        .await
        .inspect_err(|err| log_5xx_if_needed(&edge, "file_raw_put", Some(&id), err))?;
    Ok(with_auto_resume_headers(resp, outcome))
}

pub(super) async fn handle_tar_stream_get(
    State(edge): State<EdgeDaemon>,
    headers: HeaderMap,
    Path(id): Path<String>,
    EdgeQuery(query): EdgeQuery<RawTarStreamQuery>,
) -> ApiResult<Response> {
    edge.check_transfer_ticket(&headers, &id, false)?;
    let (body, outcome) = edge
        .download_tar_raw_stream(&id, query)
        .await
        .inspect_err(|err| log_5xx_if_needed(&edge, "tar_stream_get", Some(&id), err))?;
    let mut resp = Response::new(body);
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/gzip"),
    );
    apply_auto_resume_headers_to_map(resp.headers_mut(), outcome);
    Ok(resp)
}

pub(super) async fn handle_file_list(
    State(edge): State<EdgeDaemon>,
    headers: HeaderMap,
    Path(id): Path<String>,
    EdgeJson(req): EdgeJson<FileListRequest>,
) -> ApiResult<(HeaderMap, Json<FileListResponse>)> {
    edge.check_transfer_ticket(&headers, &id, false)?;
    let (resp, outcome) = edge.file_list_with_outcome(&id, req).await?;
    Ok(with_auto_resume_headers(resp, outcome))
}

pub(super) async fn handle_file_stat(
    State(edge): State<EdgeDaemon>,
    headers: HeaderMap,
    Path(id): Path<String>,
    EdgeJson(req): EdgeJson<FileStatRequest>,
) -> ApiResult<(HeaderMap, Json<FileStatResponse>)> {
    edge.check_transfer_ticket(&headers, &id, false)?;
    let (resp, outcome) = edge.file_stat_with_outcome(&id, req).await?;
    Ok(with_auto_resume_headers(resp, outcome))
}

pub(super) async fn handle_file_delete(
    State(edge): State<EdgeDaemon>,
    headers: HeaderMap,
    Path(id): Path<String>,
    EdgeJson(req): EdgeJson<FileDeleteRequest>,
) -> ApiResult<(HeaderMap, Json<FileDeleteResponse>)> {
    edge.check_transfer_ticket(&headers, &id, true)?;
    let (resp, outcome) = edge.file_delete_with_outcome(&id, req).await?;
    Ok(with_auto_resume_headers(resp, outcome))
}

pub(super) async fn handle_file_batch_write(
    State(edge): State<EdgeDaemon>,
    headers: HeaderMap,
    Path(id): Path<String>,
    EdgeJson(req): EdgeJson<BatchFileWriteRequest>,
) -> ApiResult<(HeaderMap, Json<BatchFileWriteResponse>)> {
    edge.check_transfer_ticket(&headers, &id, true)?;
    let (resp, outcome) = edge.file_batch_write_with_outcome(&id, req).await?;
    Ok(with_auto_resume_headers(resp, outcome))
}

pub(super) async fn handle_download_tar(
    State(edge): State<EdgeDaemon>,
    headers: HeaderMap,
    Path(id): Path<String>,
    EdgeJson(req): EdgeJson<DownloadTarRequest>,
) -> ApiResult<(HeaderMap, Json<DownloadTarResponse>)> {
    edge.check_transfer_ticket(&headers, &id, false)?;
    let (resp, outcome) = edge.download_tar_with_outcome(&id, req).await?;
    Ok(with_auto_resume_headers(resp, outcome))
}

pub(super) async fn handle_diff_files(
    State(edge): State<EdgeDaemon>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<ListModifiedFilesResponse>> {
    edge.check_transfer_ticket(&headers, &id, false)?;
    Ok(Json(edge.diff_files(&id).await?))
}

pub(super) async fn handle_pack_diff(
    State(edge): State<EdgeDaemon>,
    Path(id): Path<String>,
    EdgeJson(req): EdgeJson<PackDiffRequest>,
) -> ApiResult<Json<PackDiffResponse>> {
    Ok(Json(edge.pack_diff(&id, req).await?))
}

pub(super) async fn handle_http_proxy(
    State(edge): State<EdgeDaemon>,
    Path(id): Path<String>,
    EdgeJson(req): EdgeJson<HttpProxyRequest>,
) -> ApiResult<(HeaderMap, Json<HttpProxyResponse>)> {
    let (resp, outcome) = edge.http_proxy_with_outcome(&id, req).await?;
    Ok(with_auto_resume_headers(resp, outcome))
}

pub(super) async fn handle_close_session(
    State(edge): State<EdgeDaemon>,
    Path((id, session_id)): Path<(String, String)>,
) -> ApiResult<(HeaderMap, Json<CloseSessionResponse>)> {
    let (resp, outcome) = edge.close_session_with_outcome(&id, session_id).await?;
    Ok(with_auto_resume_headers(resp, outcome))
}
