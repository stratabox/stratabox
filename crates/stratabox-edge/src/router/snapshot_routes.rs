//! Axum route handlers for snapshot templates, cloning, `fork_sandbox`, and peer-edge HTTP
//! `Range` artifact streaming.

use super::{extract_snapshot_source_header, log_5xx_if_needed, EdgeJson};
use crate::service::EdgeDaemon;
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::header::{self, HeaderMap, HeaderValue};
use axum::http::StatusCode;
use axum::response::Response;
use axum::Json;
use stratabox_proto::{
    ApiError, ApiResult, CloneSnapshotRequest, CreateSnapshotRequest, CreateSnapshotResponse,
    DeleteSnapshotResponse, ForkSandboxRequest, ForkSandboxResponse, ListSnapshotsResponse,
    SandboxInfo, SnapshotChunkManifest, SnapshotInfo,
};

pub(super) async fn handle_create_sandbox_snapshot(
    State(edge): State<EdgeDaemon>,
    Path(id): Path<String>,
    EdgeJson(req): EdgeJson<CreateSnapshotRequest>,
) -> ApiResult<Json<CreateSnapshotResponse>> {
    let resp = edge
        .create_sandbox_snapshot(&id, req)
        .await
        .inspect_err(|err| log_5xx_if_needed(&edge, "create_sandbox_snapshot", Some(&id), err))?;
    Ok(Json(resp))
}

pub(super) async fn handle_list_snapshots(
    State(edge): State<EdgeDaemon>,
) -> ApiResult<Json<ListSnapshotsResponse>> {
    Ok(Json(edge.list_snapshots().await?))
}

pub(super) async fn handle_get_snapshot(
    State(edge): State<EdgeDaemon>,
    Path(snapshot_id): Path<String>,
) -> ApiResult<Json<SnapshotInfo>> {
    Ok(Json(edge.get_snapshot(&snapshot_id).await?))
}

pub(super) async fn handle_delete_snapshot(
    State(edge): State<EdgeDaemon>,
    Path(snapshot_id): Path<String>,
) -> ApiResult<Json<DeleteSnapshotResponse>> {
    Ok(Json(edge.delete_snapshot(&snapshot_id).await?))
}

pub(super) async fn handle_clone_snapshot(
    State(edge): State<EdgeDaemon>,
    headers: HeaderMap,
    Path(snapshot_id): Path<String>,
    EdgeJson(req): EdgeJson<CloneSnapshotRequest>,
) -> ApiResult<Json<SandboxInfo>> {
    let src = extract_snapshot_source_header(&headers);
    let info = edge
        .clone_from_snapshot_with_source(&snapshot_id, req, src)
        .await
        .inspect_err(|err| log_5xx_if_needed(&edge, "clone_snapshot", Some(&snapshot_id), err))?;
    Ok(Json(info))
}

pub(super) async fn handle_fork_sandbox(
    State(edge): State<EdgeDaemon>,
    Path(id): Path<String>,
    EdgeJson(req): EdgeJson<ForkSandboxRequest>,
) -> ApiResult<Json<ForkSandboxResponse>> {
    let resp = edge
        .fork_sandbox(&id, req)
        .await
        .inspect_err(|err| log_5xx_if_needed(&edge, "fork_sandbox", Some(&id), err))?;
    Ok(Json(resp))
}

pub(super) async fn handle_get_snapshot_remote_manifest(
    State(edge): State<EdgeDaemon>,
    Path(snapshot_id): Path<String>,
) -> ApiResult<Json<SnapshotChunkManifest>> {
    let manifest = edge
        .get_snapshot_remote_manifest(&snapshot_id)
        .await
        .inspect_err(|err| {
            log_5xx_if_needed(
                &edge,
                "get_snapshot_remote_manifest",
                Some(&snapshot_id),
                err,
            )
        })?;
    Ok(Json(manifest))
}

pub(super) async fn handle_get_snapshot_artifact(
    State(edge): State<EdgeDaemon>,
    headers: HeaderMap,
    Path((snapshot_id, artifact)): Path<(String, String)>,
) -> ApiResult<Response> {
    if let Some(raw_range) = headers.get(header::RANGE).and_then(|v| v.to_str().ok()) {
        let (start, len_opt) = parse_http_byte_range(raw_range)?;
        let (total, data) = edge
            .read_snapshot_artifact_range(&snapshot_id, &artifact, start, len_opt)
            .await
            .inspect_err(|err| {
                log_5xx_if_needed(&edge, "get_snapshot_artifact", Some(&snapshot_id), err)
            })?;
        let end_incl = if data.is_empty() {
            start
        } else {
            start + (data.len() as u64) - 1
        };
        let mut resp = Response::new(Body::from(data));
        *resp.status_mut() = StatusCode::PARTIAL_CONTENT;
        resp.headers_mut()
            .insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
        if let Ok(cr) = HeaderValue::from_str(&format!("bytes {start}-{end_incl}/{total}")) {
            resp.headers_mut().insert(header::CONTENT_RANGE, cr);
        }
        return Ok(resp);
    }

    let (_total, data) = edge
        .read_snapshot_artifact_range(&snapshot_id, &artifact, 0, None)
        .await
        .inspect_err(|err| {
            log_5xx_if_needed(&edge, "get_snapshot_artifact", Some(&snapshot_id), err)
        })?;
    let mut resp = Response::new(Body::from(data));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut()
        .insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    Ok(resp)
}

pub(super) fn parse_http_byte_range(raw: &str) -> ApiResult<(u64, Option<u64>)> {
    let spec = raw
        .trim()
        .strip_prefix("bytes=")
        .ok_or_else(|| ApiError::invalid_argument(format!("unsupported Range header '{raw}'")))?;
    let (start_s, end_s) = spec
        .split_once('-')
        .ok_or_else(|| ApiError::invalid_argument(format!("malformed Range header '{raw}'")))?;
    let start: u64 = start_s
        .trim()
        .parse()
        .map_err(|_| ApiError::invalid_argument(format!("invalid Range start in '{raw}'")))?;
    if end_s.trim().is_empty() {
        return Ok((start, None));
    }
    let end_incl: u64 = end_s
        .trim()
        .parse()
        .map_err(|_| ApiError::invalid_argument(format!("invalid Range end in '{raw}'")))?;
    if end_incl < start {
        return Err(ApiError::invalid_argument(format!(
            "invalid Range '{raw}': end < start"
        )));
    }
    Ok((start, Some(end_incl - start + 1)))
}
