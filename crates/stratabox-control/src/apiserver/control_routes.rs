//! IAM, Watcher, and Placement public control-plane route handlers on [`super::ApiServer`].

use super::ApiServer;
use crate::util::ApiJson;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::Json;
use std::sync::Arc;
use stratabox_proto::error::{ApiResult, ErrorCode};
use stratabox_proto::iam::{
    CreateProjectRequest, CreateProjectResponse, IamAuthorizeRequest, IamAuthorizeResponse,
    IssueTokenRequest, IssueTokenResponse, Project, UpdateProjectQuotasRequest,
};
use stratabox_proto::models::{
    FleetSnapshot, PlacementSelectRequest, PlacementSelectResponse, RegisterEdgeRequest,
    RegisterEdgeResponse,
};

pub(super) async fn iam_create_project(
    State(srv): State<Arc<ApiServer>>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<CreateProjectRequest>,
) -> ApiResult<Json<CreateProjectResponse>> {
    let token = srv.extract_bearer_or_record(&headers)?;
    Ok(Json(
        srv.iam
            .create_project(&token, req)
            .await
            .inspect_err(|e| srv.observe_iam_error(e))?,
    ))
}

pub(super) async fn iam_get_project(
    State(srv): State<Arc<ApiServer>>,
    headers: HeaderMap,
    Path(project_id): Path<String>,
) -> ApiResult<Json<Project>> {
    let token = srv.extract_bearer_or_record(&headers)?;
    Ok(Json(
        srv.iam
            .get_project(&token, &project_id)
            .await
            .inspect_err(|e| srv.observe_iam_error(e))?,
    ))
}

pub(super) async fn iam_update_quotas(
    State(srv): State<Arc<ApiServer>>,
    headers: HeaderMap,
    Path(project_id): Path<String>,
    ApiJson(req): ApiJson<UpdateProjectQuotasRequest>,
) -> ApiResult<Json<Project>> {
    let token = srv.extract_bearer_or_record(&headers)?;
    Ok(Json(
        srv.iam
            .update_project_quotas(&token, &project_id, req)
            .await
            .inspect_err(|e| srv.observe_iam_error(e))?,
    ))
}

pub(super) async fn iam_issue_token(
    State(srv): State<Arc<ApiServer>>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<IssueTokenRequest>,
) -> ApiResult<Json<IssueTokenResponse>> {
    let token = srv.extract_bearer_or_record(&headers)?;
    Ok(Json(
        srv.iam
            .issue_token(&token, req)
            .await
            .inspect_err(|e| srv.observe_iam_error(e))?,
    ))
}

pub(super) async fn iam_authorize(
    State(srv): State<Arc<ApiServer>>,
    ApiJson(req): ApiJson<IamAuthorizeRequest>,
) -> ApiResult<Json<IamAuthorizeResponse>> {
    Ok(Json(
        srv.iam
            .authorize(req)
            .await
            .inspect_err(|e| srv.observe_iam_error(e))?,
    ))
}

pub(super) async fn watcher_get_fleet(
    State(srv): State<Arc<ApiServer>>,
    headers: HeaderMap,
) -> ApiResult<Json<FleetSnapshot>> {
    if let Some(token) = srv.maybe_extract_bearer_or_record(&headers)? {
        let _ = srv
            .iam
            .authenticate_and_check(&token, None, None)
            .await
            .inspect_err(|e| srv.observe_iam_error(e))?;
    }
    Ok(Json(srv.watcher.fleet_snapshot().await?))
}

pub(super) async fn watcher_register_edge(
    State(srv): State<Arc<ApiServer>>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<RegisterEdgeRequest>,
) -> ApiResult<Json<RegisterEdgeResponse>> {
    if let Some(token) = srv.maybe_extract_bearer_or_record(&headers)? {
        let _ = srv
            .iam
            .authenticate_and_check(&token, None, None)
            .await
            .inspect_err(|e| srv.observe_iam_error(e))?;
    }
    Ok(Json(srv.watcher.register_edge(req).await?))
}

pub(super) async fn placement_select(
    State(srv): State<Arc<ApiServer>>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<PlacementSelectRequest>,
) -> ApiResult<Json<PlacementSelectResponse>> {
    if let Some(token) = srv.maybe_extract_bearer_or_record(&headers)? {
        let _ = srv
            .iam
            .authenticate_and_check(&token, None, None)
            .await
            .inspect_err(|e| srv.observe_iam_error(e))?;
    }
    let selected = srv.placement.select(&req).await.inspect_err(|err| {
        if srv.placement.is_remote() {
            let reason = if err.code == ErrorCode::ResourceExhausted {
                "no_candidate"
            } else {
                "placement_error"
            };
            srv.metrics.record_placement_failure(reason);
        }
    })?;
    if selected.is_cloud && srv.placement.is_remote() {
        srv.metrics.record_cloud_burst_selection();
    }
    Ok(Json(selected))
}
