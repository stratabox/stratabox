//! Standalone Axum HTTP microservice router and route handlers for [`super::IamService`].

use super::client::{
    IamCheckAccessRequest, IamCommitReservationRequest, IamReconcileFleetRequest,
    IamReleaseResourcesRequest, IamSubtreeResponse, IAM_INTERNAL_CHECK_ACCESS, IAM_INTERNAL_COMMIT,
    IAM_INTERNAL_RECONCILE, IAM_INTERNAL_RELEASE, IAM_INTERNAL_SUBTREE,
};
use super::IamService;
use crate::util::{extract_bearer_token, healthz_handler, ApiJson};
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::HeaderMap;
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use std::sync::Arc;
use stratabox_proto::constants::MAX_RPC_FRAME_BYTES;
use stratabox_proto::error::ApiResult;
use stratabox_proto::iam::{
    AuthContext, CreateProjectRequest, CreateProjectResponse, IamAuthorizeRequest,
    IamAuthorizeResponse, IssueTokenRequest, IssueTokenResponse, Project,
    UpdateProjectQuotasRequest,
};
use stratabox_proto::routes;
use tower_http::trace::TraceLayer;

impl IamService {
    /// Standalone Axum microservice router for `IamService`.
    pub fn router(self: &Arc<Self>) -> Router {
        Router::new()
            .route(routes::HEALTHZ, get(healthz_handler))
            .route(routes::IAM_PROJECTS, post(create_project_handler))
            .route(routes::IAM_PROJECT_BY_ID, get(get_project_handler))
            .route(
                routes::IAM_PROJECT_QUOTAS,
                patch(update_project_quotas_handler),
            )
            .route(routes::IAM_TOKENS, post(issue_token_handler))
            .route("/v1/iam/tokens/{token_id}", delete(revoke_token_handler))
            .route(routes::IAM_AUTHORIZE, post(authorize_handler))
            .route(IAM_INTERNAL_COMMIT, post(internal_commit_handler))
            .route(IAM_INTERNAL_RELEASE, post(internal_release_handler))
            .route(IAM_INTERNAL_RECONCILE, post(internal_reconcile_handler))
            .route(
                IAM_INTERNAL_CHECK_ACCESS,
                post(internal_check_access_handler),
            )
            .route(IAM_INTERNAL_SUBTREE, post(internal_subtree_handler))
            .layer(DefaultBodyLimit::max(MAX_RPC_FRAME_BYTES))
            .layer(TraceLayer::new_for_http())
            .with_state(Arc::clone(self))
    }

    /// Serve `IamService` as an independent HTTP microservice on `listener`.
    pub async fn serve(self: Arc<Self>, listener: tokio::net::TcpListener) -> std::io::Result<()> {
        axum::serve(listener, self.router()).await
    }
}

async fn create_project_handler(
    State(iam): State<Arc<IamService>>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<CreateProjectRequest>,
) -> ApiResult<Json<CreateProjectResponse>> {
    let token = extract_bearer_token(&headers)?;
    let auth = iam.authenticate(&token)?;
    Ok(Json(iam.create_project(&auth, req)?))
}

async fn get_project_handler(
    State(iam): State<Arc<IamService>>,
    headers: HeaderMap,
    Path(project_id): Path<String>,
) -> ApiResult<Json<Project>> {
    let token = extract_bearer_token(&headers)?;
    let auth = iam.authenticate(&token)?;
    Ok(Json(iam.get_project(&auth, &project_id)?))
}

async fn update_project_quotas_handler(
    State(iam): State<Arc<IamService>>,
    headers: HeaderMap,
    Path(project_id): Path<String>,
    ApiJson(req): ApiJson<UpdateProjectQuotasRequest>,
) -> ApiResult<Json<Project>> {
    let token = extract_bearer_token(&headers)?;
    let auth = iam.authenticate(&token)?;
    Ok(Json(iam.update_project_quotas(&auth, &project_id, req)?))
}

async fn issue_token_handler(
    State(iam): State<Arc<IamService>>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<IssueTokenRequest>,
) -> ApiResult<Json<IssueTokenResponse>> {
    let token = extract_bearer_token(&headers)?;
    let auth = iam.authenticate(&token)?;
    Ok(Json(iam.issue_token(&auth, req)?))
}

async fn revoke_token_handler(
    State(iam): State<Arc<IamService>>,
    headers: HeaderMap,
    Path(token_id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let token = extract_bearer_token(&headers)?;
    let auth = iam.authenticate(&token)?;
    iam.revoke_token(&auth, &token_id)?;
    Ok(Json(serde_json::json!({ "revoked": true, "token_id": token_id })))
}

async fn authorize_handler(
    State(iam): State<Arc<IamService>>,
    ApiJson(req): ApiJson<IamAuthorizeRequest>,
) -> ApiResult<Json<IamAuthorizeResponse>> {
    Ok(Json(iam.authorize(req)?))
}

async fn internal_commit_handler(
    State(iam): State<Arc<IamService>>,
    ApiJson(req): ApiJson<IamCommitReservationRequest>,
) -> Json<serde_json::Value> {
    iam.commit_reservation(&req.project_id);
    Json(serde_json::json!({ "committed": true }))
}

async fn internal_release_handler(
    State(iam): State<Arc<IamService>>,
    ApiJson(req): ApiJson<IamReleaseResourcesRequest>,
) -> Json<serde_json::Value> {
    iam.release_resources(&req.project_id, &req.delta, req.abort_in_flight);
    Json(serde_json::json!({ "released": true }))
}

async fn internal_reconcile_handler(
    State(iam): State<Arc<IamService>>,
    ApiJson(req): ApiJson<IamReconcileFleetRequest>,
) -> Json<serde_json::Value> {
    iam.reconcile_from_fleet_stamped(&req.snapshot, req.poll_started);
    Json(serde_json::json!({ "reconciled": true }))
}

async fn internal_check_access_handler(
    State(iam): State<Arc<IamService>>,
    ApiJson(req): ApiJson<IamCheckAccessRequest>,
) -> ApiResult<Json<AuthContext>> {
    let auth = iam.authenticate(&req.token)?;
    if let Some(perm) = req.required_permission {
        auth.require_permission(perm)?;
    }
    if let Some(ref pid) = req.target_project_id {
        let _ = iam.check_project_access(&auth, pid)?;
    }
    Ok(Json(auth))
}

async fn internal_subtree_handler(
    State(iam): State<Arc<IamService>>,
    ApiJson(req): ApiJson<IamCheckAccessRequest>,
) -> ApiResult<Json<IamSubtreeResponse>> {
    let auth = iam.authenticate(&req.token)?;
    if let Some(perm) = req.required_permission {
        auth.require_permission(perm)?;
    }
    let subtree = iam.authorized_project_subtree(&auth);
    let (unrestricted, project_ids) = match subtree {
        None => (true, Vec::new()),
        Some(set) => (false, set.into_iter().collect()),
    };
    Ok(Json(IamSubtreeResponse {
        auth,
        unrestricted,
        project_ids,
    }))
}
