//! Dual-mode (`InProcess` / `RemoteHttp`) client abstraction and internal microservice wire DTOs
//! for [`super::IamService`].

use super::IamService;
use crate::metrics::IamMetricsSnapshot;
use crate::util::{build_http_client, decode_upstream_response, CausalStamp};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::iam::{
    AuthContext, CreateProjectRequest, CreateProjectResponse, IamAuthorizeRequest,
    IamAuthorizeResponse, IamResourceDelta, IssueTokenRequest, IssueTokenResponse, Permission,
    Project, UpdateProjectQuotasRequest,
};
use stratabox_proto::models::FleetSnapshot;
use stratabox_proto::routes;

/// Internal microservice endpoints used when `ApiServer` runs in remote-HTTP mode against `IamService`.
pub(crate) const IAM_INTERNAL_COMMIT: &str = "/v1/iam/internal/commit";
pub(crate) const IAM_INTERNAL_RELEASE: &str = "/v1/iam/internal/release";
pub(crate) const IAM_INTERNAL_RECONCILE: &str = "/v1/iam/internal/reconcile";
pub(crate) const IAM_INTERNAL_CHECK_ACCESS: &str = "/v1/iam/internal/check_access";
pub(crate) const IAM_INTERNAL_SUBTREE: &str = "/v1/iam/internal/subtree";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct IamCommitReservationRequest {
    pub project_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct IamReleaseResourcesRequest {
    pub project_id: String,
    pub delta: IamResourceDelta,
    #[serde(default)]
    pub abort_in_flight: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct IamCheckAccessRequest {
    pub token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_permission: Option<Permission>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_project_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct IamSubtreeResponse {
    pub auth: AuthContext,
    pub unrestricted: bool,
    #[serde(default)]
    pub project_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct IamReconcileFleetRequest {
    pub snapshot: FleetSnapshot,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub poll_started: Option<CausalStamp>,
}

/// Allows `ApiServer` and `WatcherService` to talk to `IamService` either directly in-memory
/// (`InProcess`) or over HTTP (`RemoteHttp`) when deployed as separate microservices.
#[derive(Clone)]
pub enum IamClient {
    InProcess(Arc<IamService>),
    RemoteHttp {
        endpoint: String,
        client: reqwest::Client,
    },
}

impl std::fmt::Debug for IamClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InProcess(_) => f.write_str("IamClient::InProcess"),
            Self::RemoteHttp { endpoint, .. } => f
                .debug_struct("IamClient::RemoteHttp")
                .field("endpoint", endpoint)
                .finish(),
        }
    }
}

impl IamClient {
    pub fn in_process(iam: Arc<IamService>) -> Self {
        Self::InProcess(iam)
    }

    pub fn remote(endpoint: impl Into<String>) -> Self {
        Self::RemoteHttp {
            endpoint: endpoint.into().trim_end_matches('/').to_string(),
            client: build_http_client(Some(Duration::from_secs(10))),
        }
    }

    /// Snapshot in-process IAM metrics if wired locally (`None` when using `RemoteHttp`).
    pub fn metrics_snapshot(&self) -> Option<IamMetricsSnapshot> {
        match self {
            Self::InProcess(iam) => Some(iam.metrics_snapshot()),
            Self::RemoteHttp { .. } => None,
        }
    }

    pub fn is_remote(&self) -> bool {
        matches!(self, Self::RemoteHttp { .. })
    }

    pub async fn authenticate_and_check(
        &self,
        raw_token: &str,
        required_permission: Option<Permission>,
        target_project_id: Option<&str>,
    ) -> ApiResult<AuthContext> {
        match self {
            Self::InProcess(iam) => {
                let auth = iam.authenticate(raw_token)?;
                if let Some(perm) = required_permission {
                    if let Err(err) = auth.require_permission(perm) {
                        iam.record_auth_failure("forbidden");
                        return Err(err);
                    }
                }
                if let Some(pid) = target_project_id {
                    let _ = iam.check_project_access(&auth, pid)?;
                }
                Ok(auth)
            }
            Self::RemoteHttp { endpoint, client } => {
                let url = format!("{endpoint}{IAM_INTERNAL_CHECK_ACCESS}");
                let resp = client
                    .post(&url)
                    .json(&IamCheckAccessRequest {
                        token: raw_token.to_string(),
                        required_permission,
                        target_project_id: target_project_id.map(str::to_string),
                    })
                    .send()
                    .await
                    .map_err(|e| ApiError::internal(format!("IAM service unreachable: {e}")))?;
                decode_upstream_response(resp, None).await
            }
        }
    }

    /// Authenticate caller, verify optional `required_permission`, and return their authorized
    /// project subtree (`None` for the unrestricted bootstrap root project).
    pub async fn authorized_project_subtree(
        &self,
        raw_token: &str,
        required_permission: Option<Permission>,
    ) -> ApiResult<(AuthContext, Option<BTreeSet<String>>)> {
        match self {
            Self::InProcess(iam) => {
                let auth = iam.authenticate(raw_token)?;
                if let Some(perm) = required_permission {
                    if let Err(err) = auth.require_permission(perm) {
                        iam.record_auth_failure("forbidden");
                        return Err(err);
                    }
                }
                let subtree = iam.authorized_project_subtree(&auth);
                Ok((auth, subtree))
            }
            Self::RemoteHttp { endpoint, client } => {
                let url = format!("{endpoint}{IAM_INTERNAL_SUBTREE}");
                let resp = client
                    .post(&url)
                    .json(&IamCheckAccessRequest {
                        token: raw_token.to_string(),
                        required_permission,
                        target_project_id: None,
                    })
                    .send()
                    .await
                    .map_err(|e| ApiError::internal(format!("IAM service unreachable: {e}")))?;
                let out: IamSubtreeResponse = decode_upstream_response(resp, None).await?;
                let subtree = if out.unrestricted {
                    None
                } else {
                    Some(out.project_ids.into_iter().collect())
                };
                Ok((out.auth, subtree))
            }
        }
    }

    pub async fn authorize(&self, req: IamAuthorizeRequest) -> ApiResult<IamAuthorizeResponse> {
        match self {
            Self::InProcess(iam) => iam.authorize(req),
            Self::RemoteHttp { endpoint, client } => {
                let url = format!("{endpoint}{}", routes::IAM_AUTHORIZE);
                let resp = client
                    .post(&url)
                    .json(&req)
                    .send()
                    .await
                    .map_err(|e| ApiError::internal(format!("IAM service unreachable: {e}")))?;
                decode_upstream_response(resp, None).await
            }
        }
    }

    pub async fn commit_reservation(&self, project_id: &str) -> ApiResult<()> {
        match self {
            Self::InProcess(iam) => {
                iam.commit_reservation(project_id);
                Ok(())
            }
            Self::RemoteHttp { endpoint, client } => {
                let url = format!("{endpoint}{IAM_INTERNAL_COMMIT}");
                let resp = client
                    .post(&url)
                    .json(&IamCommitReservationRequest {
                        project_id: project_id.to_string(),
                    })
                    .send()
                    .await
                    .map_err(|e| ApiError::internal(format!("IAM service unreachable: {e}")))?;
                let _: serde_json::Value = decode_upstream_response(resp, None).await?;
                Ok(())
            }
        }
    }

    pub async fn release_resources(
        &self,
        project_id: &str,
        delta: &IamResourceDelta,
        abort_in_flight: bool,
    ) -> ApiResult<()> {
        match self {
            Self::InProcess(iam) => {
                iam.release_resources(project_id, delta, abort_in_flight);
                Ok(())
            }
            Self::RemoteHttp { endpoint, client } => {
                let url = format!("{endpoint}{IAM_INTERNAL_RELEASE}");
                let resp = client
                    .post(&url)
                    .json(&IamReleaseResourcesRequest {
                        project_id: project_id.to_string(),
                        delta: delta.clone(),
                        abort_in_flight,
                    })
                    .send()
                    .await
                    .map_err(|e| ApiError::internal(format!("IAM service unreachable: {e}")))?;
                let _: serde_json::Value = decode_upstream_response(resp, None).await?;
                Ok(())
            }
        }
    }

    pub async fn reconcile_fleet(
        &self,
        snapshot: &FleetSnapshot,
        poll_started: Option<CausalStamp>,
    ) -> ApiResult<()> {
        match self {
            Self::InProcess(iam) => {
                iam.reconcile_from_fleet_stamped(snapshot, poll_started);
                Ok(())
            }
            Self::RemoteHttp { endpoint, client } => {
                let url = format!("{endpoint}{IAM_INTERNAL_RECONCILE}");
                let resp = client
                    .post(&url)
                    .json(&IamReconcileFleetRequest {
                        snapshot: snapshot.clone(),
                        poll_started,
                    })
                    .send()
                    .await
                    .map_err(|e| ApiError::internal(format!("IAM service unreachable: {e}")))?;
                let _: serde_json::Value = decode_upstream_response(resp, None).await?;
                Ok(())
            }
        }
    }

    pub async fn create_project(
        &self,
        raw_token: &str,
        req: CreateProjectRequest,
    ) -> ApiResult<CreateProjectResponse> {
        match self {
            Self::InProcess(iam) => {
                let auth = iam.authenticate(raw_token)?;
                iam.create_project(&auth, req)
            }
            Self::RemoteHttp { endpoint, client } => {
                let url = format!("{endpoint}{}", routes::IAM_PROJECTS);
                let resp = client
                    .post(&url)
                    .bearer_auth(raw_token)
                    .json(&req)
                    .send()
                    .await
                    .map_err(|e| ApiError::internal(format!("IAM service unreachable: {e}")))?;
                decode_upstream_response(resp, None).await
            }
        }
    }

    pub async fn get_project(&self, raw_token: &str, project_id: &str) -> ApiResult<Project> {
        match self {
            Self::InProcess(iam) => {
                let auth = iam.authenticate(raw_token)?;
                iam.get_project(&auth, project_id)
            }
            Self::RemoteHttp { endpoint, client } => {
                let url = format!("{endpoint}/v1/iam/projects/{project_id}");
                let resp = client
                    .get(&url)
                    .bearer_auth(raw_token)
                    .send()
                    .await
                    .map_err(|e| ApiError::internal(format!("IAM service unreachable: {e}")))?;
                decode_upstream_response(resp, None).await
            }
        }
    }

    pub async fn update_project_quotas(
        &self,
        raw_token: &str,
        project_id: &str,
        req: UpdateProjectQuotasRequest,
    ) -> ApiResult<Project> {
        match self {
            Self::InProcess(iam) => {
                let auth = iam.authenticate(raw_token)?;
                iam.update_project_quotas(&auth, project_id, req)
            }
            Self::RemoteHttp { endpoint, client } => {
                let url = format!("{endpoint}/v1/iam/projects/{project_id}/quotas");
                let resp = client
                    .patch(&url)
                    .bearer_auth(raw_token)
                    .json(&req)
                    .send()
                    .await
                    .map_err(|e| ApiError::internal(format!("IAM service unreachable: {e}")))?;
                decode_upstream_response(resp, None).await
            }
        }
    }

    pub async fn issue_token(
        &self,
        raw_token: &str,
        req: IssueTokenRequest,
    ) -> ApiResult<IssueTokenResponse> {
        match self {
            Self::InProcess(iam) => {
                let auth = iam.authenticate(raw_token)?;
                iam.issue_token(&auth, req)
            }
            Self::RemoteHttp { endpoint, client } => {
                let url = format!("{endpoint}{}", routes::IAM_TOKENS);
                let resp = client
                    .post(&url)
                    .bearer_auth(raw_token)
                    .json(&req)
                    .send()
                    .await
                    .map_err(|e| ApiError::internal(format!("IAM service unreachable: {e}")))?;
                decode_upstream_response(resp, None).await
            }
        }
    }

    pub async fn revoke_token(&self, raw_token: &str, token_id: &str) -> ApiResult<()> {
        match self {
            Self::InProcess(iam) => {
                let auth = iam.authenticate(raw_token)?;
                iam.revoke_token(&auth, token_id)
            }
            Self::RemoteHttp { endpoint, client } => {
                let url = format!("{endpoint}/v1/iam/tokens/{token_id}");
                let resp = client
                    .delete(&url)
                    .bearer_auth(raw_token)
                    .send()
                    .await
                    .map_err(|e| ApiError::internal(format!("IAM service unreachable: {e}")))?;
                let _: serde_json::Value = decode_upstream_response(resp, None).await?;
                Ok(())
            }
        }
    }
}
