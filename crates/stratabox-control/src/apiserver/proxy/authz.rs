//! Stateless O(1)-resting-memory cross-tenant sandbox and snapshot RBAC helpers on [`ApiServer`].

use crate::apiserver::ApiServer;
use crate::iam::DEFAULT_ROOT_PROJECT_ID;
use crate::util::{decode_upstream_response, map_edge_transport_error};
use axum::http::StatusCode;
use stratabox_proto::error::ApiResult;
use stratabox_proto::iam::{AuthContext, Permission};
use stratabox_proto::models::{SandboxInfo, SnapshotInfo};
use stratabox_proto::routes;

impl ApiServer {
    /// Authenticate `token`, verify optional `required_permission`, resolve `(edge_id, endpoint)`
    /// in `O(1)` from `sandbox_id`, and enforce hierarchical project-subtree ownership for non-root
    /// callers without maintaining any resting per-sandbox state in `ApiServer`.
    pub(in crate::apiserver) async fn authorize_sandbox_access(
        &self,
        token: &str,
        required_permission: Option<Permission>,
        sandbox_id: &str,
    ) -> ApiResult<(AuthContext, String, String)> {
        let (auth, allowed_projects) = self
            .iam
            .authorized_project_subtree(token, required_permission)
            .await
            .inspect_err(|e| self.observe_iam_error(e))?;

        let (edge_id, endpoint) = self.resolve_sandbox_edge(sandbox_id).await?;

        let Some(subtree) = allowed_projects else {
            return Ok((auth, edge_id, endpoint));
        };

        let edge_sandbox_url = routes::to_edge_url(&endpoint, &format!("/v1/sandboxes/{sandbox_id}"));
        let resp = self
            .http_client
            .get(&edge_sandbox_url)
            .send()
            .await
            .map_err(|e| map_edge_transport_error(e, &edge_id, false))?;

        if resp.status() == StatusCode::METHOD_NOT_ALLOWED {
            return Ok((auth, edge_id, endpoint));
        }

        let info: SandboxInfo = decode_upstream_response(resp, Some(&edge_id)).await?;
        if !subtree.contains(&info.project_id) {
            let _ = self
                .iam
                .authenticate_and_check(token, required_permission, Some(&info.project_id))
                .await
                .inspect_err(|e| self.observe_iam_error(e))?;
        }

        Ok((auth, edge_id, endpoint))
    }

    /// Enforce project-subtree read/clone access on a snapshot (`root` and unowned shared templates
    /// remain cluster-readable/clonable by authorized child projects).
    pub(in crate::apiserver) async fn verify_snapshot_read_or_clone_access(
        &self,
        token: &str,
        required_permission: Option<Permission>,
        snap: &SnapshotInfo,
    ) -> ApiResult<()> {
        if let Some(ref pid) = snap.project_id {
            if pid != DEFAULT_ROOT_PROJECT_ID {
                let _ = self
                    .iam
                    .authenticate_and_check(token, required_permission, Some(pid))
                    .await
                    .inspect_err(|e| self.observe_iam_error(e))?;
            }
        }
        Ok(())
    }

    /// Enforce project-subtree delete access on a snapshot (blocks child tenants from deleting
    /// `root` templates or sibling-tenant snapshots).
    pub(in crate::apiserver) async fn verify_snapshot_delete_access(
        &self,
        token: &str,
        snap: &SnapshotInfo,
    ) -> ApiResult<()> {
        if let Some(ref pid) = snap.project_id {
            let _ = self
                .iam
                .authenticate_and_check(token, Some(Permission::Delete), Some(pid))
                .await
                .inspect_err(|e| self.observe_iam_error(e))?;
        }
        Ok(())
    }
}
