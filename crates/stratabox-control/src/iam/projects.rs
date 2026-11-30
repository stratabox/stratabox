//! Project hierarchy CRUD, quota updates, and scoped bearer token issuance for [`IamService`].

use super::quotas::{
    check_updated_quota_covers_self_and_children, exceeds_existing_quota,
    is_ancestor_or_self_locked, normalize_and_check_child_quota, validate_quota_self_consistency,
};
use super::sqlite_store::PersistedTokenRecord;
use super::{hash_token, IamService, BOOTSTRAP_ROOT_TOKEN_ID};
use std::collections::BTreeSet;
use stratabox_proto::error::{ApiError, ApiResult, ErrorCode};
use stratabox_proto::iam::{
    AuthContext, CreateProjectRequest, CreateProjectResponse, IssueTokenRequest,
    IssueTokenResponse, Permission, Project, ProjectUsage, UpdateProjectQuotasRequest,
};
use stratabox_proto::now_epoch_ms;
use uuid::Uuid;

impl IamService {
    /// Create a nested child project enforcing permission and quota monotonicity, persisting
    /// project metadata (and optional initial token digest) transactionally to SQLite WAL.
    pub fn create_project(
        &self,
        caller: &AuthContext,
        req: CreateProjectRequest,
    ) -> ApiResult<CreateProjectResponse> {
        if let Err(err) = caller.require_permission(Permission::ManageSubproject) {
            self.metrics.record_auth_failure("forbidden");
            tracing::warn!(
                reason = "forbidden",
                principal = %caller.principal,
                project_id = %caller.project_id,
                permission = ?Permission::ManageSubproject,
                "IAM create_project rejected: missing permission"
            );
            return Err(err);
        }

        if req.name.trim().is_empty() {
            return Err(ApiError::invalid_argument("project name must not be empty"));
        }
        validate_quota_self_consistency(&req.quotas)?;

        let mut guard = self.state.write();
        let parent_id = req
            .parent_project_id
            .clone()
            .unwrap_or_else(|| caller.project_id.clone());

        let Some(parent_snapshot) = guard.projects.get(&parent_id).cloned() else {
            return Err(ApiError::not_found(format!(
                "parent project '{parent_id}' not found"
            )));
        };

        if !is_ancestor_or_self_locked(&guard, &caller.project_id, &parent_id) {
            self.metrics.record_auth_failure("forbidden");
            tracing::warn!(
                reason = "forbidden",
                principal = %caller.principal,
                caller_project_id = %caller.project_id,
                parent_project_id = %parent_id,
                "IAM create_project rejected: outside project scope"
            );
            return Err(ApiError::forbidden(format!(
                "principal '{}' in project '{}' cannot create subprojects under '{}'",
                caller.principal, caller.project_id, parent_id
            )));
        }

        let child_id = match req.project_id {
            Some(id) => {
                let trimmed = id.trim().to_string();
                if trimmed.is_empty() {
                    return Err(ApiError::invalid_argument(
                        "project_id must not be empty when provided",
                    ));
                }
                if guard.projects.contains_key(&trimmed) {
                    return Err(ApiError::invalid_argument(format!(
                        "project '{trimmed}' already exists"
                    )));
                }
                trimmed
            }
            None => format!("proj-{}", Uuid::new_v4().simple()),
        };

        // Child permissions must be a subset of both parent project and caller permissions.
        let allowed_perms: BTreeSet<Permission> = parent_snapshot
            .permissions
            .intersection(&caller.permissions)
            .copied()
            .collect();
        let child_perms = match req.permissions {
            Some(requested) => {
                if !requested.is_subset(&parent_snapshot.permissions) {
                    self.metrics.record_auth_failure("forbidden");
                    return Err(ApiError::forbidden(format!(
                        "requested child permissions {:?} exceed parent project '{}' permissions {:?}",
                        requested, parent_id, parent_snapshot.permissions
                    )));
                }
                if !requested.is_subset(&caller.permissions) {
                    self.metrics.record_auth_failure("forbidden");
                    return Err(ApiError::forbidden(format!(
                        "requested child permissions {:?} exceed caller '{}' permissions {:?}",
                        requested, caller.principal, caller.permissions
                    )));
                }
                requested
            }
            None => allowed_perms,
        };

        // Sibling quotas plus new child quota plus parent self-usage must fit in parent quota.
        let normalized_quotas =
            match normalize_and_check_child_quota(&guard, &parent_snapshot, None, req.quotas) {
                Ok(q) => q,
                Err(err) => {
                    if err.code == ErrorCode::QuotaExceeded {
                        self.metrics.record_quota_exceeded();
                        tracing::warn!(
                            project_id = %child_id,
                            parent_project_id = %parent_id,
                            principal = %caller.principal,
                            error = %err.message,
                            "IAM create_project rejected: quota monotonicity exceeded"
                        );
                    }
                    return Err(err);
                }
            };

        let now = now_epoch_ms();
        let child_project = Project {
            project_id: child_id.clone(),
            name: req.name,
            parent_project_id: Some(parent_id.clone()),
            children_ids: Vec::new(),
            permissions: child_perms.clone(),
            quotas: normalized_quotas,
            self_usage: ProjectUsage::default(),
            created_at_ms: now,
        };

        let pending_initial_token = if req.issue_initial_token {
            let raw_token = format!("stratabox-tok-{}", Uuid::new_v4().simple());
            let digest = hash_token(&raw_token);
            let auth = AuthContext {
                token_id: format!("tid-{}", Uuid::new_v4().simple()),
                principal: format!("{child_id}-default"),
                project_id: child_id.clone(),
                permissions: child_perms.clone(),
                expires_at_ms: None,
            };
            let record = PersistedTokenRecord {
                token_hash: digest,
                token_prefix: "stratabox-tok".to_string(),
                auth,
                created_at_ms: now,
            };
            Some((raw_token, record))
        } else {
            None
        };

        // Write-through to SQLite WAL before mutating in-memory maps so failures leave zero ghost state.
        if let Some(ref store) = self.store {
            store.insert_project_and_optional_token(
                &child_project,
                pending_initial_token.as_ref().map(|(_, rec)| rec),
            )?;
        }

        if let Some(parent_mut) = guard.projects.get_mut(&parent_id) {
            parent_mut.children_ids.push(child_id.clone());
        }
        guard.projects.insert(child_id.clone(), child_project.clone());
        self.project_permissions
            .insert(child_id.clone(), child_perms);

        let initial_token = if let Some((raw_token, rec)) = pending_initial_token {
            self.token_digest_by_id
                .insert(rec.auth.token_id.clone(), rec.token_hash);
            self.tokens_by_digest.insert(rec.token_hash, rec.auth);
            Some(raw_token)
        } else {
            None
        };
        drop(guard);

        tracing::info!(
            project_id = %child_id,
            parent_project_id = %parent_id,
            principal = %caller.principal,
            issue_initial_token = req.issue_initial_token,
            "created IAM subproject"
        );

        Ok(CreateProjectResponse {
            project: child_project,
            initial_token,
        })
    }

    /// Retrieve project details (`GET /v1/iam/projects/{project_id}`).
    pub fn get_project(&self, caller: &AuthContext, project_id: &str) -> ApiResult<Project> {
        let guard = self.state.read();
        let Some(proj) = guard.projects.get(project_id).cloned() else {
            return Err(ApiError::not_found(format!(
                "project '{project_id}' not found"
            )));
        };
        if !is_ancestor_or_self_locked(&guard, &caller.project_id, project_id) {
            self.metrics.record_auth_failure("forbidden");
            return Err(ApiError::forbidden(format!(
                "principal '{}' in project '{}' cannot inspect project '{}'",
                caller.principal, caller.project_id, project_id
            )));
        }
        Ok(proj)
    }

    /// Update a project's `ProjectQuotas` while preserving upward and downward monotonicity,
    /// persisting updated quotas transactionally to SQLite WAL.
    pub fn update_project_quotas(
        &self,
        caller: &AuthContext,
        project_id: &str,
        req: UpdateProjectQuotasRequest,
    ) -> ApiResult<Project> {
        if let Err(err) = caller.require_permission(Permission::ManageSubproject) {
            self.metrics.record_auth_failure("forbidden");
            return Err(err);
        }
        validate_quota_self_consistency(&req.quotas)?;

        let mut guard = self.state.write();
        let Some(target) = guard.projects.get(project_id).cloned() else {
            return Err(ApiError::not_found(format!(
                "project '{project_id}' not found"
            )));
        };

        if !is_ancestor_or_self_locked(&guard, &caller.project_id, project_id) {
            self.metrics.record_auth_failure("forbidden");
            return Err(ApiError::forbidden(format!(
                "principal '{}' in project '{}' cannot modify quotas of '{}'",
                caller.principal, caller.project_id, project_id
            )));
        }

        // Prevent a non-root subproject principal from raising its own quota ceiling without
        // ancestor authority.
        if caller.project_id == project_id
            && target.parent_project_id.is_some()
            && exceeds_existing_quota(&req.quotas, &target.quotas)
        {
            self.metrics.record_auth_failure("forbidden");
            return Err(ApiError::forbidden(format!(
                "subproject '{project_id}' principal cannot increase its own quota ceiling without parent project authority"
            )));
        }

        // Upward invariant: new quotas plus siblings plus parent self-usage must fit in parent.
        let normalized_quotas = if let Some(ref parent_id) = target.parent_project_id {
            let parent = guard
                .projects
                .get(parent_id)
                .cloned()
                .ok_or_else(|| ApiError::internal(format!("missing parent '{parent_id}'")))?;
            match normalize_and_check_child_quota(&guard, &parent, Some(project_id), req.quotas) {
                Ok(q) => q,
                Err(err) => {
                    if err.code == ErrorCode::QuotaExceeded {
                        self.metrics.record_quota_exceeded();
                    }
                    return Err(err);
                }
            }
        } else {
            req.quotas
        };

        // Downward invariant: normalized quotas must cover self-usage plus child quotas and live subtree usage.
        if let Err(err) =
            check_updated_quota_covers_self_and_children(&guard, &target, &normalized_quotas)
        {
            if err.code == ErrorCode::QuotaExceeded {
                self.metrics.record_quota_exceeded();
            }
            return Err(err);
        }

        if let Some(ref store) = self.store {
            store.update_project_quotas(project_id, &normalized_quotas, now_epoch_ms())?;
        }

        let proj_mut = guard
            .projects
            .get_mut(project_id)
            .expect("verified target exists");
        proj_mut.quotas = normalized_quotas;
        let updated = proj_mut.clone();
        drop(guard);

        tracing::info!(
            project_id = %project_id,
            principal = %caller.principal,
            max_sandboxes = updated.quotas.max_sandboxes_total,
            max_memory_mb = updated.quotas.max_memory_mb,
            max_cpu_cores = updated.quotas.max_cpu_cores,
            "updated IAM project quotas"
        );
        Ok(updated)
    }

    /// Issue a scoped bearer token (`POST /v1/iam/tokens`) enforcing permission subsetting and
    /// persisting only its SHA-256 digest to SQLite WAL.
    pub fn issue_token(
        &self,
        caller: &AuthContext,
        req: IssueTokenRequest,
    ) -> ApiResult<IssueTokenResponse> {
        if let Err(err) = caller.require_permission(Permission::ManageSubproject) {
            self.metrics.record_auth_failure("forbidden");
            return Err(err);
        }
        if req.principal.trim().is_empty() {
            return Err(ApiError::invalid_argument("principal must not be empty"));
        }

        let guard = self.state.read();
        let Some(target_proj) = guard.projects.get(&req.project_id).cloned() else {
            return Err(ApiError::not_found(format!(
                "project '{}' not found",
                req.project_id
            )));
        };
        if !is_ancestor_or_self_locked(&guard, &caller.project_id, &req.project_id) {
            self.metrics.record_auth_failure("forbidden");
            return Err(ApiError::forbidden(format!(
                "principal '{}' in project '{}' cannot issue tokens for project '{}'",
                caller.principal, caller.project_id, req.project_id
            )));
        }

        // Token permissions must be a subset of both target project and issuer permissions.
        let effective_perms = match req.permissions {
            Some(requested) => {
                if !requested.is_subset(&target_proj.permissions) {
                    self.metrics.record_auth_failure("forbidden");
                    return Err(ApiError::forbidden(format!(
                        "requested token permissions {:?} exceed project '{}' permissions {:?}",
                        requested, req.project_id, target_proj.permissions
                    )));
                }
                if !requested.is_subset(&caller.permissions) {
                    self.metrics.record_auth_failure("forbidden");
                    return Err(ApiError::forbidden(format!(
                        "requested token permissions {:?} exceed issuer '{}' permissions {:?}",
                        requested, caller.principal, caller.permissions
                    )));
                }
                requested
            }
            None => target_proj
                .permissions
                .intersection(&caller.permissions)
                .copied()
                .collect(),
        };

        let now = now_epoch_ms();
        let expires_at_ms = req
            .ttl_secs
            .map(|ttl| now.saturating_add(ttl.saturating_mul(1000)));
        let token_id = format!("tid-{}", Uuid::new_v4().simple());
        let raw_token = format!("stratabox-tok-{}", Uuid::new_v4().simple());
        let digest = hash_token(&raw_token);

        let auth = AuthContext {
            token_id: token_id.clone(),
            principal: req.principal,
            project_id: req.project_id,
            permissions: effective_perms,
            expires_at_ms,
        };
        let record = PersistedTokenRecord {
            token_hash: digest,
            token_prefix: "stratabox-tok".to_string(),
            auth: auth.clone(),
            created_at_ms: now,
        };

        if let Some(ref store) = self.store {
            store.insert_token(&record)?;
        }
        self.token_digest_by_id.insert(token_id.clone(), digest);
        self.tokens_by_digest.insert(digest, auth.clone());
        drop(guard);

        // Emit only non-secret token metadata.
        tracing::info!(
            token_id = %token_id,
            project_id = %auth.project_id,
            principal = %auth.principal,
            issuer = %caller.principal,
            ttl_secs = ?req.ttl_secs,
            "issued IAM scoped bearer token"
        );

        Ok(IssueTokenResponse {
            token: raw_token,
            token_id,
            auth,
        })
    }

    /// Revoke an issued bearer token by `token_id`, persisting `revoked_at_ms` in SQLite WAL and
    /// immediately evicting the digest from the in-memory auth table.
    pub fn revoke_token(&self, caller: &AuthContext, token_id: &str) -> ApiResult<()> {
        if let Err(err) = caller.require_permission(Permission::ManageSubproject) {
            self.metrics.record_auth_failure("forbidden");
            return Err(err);
        }
        let trimmed = token_id.trim();
        if trimmed.is_empty() {
            return Err(ApiError::invalid_argument("token_id must not be empty"));
        }
        if trimmed == BOOTSTRAP_ROOT_TOKEN_ID {
            self.metrics.record_auth_failure("forbidden");
            return Err(ApiError::forbidden("cannot revoke bootstrap root token"));
        }

        let Some(digest) = self.token_digest_by_id.get(trimmed).map(|e| *e.value()) else {
            return Err(ApiError::not_found(format!("token '{trimmed}' not found")));
        };
        let Some(target_auth) = self.tokens_by_digest.get(&digest).map(|e| e.value().clone())
        else {
            return Err(ApiError::not_found(format!("token '{trimmed}' not found")));
        };

        if !self.is_ancestor_or_self(&caller.project_id, &target_auth.project_id) {
            self.metrics.record_auth_failure("forbidden");
            return Err(ApiError::forbidden(format!(
                "principal '{}' in project '{}' cannot revoke token in project '{}'",
                caller.principal, caller.project_id, target_auth.project_id
            )));
        }

        if let Some(ref store) = self.store {
            store.mark_token_revoked(trimmed, now_epoch_ms())?;
        }
        self.token_digest_by_id.remove(trimmed);
        self.tokens_by_digest.remove(&digest);

        tracing::info!(
            token_id = %trimmed,
            project_id = %target_auth.project_id,
            revoker = %caller.principal,
            "revoked IAM bearer token"
        );
        Ok(())
    }
}
