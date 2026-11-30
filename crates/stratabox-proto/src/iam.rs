//! Multi-level nested IAM models, quotas, permissions, and auth DTOs.
//!
//! Monotonicity invariants enforced by `stratabox-control::iam`:
//! 1. `Permissions(child) <= Permissions(parent)` (strict subset).
//! 2. `sum_{c in children(p)} Quota(c) + SelfUsage(p) <= Quota(p)` across CPU, memory,
//!    total sandboxes, and per-backend sandbox limits.

use crate::error::ApiError;
use crate::models::BackendKind;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Permission {
    Create,
    Delete,
    Pause,
    PackDiff,
    ManageSubproject,
    UpdateNetwork,
    #[serde(alias = "fncall")]
    FnCall,
}

impl Permission {
    /// Complete set of all permissions (used for root project initialization).
    pub fn all() -> BTreeSet<Self> {
        BTreeSet::from([
            Self::Create,
            Self::Delete,
            Self::Pause,
            Self::PackDiff,
            Self::ManageSubproject,
            Self::UpdateNetwork,
            Self::FnCall,
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectQuotas {
    pub max_cpu_cores: u32,
    pub max_memory_mb: u64,
    pub max_sandboxes_total: u32,
    #[serde(default)]
    pub max_sandboxes_per_backend: BTreeMap<BackendKind, u32>,
}

impl Default for ProjectQuotas {
    fn default() -> Self {
        Self::zero()
    }
}

impl ProjectQuotas {
    pub fn zero() -> Self {
        Self {
            max_cpu_cores: 0,
            max_memory_mb: 0,
            max_sandboxes_total: 0,
            max_sandboxes_per_backend: BTreeMap::new(),
        }
    }

    pub fn unlimited() -> Self {
        let mut per_backend = BTreeMap::new();
        for b in BackendKind::ALL {
            per_backend.insert(b, u32::MAX / 2);
        }
        Self {
            max_cpu_cores: u32::MAX / 2,
            max_memory_mb: u64::MAX / 2,
            max_sandboxes_total: u32::MAX / 2,
            max_sandboxes_per_backend: per_backend,
        }
    }

    /// Effective concurrency cap for a specific `backend`.
    /// Defaults to `max_sandboxes_total` if no explicit per-backend entry was specified.
    pub fn backend_limit(&self, backend: BackendKind) -> u32 {
        self.max_sandboxes_per_backend
            .get(&backend)
            .copied()
            .unwrap_or(self.max_sandboxes_total)
            .min(self.max_sandboxes_total)
    }

    /// Pointwise sum of two quota envelopes (used when summing child carved-out quotas).
    pub fn saturating_add(&self, other: &Self) -> Self {
        let mut per_backend = self.max_sandboxes_per_backend.clone();
        for (k, v) in &other.max_sandboxes_per_backend {
            let entry = per_backend.entry(*k).or_insert(0);
            *entry = entry.saturating_add(*v);
        }
        Self {
            max_cpu_cores: self.max_cpu_cores.saturating_add(other.max_cpu_cores),
            max_memory_mb: self.max_memory_mb.saturating_add(other.max_memory_mb),
            max_sandboxes_total: self
                .max_sandboxes_total
                .saturating_add(other.max_sandboxes_total),
            max_sandboxes_per_backend: per_backend,
        }
    }

    /// Checks whether `self` fits monotonically within `limit`.
    pub fn validate_within(&self, limit: &Self) -> Result<(), ApiError> {
        if self.max_cpu_cores > limit.max_cpu_cores {
            return Err(ApiError::quota_exceeded(format!(
                "requested max_cpu_cores ({}) exceeds available parent quota ({})",
                self.max_cpu_cores, limit.max_cpu_cores
            )));
        }
        if self.max_memory_mb > limit.max_memory_mb {
            return Err(ApiError::quota_exceeded(format!(
                "requested max_memory_mb ({}) exceeds available parent quota ({})",
                self.max_memory_mb, limit.max_memory_mb
            )));
        }
        if self.max_sandboxes_total > limit.max_sandboxes_total {
            return Err(ApiError::quota_exceeded(format!(
                "requested max_sandboxes_total ({}) exceeds available parent quota ({})",
                self.max_sandboxes_total, limit.max_sandboxes_total
            )));
        }
        for backend in BackendKind::ALL {
            if self.backend_limit(backend) > limit.backend_limit(backend) {
                return Err(ApiError::quota_exceeded(format!(
                    "requested {:?} limit ({}) exceeds available parent limit ({})",
                    backend,
                    self.backend_limit(backend),
                    limit.backend_limit(backend)
                )));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectUsage {
    pub cpu_cores_used: u32,
    pub memory_mb_used: u64,
    pub sandboxes_total: u32,
    #[serde(default)]
    pub sandboxes_per_backend: BTreeMap<BackendKind, u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Project {
    pub project_id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_project_id: Option<String>,
    #[serde(default)]
    pub children_ids: Vec<String>,
    pub permissions: BTreeSet<Permission>,
    pub quotas: ProjectQuotas,
    #[serde(default)]
    pub self_usage: ProjectUsage,
    pub created_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthContext {
    pub token_id: String,
    pub principal: String,
    pub project_id: String,
    pub permissions: BTreeSet<Permission>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<u64>,
}

impl AuthContext {
    pub fn has_permission(&self, perm: Permission) -> bool {
        self.permissions.contains(&perm)
    }

    pub fn require_permission(&self, perm: Permission) -> Result<(), ApiError> {
        if self.has_permission(perm) {
            Ok(())
        } else {
            Err(ApiError::forbidden(format!(
                "principal '{}' in project '{}' lacks {:?} permission",
                self.principal, self.project_id, perm
            )))
        }
    }

    pub fn is_expired(&self, now_ms: u64) -> bool {
        self.expires_at_ms.is_some_and(|exp| now_ms >= exp)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateProjectRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_project_id: Option<String>,
    pub quotas: ProjectQuotas,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permissions: Option<BTreeSet<Permission>>,
    #[serde(default)]
    pub issue_initial_token: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateProjectResponse {
    pub project: Project,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial_token: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateProjectQuotasRequest {
    pub quotas: ProjectQuotas,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IssueTokenRequest {
    pub project_id: String,
    pub principal: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permissions: Option<BTreeSet<Permission>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_secs: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IssueTokenResponse {
    pub token: String,
    pub token_id: String,
    pub auth: AuthContext,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IamResourceDelta {
    pub backend: BackendKind,
    pub cpu_cores: u32,
    pub memory_mb: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IamAuthorizeRequest {
    pub token: String,
    pub required_permission: Permission,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_project_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reserve_resources: Option<IamResourceDelta>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IamAuthorizeResponse {
    pub auth: AuthContext,
    pub project: Project,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quota_monotonicity_and_permission_checks() {
        let mut parent_per_backend = BTreeMap::new();
        parent_per_backend.insert(BackendKind::Container, 10);
        parent_per_backend.insert(BackendKind::MicroVm, 2);

        let parent = ProjectQuotas {
            max_cpu_cores: 32,
            max_memory_mb: 65536,
            max_sandboxes_total: 10,
            max_sandboxes_per_backend: parent_per_backend,
        };

        let valid_child = ProjectQuotas {
            max_cpu_cores: 16,
            max_memory_mb: 32768,
            max_sandboxes_total: 4,
            max_sandboxes_per_backend: BTreeMap::from([
                (BackendKind::Container, 4),
                (BackendKind::MicroVm, 1),
            ]),
        };
        assert!(valid_child.validate_within(&parent).is_ok());

        let invalid_child = ProjectQuotas {
            max_cpu_cores: 16,
            max_memory_mb: 32768,
            max_sandboxes_total: 4,
            max_sandboxes_per_backend: BTreeMap::from([(BackendKind::MicroVm, 3)]),
        };
        let err = invalid_child.validate_within(&parent).unwrap_err();
        assert_eq!(err.code, crate::error::ErrorCode::QuotaExceeded);

        let ctx = AuthContext {
            token_id: "tok-1".into(),
            principal: "agent-builder".into(),
            project_id: "proj-a".into(),
            permissions: BTreeSet::from([Permission::Create, Permission::PackDiff]),
            expires_at_ms: None,
        };
        assert!(ctx.require_permission(Permission::Create).is_ok());
        assert!(ctx
            .require_permission(Permission::ManageSubproject)
            .is_err());
    }
}
