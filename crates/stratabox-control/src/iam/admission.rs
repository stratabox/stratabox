//! Hierarchical authorization, resource reservation lifecycle, and fleet usage reconciliation.

use super::quotas::{is_ancestor_or_self_locked, reserve_resources_locked};
use super::IamService;
use crate::util::CausalStamp;
use std::collections::{BTreeMap, HashMap};
use stratabox_proto::error::{ApiError, ApiResult, ErrorCode};
use stratabox_proto::iam::{IamAuthorizeRequest, IamAuthorizeResponse, IamResourceDelta};
use stratabox_proto::models::{BackendKind, FleetSnapshot, SandboxGroupCount};

impl IamService {
    /// Authenticate, authorize `required_permission`, and optionally reserve `(cpu, mem, 1 sandbox)`
    /// atomically across self and ancestor project quotas (`POST /v1/iam/authorize`).
    pub fn authorize(&self, req: IamAuthorizeRequest) -> ApiResult<IamAuthorizeResponse> {
        let auth = self.authenticate(&req.token)?;
        if let Err(err) = auth.require_permission(req.required_permission) {
            self.metrics.record_auth_failure("forbidden");
            tracing::warn!(
                reason = "forbidden",
                token_id = %auth.token_id,
                project_id = %auth.project_id,
                principal = %auth.principal,
                permission = ?req.required_permission,
                "IAM authorize rejected: token lacks required permission"
            );
            return Err(err);
        }

        let effective_project_id = req
            .target_project_id
            .clone()
            .unwrap_or_else(|| auth.project_id.clone());

        if req.reserve_resources.is_none() {
            let guard = self.state.read();
            let Some(target_proj) = guard.projects.get(&effective_project_id).cloned() else {
                return Err(ApiError::not_found(format!(
                    "project '{effective_project_id}' not found"
                )));
            };
            if !is_ancestor_or_self_locked(&guard, &auth.project_id, &effective_project_id) {
                self.metrics.record_auth_failure("forbidden");
                return Err(ApiError::forbidden(format!(
                    "principal '{}' in project '{}' cannot operate on project '{}'",
                    auth.principal, auth.project_id, effective_project_id
                )));
            }
            if !target_proj.permissions.contains(&req.required_permission) {
                self.metrics.record_auth_failure("forbidden");
                return Err(ApiError::forbidden(format!(
                    "target project '{}' lacks {:?} permission",
                    effective_project_id, req.required_permission
                )));
            }
            return Ok(IamAuthorizeResponse {
                auth,
                project: target_proj,
            });
        }

        let mut guard = self.state.write();
        let Some(target_proj) = guard.projects.get(&effective_project_id).cloned() else {
            return Err(ApiError::not_found(format!(
                "project '{effective_project_id}' not found"
            )));
        };

        if !is_ancestor_or_self_locked(&guard, &auth.project_id, &effective_project_id) {
            self.metrics.record_auth_failure("forbidden");
            tracing::warn!(
                reason = "forbidden",
                token_id = %auth.token_id,
                caller_project_id = %auth.project_id,
                target_project_id = %effective_project_id,
                principal = %auth.principal,
                "IAM authorize rejected: target project outside caller scope"
            );
            return Err(ApiError::forbidden(format!(
                "principal '{}' in project '{}' cannot operate on project '{}'",
                auth.principal, auth.project_id, effective_project_id
            )));
        }

        if !target_proj.permissions.contains(&req.required_permission) {
            self.metrics.record_auth_failure("forbidden");
            tracing::warn!(
                reason = "forbidden",
                project_id = %effective_project_id,
                principal = %auth.principal,
                permission = ?req.required_permission,
                "IAM authorize rejected: target project lacks required permission"
            );
            return Err(ApiError::forbidden(format!(
                "target project '{}' lacks {:?} permission",
                effective_project_id, req.required_permission
            )));
        }

        if let Some(ref delta) = req.reserve_resources {
            if let Err(err) = reserve_resources_locked(&mut guard, &effective_project_id, delta) {
                if err.code == ErrorCode::QuotaExceeded {
                    self.metrics.record_quota_exceeded();
                    tracing::warn!(
                        project_id = %effective_project_id,
                        principal = %auth.principal,
                        backend = %delta.backend,
                        cpu_cores = delta.cpu_cores,
                        memory_mb = delta.memory_mb,
                        error = %err.message,
                        "IAM quota reservation rejected (429 QUOTA_EXCEEDED)"
                    );
                }
                return Err(err);
            }
        }

        let updated_proj = guard
            .projects
            .get(&effective_project_id)
            .cloned()
            .expect("target project exists");
        drop(guard);

        tracing::debug!(
            token_id = %auth.token_id,
            project_id = %effective_project_id,
            principal = %auth.principal,
            permission = ?req.required_permission,
            reserved = req.reserve_resources.is_some(),
            "IAM authorization succeeded"
        );

        Ok(IamAuthorizeResponse {
            auth,
            project: updated_proj,
        })
    }

    /// Mark an in-flight sandbox creation reservation as committed on the target edge.
    pub fn commit_reservation(&self, project_id: &str) {
        let mut guard = self.state.write();
        if let Some(cnt) = guard.in_flight_creations.get_mut(project_id) {
            *cnt = cnt.saturating_sub(1);
            if *cnt == 0 {
                guard.in_flight_creations.remove(project_id);
            }
        }
        guard
            .last_commit_stamp
            .insert(project_id.to_string(), CausalStamp::now());
    }

    /// Release `(cpu_cores, memory_mb, 1 total, 1 backend)` when a sandbox stops or creation aborts.
    pub fn release_resources(
        &self,
        project_id: &str,
        delta: &IamResourceDelta,
        abort_in_flight: bool,
    ) {
        let mut guard = self.state.write();
        if abort_in_flight {
            if let Some(cnt) = guard.in_flight_creations.get_mut(project_id) {
                *cnt = cnt.saturating_sub(1);
                if *cnt == 0 {
                    guard.in_flight_creations.remove(project_id);
                }
            }
        }
        if let Some(proj) = guard.projects.get_mut(project_id) {
            proj.self_usage.cpu_cores_used = proj
                .self_usage
                .cpu_cores_used
                .saturating_sub(delta.cpu_cores);
            proj.self_usage.memory_mb_used = proj
                .self_usage
                .memory_mb_used
                .saturating_sub(delta.memory_mb);
            proj.self_usage.sandboxes_total = proj.self_usage.sandboxes_total.saturating_sub(1);
            if let Some(b_cnt) = proj.self_usage.sandboxes_per_backend.get_mut(&delta.backend) {
                *b_cnt = b_cnt.saturating_sub(1);
                if *b_cnt == 0 {
                    proj.self_usage.sandboxes_per_backend.remove(&delta.backend);
                }
            }
        }
    }

    /// Reconcile live `(project_id, backend)` sandbox counts from a `Watcher` `FleetSnapshot`.
    pub fn reconcile_from_fleet(&self, snapshot: &FleetSnapshot) {
        self.reconcile_from_fleet_stamped(snapshot, None);
    }

    /// Reconcile live `(project_id, backend)` sandbox counts from a `Watcher` `FleetSnapshot`
    /// stamped with `poll_started`, skipping projects with active in-flight creations or commits
    /// that completed during or after `poll_started`.
    pub fn reconcile_from_fleet_stamped(
        &self,
        snapshot: &FleetSnapshot,
        poll_started: Option<CausalStamp>,
    ) {
        if snapshot.edges.is_empty() && snapshot.version == 0 {
            return;
        }
        let mut healthy_groups = Vec::new();
        for edge in &snapshot.edges {
            if edge.healthy {
                healthy_groups.extend(edge.counts_by_group.iter().cloned());
            }
        }
        self.reconcile_group_counts_stamped(&healthy_groups, poll_started);
    }

    /// Reconcile live `(project_id, backend)` sandbox counts from aggregated `SandboxGroupCount`s.
    pub fn reconcile_group_counts(&self, groups: &[SandboxGroupCount]) {
        self.reconcile_group_counts_stamped(groups, None);
    }

    /// Reconcile live `(project_id, backend)` sandbox counts with an optional `poll_started` causal guard.
    pub fn reconcile_group_counts_stamped(
        &self,
        groups: &[SandboxGroupCount],
        poll_started: Option<CausalStamp>,
    ) {
        let mut by_proj: HashMap<String, BTreeMap<BackendKind, u32>> = HashMap::new();
        for g in groups {
            if g.count == 0 {
                continue;
            }
            let entry = by_proj
                .entry(g.project_id.clone())
                .or_default()
                .entry(g.backend)
                .or_insert(0);
            *entry = entry.saturating_add(g.count);
        }

        let mut guard = self.state.write();
        let project_ids: Vec<String> = guard.projects.keys().cloned().collect();
        for pid in project_ids {
            let in_flight = guard.in_flight_creations.get(&pid).copied().unwrap_or(0);
            if in_flight > 0 {
                continue;
            }
            if let Some(ref ps) = poll_started {
                if guard
                    .last_commit_stamp
                    .get(&pid)
                    .is_some_and(|commit| commit.committed_during_or_after(ps))
                {
                    continue;
                }
            }
            let live_per_backend = by_proj.remove(&pid).unwrap_or_default();
            let live_total: u32 = live_per_backend
                .values()
                .fold(0u32, |acc, v| acc.saturating_add(*v));

            if let Some(proj) = guard.projects.get_mut(&pid) {
                let prev_total = proj.self_usage.sandboxes_total;
                proj.self_usage.sandboxes_total = live_total;
                proj.self_usage.sandboxes_per_backend = live_per_backend;

                if live_total == 0 {
                    proj.self_usage.cpu_cores_used = 0;
                    proj.self_usage.memory_mb_used = 0;
                } else if prev_total == 0 {
                    // Cold-start reconciliation: estimate resource footprint from default unit limits,
                    // capped to project quota so accounting reflects live cluster occupancy.
                    proj.self_usage.cpu_cores_used = live_total
                        .saturating_mul(stratabox_proto::DEFAULT_CPU_CORES_LIMIT)
                        .min(proj.quotas.max_cpu_cores);
                    proj.self_usage.memory_mb_used = (live_total as u64)
                        .saturating_mul(stratabox_proto::DEFAULT_MEMORY_LIMIT_MB)
                        .min(proj.quotas.max_memory_mb);
                } else if live_total < prev_total {
                    // Scale usage down proportionally when an edge TTL reaper stops idle sandboxes.
                    proj.self_usage.cpu_cores_used = ((proj.self_usage.cpu_cores_used as u64
                        * live_total as u64)
                        / prev_total as u64) as u32;
                    proj.self_usage.memory_mb_used =
                        (proj.self_usage.memory_mb_used * live_total as u64) / prev_total as u64;
                }
            }
        }
    }
}
