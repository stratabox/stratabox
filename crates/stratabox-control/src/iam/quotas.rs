//! Hierarchical quota monotonicity and subtree resource reservation math.

use super::IamState;
use std::collections::BTreeMap;
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::iam::{IamResourceDelta, Project, ProjectQuotas, ProjectUsage};
use stratabox_proto::models::BackendKind;

pub(super) fn is_ancestor_or_self_locked(
    state: &IamState,
    ancestor_id: &str,
    target_id: &str,
) -> bool {
    if ancestor_id == target_id {
        return true;
    }
    let mut curr = state
        .projects
        .get(target_id)
        .and_then(|p| p.parent_project_id.as_deref());
    let mut depth = 0usize;
    while let Some(pid) = curr {
        if pid == ancestor_id {
            return true;
        }
        depth += 1;
        if depth > state.projects.len() {
            break;
        }
        curr = state
            .projects
            .get(pid)
            .and_then(|p| p.parent_project_id.as_deref());
    }
    false
}

pub(super) fn validate_quota_self_consistency(quotas: &ProjectQuotas) -> ApiResult<()> {
    for (backend, &limit) in &quotas.max_sandboxes_per_backend {
        if limit > quotas.max_sandboxes_total {
            return Err(ApiError::invalid_argument(format!(
                "per-backend quota for {backend} ({limit}) cannot exceed max_sandboxes_total ({})",
                quotas.max_sandboxes_total
            )));
        }
    }
    Ok(())
}

pub(super) fn exceeds_existing_quota(candidate: &ProjectQuotas, current: &ProjectQuotas) -> bool {
    if candidate.max_cpu_cores > current.max_cpu_cores
        || candidate.max_memory_mb > current.max_memory_mb
        || candidate.max_sandboxes_total > current.max_sandboxes_total
    {
        return true;
    }
    for backend in BackendKind::ALL {
        if candidate.backend_limit(backend) > current.backend_limit(backend) {
            return true;
        }
    }
    false
}

/// Normalizes omitted per-backend caps against remaining parent per-backend headroom and verifies
/// that existing sibling quotas plus `candidate` plus parent self-usage fit inside `parent.quotas`.
pub(super) fn normalize_and_check_child_quota(
    state: &IamState,
    parent: &Project,
    excluding_child_id: Option<&str>,
    mut candidate: ProjectQuotas,
) -> ApiResult<ProjectQuotas> {
    let mut used_cpu = parent.self_usage.cpu_cores_used;
    let mut used_mem = parent.self_usage.memory_mb_used;
    let mut used_total = parent.self_usage.sandboxes_total;
    let mut used_per_backend: BTreeMap<BackendKind, u32> = BTreeMap::new();
    for b in BackendKind::ALL {
        let self_b = parent
            .self_usage
            .sandboxes_per_backend
            .get(&b)
            .copied()
            .unwrap_or(0);
        used_per_backend.insert(b, self_b);
    }

    for cid in &parent.children_ids {
        if excluding_child_id.is_some_and(|ex| ex == cid) {
            continue;
        }
        if let Some(child) = state.projects.get(cid) {
            used_cpu = used_cpu.saturating_add(child.quotas.max_cpu_cores);
            used_mem = used_mem.saturating_add(child.quotas.max_memory_mb);
            used_total = used_total.saturating_add(child.quotas.max_sandboxes_total);
            for b in BackendKind::ALL {
                let entry = used_per_backend.entry(b).or_insert(0);
                *entry = entry.saturating_add(child.quotas.backend_limit(b));
            }
        }
    }

    let req_cpu = used_cpu.saturating_add(candidate.max_cpu_cores);
    if req_cpu > parent.quotas.max_cpu_cores {
        return Err(ApiError::quota_exceeded(format!(
            "carving max_cpu_cores ({}) exceeds available quota in parent '{}' (used+children={}, max={})",
            candidate.max_cpu_cores, parent.project_id, used_cpu, parent.quotas.max_cpu_cores
        )));
    }

    let req_mem = used_mem.saturating_add(candidate.max_memory_mb);
    if req_mem > parent.quotas.max_memory_mb {
        return Err(ApiError::quota_exceeded(format!(
            "carving max_memory_mb ({}) exceeds available quota in parent '{}' (used+children={}, max={})",
            candidate.max_memory_mb, parent.project_id, used_mem, parent.quotas.max_memory_mb
        )));
    }

    let req_total = used_total.saturating_add(candidate.max_sandboxes_total);
    if req_total > parent.quotas.max_sandboxes_total {
        return Err(ApiError::quota_exceeded(format!(
            "carving max_sandboxes_total ({}) exceeds available quota in parent '{}' (used+children={}, max={})",
            candidate.max_sandboxes_total, parent.project_id, used_total, parent.quotas.max_sandboxes_total
        )));
    }

    for b in BackendKind::ALL {
        let used_b = used_per_backend.get(&b).copied().unwrap_or(0);
        let parent_b = parent.quotas.backend_limit(b);
        let avail_b = parent_b.saturating_sub(used_b);

        if candidate.max_sandboxes_per_backend.contains_key(&b) {
            let cand_b = candidate.backend_limit(b);
            if cand_b > avail_b {
                return Err(ApiError::quota_exceeded(format!(
                    "carving {b} sandboxes ({cand_b}) exceeds available {b} quota in parent '{}' (used+children={used_b}, max={parent_b})",
                    parent.project_id
                )));
            }
        } else if candidate.max_sandboxes_total > avail_b {
            // Bound omitted per-backend caps to remaining parent capacity so partial maps
            // such as `{"container": 4}` preserve parent backend limits.
            candidate.max_sandboxes_per_backend.insert(b, avail_b);
        }
    }

    Ok(candidate)
}

pub(super) fn check_updated_quota_covers_self_and_children(
    state: &IamState,
    target: &Project,
    new_quotas: &ProjectQuotas,
) -> ApiResult<()> {
    let mut needed_cpu = target.self_usage.cpu_cores_used;
    let mut needed_mem = target.self_usage.memory_mb_used;
    let mut needed_total = target.self_usage.sandboxes_total;
    let mut needed_per_backend: BTreeMap<BackendKind, u32> = BTreeMap::new();
    for b in BackendKind::ALL {
        let self_b = target
            .self_usage
            .sandboxes_per_backend
            .get(&b)
            .copied()
            .unwrap_or(0);
        needed_per_backend.insert(b, self_b);
    }

    for cid in &target.children_ids {
        if let Some(child) = state.projects.get(cid) {
            needed_cpu = needed_cpu.saturating_add(child.quotas.max_cpu_cores);
            needed_mem = needed_mem.saturating_add(child.quotas.max_memory_mb);
            needed_total = needed_total.saturating_add(child.quotas.max_sandboxes_total);
            for b in BackendKind::ALL {
                let entry = needed_per_backend.entry(b).or_insert(0);
                *entry = entry.saturating_add(child.quotas.backend_limit(b));
            }
        }
    }

    if new_quotas.max_cpu_cores < needed_cpu {
        return Err(ApiError::quota_exceeded(format!(
            "updated max_cpu_cores ({}) for '{}' is below active self+children reservations ({needed_cpu})",
            new_quotas.max_cpu_cores, target.project_id
        )));
    }
    if new_quotas.max_memory_mb < needed_mem {
        return Err(ApiError::quota_exceeded(format!(
            "updated max_memory_mb ({}) for '{}' is below active self+children reservations ({needed_mem})",
            new_quotas.max_memory_mb, target.project_id
        )));
    }
    if new_quotas.max_sandboxes_total < needed_total {
        return Err(ApiError::quota_exceeded(format!(
            "updated max_sandboxes_total ({}) for '{}' is below active self+children reservations ({needed_total})",
            new_quotas.max_sandboxes_total, target.project_id
        )));
    }
    for b in BackendKind::ALL {
        let needed_b = needed_per_backend.get(&b).copied().unwrap_or(0);
        if new_quotas.backend_limit(b) < needed_b {
            return Err(ApiError::quota_exceeded(format!(
                "updated {b} limit ({}) for '{}' is below active self+children reservations ({needed_b})",
                new_quotas.backend_limit(b),
                target.project_id
            )));
        }
    }

    let sub = compute_subtree_usage(state, &target.project_id);
    if sub.cpu_cores_used > new_quotas.max_cpu_cores
        || sub.memory_mb_used > new_quotas.max_memory_mb
        || sub.sandboxes_total > new_quotas.max_sandboxes_total
    {
        return Err(ApiError::quota_exceeded(format!(
            "updated quotas for '{}' are below live subtree resource usage",
            target.project_id
        )));
    }

    Ok(())
}

fn compute_subtree_usage(state: &IamState, root_id: &str) -> ProjectUsage {
    let mut acc = ProjectUsage::default();
    let mut stack = vec![root_id.to_string()];
    while let Some(pid) = stack.pop() {
        if let Some(proj) = state.projects.get(&pid) {
            acc.cpu_cores_used = acc.cpu_cores_used.saturating_add(proj.self_usage.cpu_cores_used);
            acc.memory_mb_used = acc.memory_mb_used.saturating_add(proj.self_usage.memory_mb_used);
            acc.sandboxes_total = acc
                .sandboxes_total
                .saturating_add(proj.self_usage.sandboxes_total);
            for (&b, &cnt) in &proj.self_usage.sandboxes_per_backend {
                let entry = acc.sandboxes_per_backend.entry(b).or_insert(0);
                *entry = entry.saturating_add(cnt);
            }
            for cid in &proj.children_ids {
                stack.push(cid.clone());
            }
        }
    }
    acc
}

/// Atomically verifies:
/// 1. At `project_id`: `(self_usage + delta) + sum_{c in children(project_id)} Quota(c) <= Quota(project_id)`
/// 2. At `project_id` and every ancestor up to `root`: `SubtreeUsage(anc) + delta <= Quota(anc)`
///
/// If all checks succeed, commits `delta` into `project.self_usage` + `in_flight_creations`.
pub(super) fn reserve_resources_locked(
    state: &mut IamState,
    project_id: &str,
    delta: &IamResourceDelta,
) -> ApiResult<()> {
    let Some(target) = state.projects.get(project_id) else {
        return Err(ApiError::not_found(format!(
            "project '{project_id}' not found"
        )));
    };

    let mut carved_cpu = 0u32;
    let mut carved_mem = 0u64;
    let mut carved_total = 0u32;
    let mut carved_backend = 0u32;
    for cid in &target.children_ids {
        if let Some(child) = state.projects.get(cid) {
            carved_cpu = carved_cpu.saturating_add(child.quotas.max_cpu_cores);
            carved_mem = carved_mem.saturating_add(child.quotas.max_memory_mb);
            carved_total = carved_total.saturating_add(child.quotas.max_sandboxes_total);
            carved_backend =
                carved_backend.saturating_add(child.quotas.backend_limit(delta.backend));
        }
    }

    let next_self_cpu = target
        .self_usage
        .cpu_cores_used
        .saturating_add(delta.cpu_cores);
    if next_self_cpu.saturating_add(carved_cpu) > target.quotas.max_cpu_cores {
        return Err(ApiError::quota_exceeded(format!(
            "project '{}' CPU quota exceeded (self_used={}, children_carved={carved_cpu}, req={}, max={})",
            project_id,
            target.self_usage.cpu_cores_used,
            delta.cpu_cores,
            target.quotas.max_cpu_cores
        )));
    }

    let next_self_mem = target
        .self_usage
        .memory_mb_used
        .saturating_add(delta.memory_mb);
    if next_self_mem.saturating_add(carved_mem) > target.quotas.max_memory_mb {
        return Err(ApiError::quota_exceeded(format!(
            "project '{}' memory quota exceeded (self_used={} MiB, children_carved={carved_mem} MiB, req={} MiB, max={} MiB)",
            project_id,
            target.self_usage.memory_mb_used,
            delta.memory_mb,
            target.quotas.max_memory_mb
        )));
    }

    let next_self_total = target.self_usage.sandboxes_total.saturating_add(1);
    if next_self_total.saturating_add(carved_total) > target.quotas.max_sandboxes_total {
        return Err(ApiError::quota_exceeded(format!(
            "project '{}' total sandbox quota exceeded (self_used={}, children_carved={carved_total}, max={})",
            project_id, target.self_usage.sandboxes_total, target.quotas.max_sandboxes_total
        )));
    }

    let curr_self_backend = target
        .self_usage
        .sandboxes_per_backend
        .get(&delta.backend)
        .copied()
        .unwrap_or(0);
    let next_self_backend = curr_self_backend.saturating_add(1);
    let target_backend_limit = target.quotas.backend_limit(delta.backend);
    if next_self_backend.saturating_add(carved_backend) > target_backend_limit {
        return Err(ApiError::quota_exceeded(format!(
            "project '{}' {} sandbox quota exceeded (self_used={curr_self_backend}, children_carved={carved_backend}, max={target_backend_limit})",
            project_id, delta.backend
        )));
    }

    let mut anc_opt = Some(project_id.to_string());
    let mut visited = 0usize;
    while let Some(anc_id) = anc_opt {
        visited += 1;
        if visited > state.projects.len() + 1 {
            break;
        }
        let Some(anc) = state.projects.get(&anc_id) else {
            break;
        };
        let sub = compute_subtree_usage(state, &anc_id);
        if sub.cpu_cores_used.saturating_add(delta.cpu_cores) > anc.quotas.max_cpu_cores {
            return Err(ApiError::quota_exceeded(format!(
                "ancestor project '{}' CPU quota exceeded ({} + {} > {})",
                anc_id, sub.cpu_cores_used, delta.cpu_cores, anc.quotas.max_cpu_cores
            )));
        }
        if sub.memory_mb_used.saturating_add(delta.memory_mb) > anc.quotas.max_memory_mb {
            return Err(ApiError::quota_exceeded(format!(
                "ancestor project '{}' memory quota exceeded ({} + {} > {} MiB)",
                anc_id, sub.memory_mb_used, delta.memory_mb, anc.quotas.max_memory_mb
            )));
        }
        if sub.sandboxes_total.saturating_add(1) > anc.quotas.max_sandboxes_total {
            return Err(ApiError::quota_exceeded(format!(
                "ancestor project '{}' sandbox quota exceeded ({} + 1 > {})",
                anc_id, sub.sandboxes_total, anc.quotas.max_sandboxes_total
            )));
        }
        let sub_b = sub
            .sandboxes_per_backend
            .get(&delta.backend)
            .copied()
            .unwrap_or(0);
        let anc_b_limit = anc.quotas.backend_limit(delta.backend);
        if sub_b.saturating_add(1) > anc_b_limit {
            return Err(ApiError::quota_exceeded(format!(
                "ancestor project '{}' {} sandbox quota exceeded ({sub_b} + 1 > {anc_b_limit})",
                anc_id, delta.backend
            )));
        }
        anc_opt = anc.parent_project_id.clone();
    }

    let proj_mut = state
        .projects
        .get_mut(project_id)
        .expect("verified target exists");
    proj_mut.self_usage.cpu_cores_used = next_self_cpu;
    proj_mut.self_usage.memory_mb_used = next_self_mem;
    proj_mut.self_usage.sandboxes_total = next_self_total;
    proj_mut
        .self_usage
        .sandboxes_per_backend
        .insert(delta.backend, next_self_backend);

    let in_flight = state
        .in_flight_creations
        .entry(project_id.to_string())
        .or_insert(0);
    *in_flight = in_flight.saturating_add(1);

    Ok(())
}
