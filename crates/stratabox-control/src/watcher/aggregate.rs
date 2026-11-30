//! Fleet utilization, pause/reclaim savings, `FnCall` warm pool, and sandbox group aggregators.

use std::collections::BTreeMap;
use stratabox_proto::models::{BackendKind, EdgeHeartbeatSnapshot, SandboxGroupCount};

pub(super) fn normalize_endpoint(raw: &str) -> String {
    raw.trim().trim_end_matches('/').to_string()
}

/// Computes aggregate on-premise cluster utilization in `0.0..=1.0+` across all healthy
/// on-premise (`!is_cloud`) edges.
///
/// Returns `1.0` when zero healthy on-prem edges exist so cloud-only fleets remain schedulable.
pub fn compute_on_prem_utilization(edges: &[EdgeHeartbeatSnapshot]) -> f64 {
    let mut on_prem_count = 0usize;
    let mut active_slots = 0u64;
    let mut total_slots = 0u64;
    let mut used_mem = 0u64;
    let mut total_mem = 0u64;
    let mut weighted_cpu_sum = 0.0f64;
    let mut total_cores = 0u64;
    let mut raw_cpu_sum = 0.0f64;

    for e in edges {
        if e.is_cloud || !e.healthy {
            continue;
        }
        on_prem_count += 1;
        active_slots = active_slots.saturating_add(e.active_sandboxes as u64);
        total_slots = total_slots.saturating_add(e.max_sandboxes as u64);
        used_mem = used_mem.saturating_add(e.memory_used_mb);
        total_mem = total_mem.saturating_add(e.memory_total_mb);
        raw_cpu_sum += e.cpu_utilization;
        if e.cpu_cores_total > 0 {
            weighted_cpu_sum += e.cpu_utilization * (e.cpu_cores_total as f64);
            total_cores = total_cores.saturating_add(e.cpu_cores_total as u64);
        }
    }

    if on_prem_count == 0 {
        return 1.0;
    }

    let slot_util = if total_slots > 0 {
        active_slots as f64 / total_slots as f64
    } else {
        1.0
    };
    let mem_util = if total_mem > 0 {
        used_mem as f64 / total_mem as f64
    } else {
        0.0
    };
    let cpu_util = if total_cores > 0 {
        weighted_cpu_sum / (total_cores as f64)
    } else {
        raw_cpu_sum / (on_prem_count as f64)
    };

    slot_util.max(mem_util).max(cpu_util)
}

pub(super) fn aggregate_pause_telemetry(
    edges: &[EdgeHeartbeatSnapshot],
) -> (u32, u64, u64, u64, f64) {
    let mut total_paused_sandboxes = 0u32;
    let mut total_auto_pause_count = 0u64;
    let mut total_auto_resume_count = 0u64;
    let mut total_reclaimed_bytes = 0u64;
    let mut total_paused_gib_hours_saved = 0.0f64;

    for edge in edges {
        total_paused_sandboxes = total_paused_sandboxes.saturating_add(edge.paused_sandboxes);
        total_auto_pause_count = total_auto_pause_count.saturating_add(edge.auto_pause_count);
        total_auto_resume_count = total_auto_resume_count.saturating_add(edge.auto_resume_count);
        total_reclaimed_bytes = total_reclaimed_bytes.saturating_add(edge.reclaimed_bytes_total);
        total_paused_gib_hours_saved += edge.paused_gib_hours_saved;
    }

    (
        total_paused_sandboxes,
        total_auto_pause_count,
        total_auto_resume_count,
        total_reclaimed_bytes,
        total_paused_gib_hours_saved,
    )
}

pub(super) fn aggregate_fncall_telemetry(edges: &[EdgeHeartbeatSnapshot]) -> (u64, u64) {
    let mut total_warm_hits = 0u64;
    let mut total_invocations = 0u64;
    for edge in edges {
        total_warm_hits = total_warm_hits.saturating_add(edge.fncall_warm_hits);
        total_invocations = total_invocations.saturating_add(edge.fncall_invocations);
    }
    (total_warm_hits, total_invocations)
}

pub(super) fn aggregate_group_counts(edges: &[EdgeHeartbeatSnapshot]) -> Vec<SandboxGroupCount> {
    let mut grouped: BTreeMap<(BackendKind, String, String, Option<String>), u32> = BTreeMap::new();
    for edge in edges {
        if !edge.healthy {
            continue;
        }
        for g in &edge.counts_by_group {
            if g.count == 0 {
                continue;
            }
            let edge_id = if g.edge_id.is_empty() {
                edge.edge_id.clone()
            } else {
                g.edge_id.clone()
            };
            let key = (g.backend, edge_id, g.project_id.clone(), g.task_id.clone());
            let entry = grouped.entry(key).or_insert(0);
            *entry = entry.saturating_add(g.count);
        }
    }
    grouped
        .into_iter()
        .map(
            |((backend, edge_id, project_id, task_id), count)| SandboxGroupCount {
                backend,
                edge_id,
                project_id,
                task_id,
                count,
            },
        )
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::watcher::WatcherService;
    use stratabox_proto::models::FleetSnapshot;

    fn sample_edge(
        id: &str,
        is_cloud: bool,
        healthy: bool,
        active: u32,
        max: u32,
        cpu: f64,
    ) -> EdgeHeartbeatSnapshot {
        EdgeHeartbeatSnapshot {
            edge_id: id.into(),
            healthy,
            endpoint: format!("http://127.0.0.1:1900{}", id.len()),
            is_cloud,
            supported_backends: vec![BackendKind::Container],
            hardware_tags: vec!["cpu".into()],
            cached_layers: vec![],
            cached_snapshots: vec![],
            cpu_utilization: cpu,
            cpu_cores_total: 16,
            memory_used_mb: 4096,
            memory_total_mb: 32768,
            active_sandboxes: active,
            max_sandboxes: max,
            counts_by_group: vec![SandboxGroupCount {
                backend: BackendKind::Container,
                edge_id: id.into(),
                project_id: "root".into(),
                task_id: Some("t1".into()),
                count: active,
            }],
            timestamp_ms: 1000,
            paused_sandboxes: 0,
            auto_pause_count: 0,
            auto_resume_count: 0,
            reclaimed_bytes_total: 0,
            paused_gib_hours_saved: 0.0,
            fncall_warm_pool: 0,
            fncall_warm_hits: 0,
            fncall_invocations: 0,
            host_resources: None,
        }
    }

    #[test]
    fn on_prem_utilization_and_group_aggregation() {
        let mut e1 = sample_edge("e1", false, true, 80, 100, 0.2);
        e1.paused_sandboxes = 3;
        e1.auto_pause_count = 5;
        e1.auto_resume_count = 2;
        e1.reclaimed_bytes_total = 128 * 1024 * 1024;
        e1.paused_gib_hours_saved = 0.25;
        e1.fncall_warm_pool = 4;
        e1.fncall_warm_hits = 11;
        e1.fncall_invocations = 12;

        let mut e2 = sample_edge("e2", false, true, 90, 100, 0.3);
        e2.paused_sandboxes = 4;
        e2.auto_pause_count = 7;
        e2.auto_resume_count = 3;
        e2.reclaimed_bytes_total = 256 * 1024 * 1024;
        e2.paused_gib_hours_saved = 0.75;
        e2.fncall_warm_pool = 2;
        e2.fncall_warm_hits = 5;
        e2.fncall_invocations = 8;

        let cloud = sample_edge("c1", true, true, 0, 100, 0.0);
        let dead = sample_edge("dead", false, false, 100, 100, 1.0);

        let util = compute_on_prem_utilization(&[e1.clone(), e2.clone(), cloud, dead.clone()]);
        assert!((util - 0.85).abs() < 1e-9);
        assert!((compute_on_prem_utilization(&[dead]) - 1.0).abs() < 1e-9);

        let watcher = WatcherService::default();
        watcher.replace_snapshot(FleetSnapshot {
            version: 1,
            timestamp_ms: 1000,
            edges: vec![e1, e2],
            on_prem_utilization: 0.0,
            ..Default::default()
        });
        assert_eq!(watcher.snapshot_seq(), 1);
        assert_eq!(
            watcher
                .counts_by_project_backend()
                .get(&("root".into(), BackendKind::Container)),
            Some(&170)
        );
        let fleet = watcher.snapshot();
        assert_eq!(fleet.total_paused_sandboxes, 7);
        assert_eq!(fleet.total_auto_pause_count, 12);
        assert_eq!(fleet.total_auto_resume_count, 5);
        assert_eq!(fleet.total_reclaimed_bytes, 384 * 1024 * 1024);
        assert!((fleet.total_paused_gib_hours_saved - 1.0).abs() < 1e-9);
        assert_eq!(fleet.total_fncall_warm_hits, 16);
        assert_eq!(fleet.total_fncall_invocations, 20);
    }
}
