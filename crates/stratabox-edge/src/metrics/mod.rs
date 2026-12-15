//! Heartbeat snapshot assembly and HTTP request latency registry for `stratabox-edge`.

mod host_http_prometheus;
mod prometheus;
mod subsystem_prometheus;

use crate::service::EdgeDaemon;
use dashmap::DashMap;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use stratabox_proto::metrics::{LatencyHistogram, LatencyHistogramSnapshot};
use stratabox_proto::{
    now_epoch_ms, BackendKind, EdgeHeartbeatSnapshot, SandboxGroupCount, SandboxState,
};

pub(super) const BYTES_MS_PER_GIB_HOUR: f64 = (1024.0 * 1024.0 * 1024.0) * 3_600_000.0;

#[derive(Default)]
pub(crate) struct HttpMetricsRegistry {
    requests: DashMap<(String, String, u16), AtomicU64>,
    durations: DashMap<(String, String), LatencyHistogram>,
}

impl HttpMetricsRegistry {
    pub(crate) fn record(&self, method: &str, route: &str, status: u16, duration: Duration) {
        let req_key = (method.to_string(), route.to_string(), status);
        if let Some(counter) = self.requests.get(&req_key) {
            counter.fetch_add(1, Ordering::Relaxed);
        } else {
            self.requests
                .entry(req_key)
                .or_insert_with(|| AtomicU64::new(0))
                .fetch_add(1, Ordering::Relaxed);
        }

        let dur_key = (method.to_string(), route.to_string());
        if let Some(hist) = self.durations.get(&dur_key) {
            hist.observe_duration(duration);
        } else {
            self.durations
                .entry(dur_key)
                .or_insert_with(LatencyHistogram::default_http)
                .observe_duration(duration);
        }
    }

    pub(crate) fn sorted_requests(&self) -> Vec<(String, String, u16, u64)> {
        let mut rows: Vec<(String, String, u16, u64)> = self
            .requests
            .iter()
            .map(|e| {
                let (m, r, s) = e.key();
                (m.clone(), r.clone(), *s, e.value().load(Ordering::Relaxed))
            })
            .collect();
        rows.sort_by(|a, b| (&a.0, &a.1, a.2).cmp(&(&b.0, &b.1, b.2)));
        rows
    }

    pub(crate) fn sorted_durations(&self) -> Vec<(String, String, LatencyHistogramSnapshot)> {
        let mut rows: Vec<(String, String, LatencyHistogramSnapshot)> = self
            .durations
            .iter()
            .map(|e| {
                let (m, r) = e.key();
                (m.clone(), r.clone(), e.value().snapshot())
            })
            .collect();
        rows.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));
        rows
    }
}

impl EdgeDaemon {
    /// Build a live `EdgeHeartbeatSnapshot` for `Watcher` fleet polling (`GET /v1/edge/heartbeat`).
    pub fn heartbeat_snapshot(&self) -> EdgeHeartbeatSnapshot {
        let admission_snap = self.inner.admission.snapshot();
        let storage_stats = self.inner.storage.storage_stats();
        tracing::trace!(
            edge_id = %self.inner.config.edge_id,
            bytes_fetched_remote = storage_stats.bytes_fetched_remote,
            chunks_fetched = storage_stats.chunks_fetched,
            cache_hits = storage_stats.cache_hits,
            "sampled storage stats for heartbeat"
        );

        let mut seen = BTreeSet::new();
        let mut cached_layers = Vec::new();
        for layer in self.inner.storage.cached_layers() {
            if seen.insert(layer.clone()) {
                cached_layers.push(layer);
            }
        }
        for layer in self.inner.extra_cached_layers.read().iter() {
            if seen.insert(layer.clone()) {
                cached_layers.push(layer.clone());
            }
        }

        let now = now_epoch_ms();
        self.maybe_spawn_snapshot_cache_refresh(now);
        let cached_snapshots: Vec<String> =
            self.inner.cached_snapshots.read().iter().cloned().collect();
        let mut group_map: BTreeMap<(BackendKind, String, Option<String>), u32> = BTreeMap::new();
        let mut paused_sandboxes = 0u32;
        let mut live_paused_byte_ms = 0u128;

        for entry in self.inner.sandboxes.iter() {
            let rec = entry.value();
            let state = rec.state();
            if state.is_terminal() || state == SandboxState::Stopping {
                continue;
            }
            if state == SandboxState::Paused {
                paused_sandboxes = paused_sandboxes.saturating_add(1);
                live_paused_byte_ms =
                    live_paused_byte_ms.saturating_add(rec.live_paused_byte_ms(now));
            }
            let key = (rec.backend, rec.project_id.clone(), rec.task_id.clone());
            *group_map.entry(key).or_insert(0) += 1;
        }

        for (fncall_key, count) in self.inner.admission.fncall_group_counts() {
            *group_map.entry(fncall_key).or_insert(0) += count;
        }

        let counts_by_group = group_map
            .into_iter()
            .map(
                |((backend, project_id, task_id), count)| SandboxGroupCount {
                    backend,
                    edge_id: self.inner.config.edge_id.clone(),
                    project_id,
                    task_id,
                    count,
                },
            )
            .collect();

        let host_metrics = self.inner.host_probe.sample();
        let cpu_utilization = host_metrics.host_cpu_utilization.clamp(0.0, 1.0);

        let completed_byte_ms = *self.inner.completed_paused_byte_ms.lock();
        let total_paused_byte_ms = completed_byte_ms.saturating_add(live_paused_byte_ms);
        let paused_gib_hours_saved = (total_paused_byte_ms as f64) / BYTES_MS_PER_GIB_HOUR;
        let fncall_tel = self.inner.runtime.fncall_pool_telemetry();
        let fncall_warm_hits = fncall_tel
            .warm_hits
            .max(self.inner.total_fncall_warm_hits.load(Ordering::Relaxed));
        let fncall_invocations = fncall_tel
            .total_invocations
            .max(self.inner.total_fncall_invocations.load(Ordering::Relaxed));

        EdgeHeartbeatSnapshot {
            edge_id: self.inner.config.edge_id.clone(),
            healthy: !*self.inner.shutdown_tx.borrow(),
            endpoint: self.inner.advertised_endpoint.read().clone(),
            is_cloud: self.inner.config.is_cloud,
            supported_backends: self.inner.admission.supported_backends().to_vec(),
            hardware_tags: self.inner.admission.hardware_tags().to_vec(),
            cached_layers,
            cached_snapshots,
            cpu_utilization,
            cpu_cores_total: self.inner.config.cpu_cores_capacity,
            memory_used_mb: admission_snap.reserved_memory_mb,
            memory_total_mb: self.inner.config.memory_capacity_mb,
            active_sandboxes: admission_snap.active_sandboxes,
            max_sandboxes: self.inner.config.max_sandboxes,
            counts_by_group,
            timestamp_ms: now,
            paused_sandboxes,
            auto_pause_count: self.inner.total_auto_pause_count.load(Ordering::Acquire),
            auto_resume_count: self.inner.total_auto_resume_count.load(Ordering::Acquire),
            reclaimed_bytes_total: self.inner.total_reclaimed_bytes.load(Ordering::Acquire),
            paused_gib_hours_saved,
            fncall_warm_pool: fncall_tel.warm_pool_slots,
            fncall_warm_hits,
            fncall_invocations,
            host_resources: Some(host_metrics),
        }
    }
}
