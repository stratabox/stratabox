//! Concurrent heartbeat polling cycle and background poller task for [`WatcherService`].

use super::aggregate::{
    aggregate_fncall_telemetry, aggregate_group_counts, aggregate_pause_telemetry,
    compute_on_prem_utilization, normalize_endpoint,
};
use super::{RegisteredTarget, WatcherService};
use crate::util::CausalStamp;
use futures::stream::{self, StreamExt};
use std::sync::Arc;
use std::time::{Duration, Instant};
use stratabox_proto::models::{EdgeHeartbeatSnapshot, FleetSnapshot};
use stratabox_proto::{now_epoch_ms, routes};
use tokio::sync::watch;
use tokio::task::AbortHandle;

const MAX_HEARTBEAT_PROBE_CONCURRENCY: usize = 64;

/// Handle for [`WatcherService`]'s periodic background polling loop.
///
/// Signals cooperative shutdown via `shutdown_tx` on [`Self::stop`] and aborts the background
/// task on `Drop`.
#[derive(Debug)]
pub struct WatcherPollerHandle {
    shutdown_tx: watch::Sender<bool>,
    abort_handle: AbortHandle,
}

impl WatcherPollerHandle {
    pub fn stop(&self) {
        let _ = self.shutdown_tx.send_replace(true);
        self.abort_handle.abort();
    }
}

impl Drop for WatcherPollerHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send_replace(true);
        self.abort_handle.abort();
    }
}

impl WatcherService {
    /// Execute one fleet poll cycle across all registered edge endpoints concurrently,
    /// advancing `snapshot_seq` (`FleetSnapshot.version`) monotonically.
    pub async fn poll_once(&self) -> FleetSnapshot {
        self.poll_once_stamped().await.0
    }

    /// Execute one fleet poll cycle, returning both the `FleetSnapshot` and the `CausalStamp`
    /// captured before dispatching HTTP heartbeat probes so concurrent `commit_reservation` calls
    /// are protected from stale poll overwrites.
    pub async fn poll_once_stamped(&self) -> (FleetSnapshot, CausalStamp) {
        let _poll_guard = self.poll_mutex.lock().await;
        let poll_start_instant = Instant::now();
        let poll_started = CausalStamp::now();

        let targets: Vec<RegisteredTarget> = {
            let guard = self.state.read();
            guard.targets_by_endpoint.values().cloned().collect()
        };

        let probe_urls: Vec<String> = targets
            .iter()
            .map(|target| format!("{}{}", target.endpoint, routes::EDGE_HEARTBEAT))
            .collect();
        let results: Vec<Option<EdgeHeartbeatSnapshot>> = stream::iter(probe_urls)
            .map(|url| {
                let client = self.http_client.clone();
                async move {
                    match client.get(&url).send().await {
                        Ok(resp) if resp.status().is_success() => {
                            resp.json::<EdgeHeartbeatSnapshot>().await.ok()
                        }
                        _ => None,
                    }
                }
            })
            .buffered(MAX_HEARTBEAT_PROBE_CONCURRENCY)
            .collect()
            .await;

        let now = now_epoch_ms();

        let snapshot = {
            let mut guard = self.state.write();
            let next_seq = guard.snapshot_seq.saturating_add(1);
            let mut edges = Vec::with_capacity(targets.len());

            for (target, maybe_hb) in targets.into_iter().zip(results) {
                // Skip stale endpoints if `register_edge_sync` concurrently rebound this edge
                // onto a newer endpoint while probes were in flight.
                if !guard.targets_by_endpoint.contains_key(&target.endpoint) {
                    continue;
                }

                let was_healthy = target.last_snapshot.as_ref().map(|s| s.healthy);
                match maybe_hb {
                    Some(mut hb) => {
                        let resolved_ep = if hb.endpoint.starts_with("http://")
                            || hb.endpoint.starts_with("https://")
                        {
                            normalize_endpoint(&hb.endpoint)
                        } else {
                            target.endpoint.clone()
                        };
                        hb.endpoint = resolved_ep.clone();
                        if hb.timestamp_ms == 0 {
                            hb.timestamp_ms = now;
                        }

                        if was_healthy == Some(false) && hb.healthy {
                            tracing::info!(
                                edge_id = %hb.edge_id,
                                endpoint = %hb.endpoint,
                                is_cloud = hb.is_cloud,
                                "edge heartbeat recovered; marking healthy"
                            );
                        } else if was_healthy == Some(true) && !hb.healthy {
                            tracing::warn!(
                                edge_id = %hb.edge_id,
                                endpoint = %hb.endpoint,
                                is_cloud = hb.is_cloud,
                                "edge reported unhealthy status in heartbeat"
                            );
                        }

                        guard
                            .endpoints_by_edge_id
                            .insert(hb.edge_id.clone(), target.endpoint.clone());
                        if let Some(t) = guard.targets_by_endpoint.get_mut(&target.endpoint) {
                            t.known_edge_id = Some(hb.edge_id.clone());
                            t.is_cloud_hint = hb.is_cloud;
                            t.last_snapshot = Some(hb.clone());
                        }
                        edges.push(hb);
                    }
                    None => {
                        let fallback_id = target
                            .known_edge_id
                            .clone()
                            .unwrap_or_else(|| format!("unreachable@{}", target.endpoint));
                        let unhealthy = if let Some(mut prev) = target.last_snapshot {
                            prev.healthy = false;
                            prev.active_sandboxes = 0;
                            prev.paused_sandboxes = 0;
                            prev.counts_by_group.clear();
                            prev.timestamp_ms = now;
                            prev
                        } else {
                            EdgeHeartbeatSnapshot {
                                edge_id: fallback_id,
                                healthy: false,
                                endpoint: target.endpoint.clone(),
                                is_cloud: target.is_cloud_hint,
                                supported_backends: Vec::new(),
                                hardware_tags: Vec::new(),
                                cached_layers: Vec::new(),
                                cached_snapshots: Vec::new(),
                                cpu_utilization: 0.0,
                                cpu_cores_total: 0,
                                memory_used_mb: 0,
                                memory_total_mb: 0,
                                active_sandboxes: 0,
                                max_sandboxes: 0,
                                counts_by_group: Vec::new(),
                                timestamp_ms: now,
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
                        };
                        if was_healthy != Some(false) {
                            tracing::warn!(
                                edge_id = %unhealthy.edge_id,
                                endpoint = %target.endpoint,
                                "edge heartbeat probe failed; marking unhealthy"
                            );
                        }
                        if let Some(t) = guard.targets_by_endpoint.get_mut(&target.endpoint) {
                            t.last_snapshot = Some(unhealthy.clone());
                        }
                        edges.push(unhealthy);
                    }
                }
            }

            let healthy_edges = edges.iter().filter(|e| e.healthy).count();
            let on_prem_utilization = compute_on_prem_utilization(&edges);
            let aggregated_counts = aggregate_group_counts(&edges);
            let (
                total_paused_sandboxes,
                total_auto_pause_count,
                total_auto_resume_count,
                total_reclaimed_bytes,
                total_paused_gib_hours_saved,
            ) = aggregate_pause_telemetry(&edges);
            let (total_fncall_warm_hits, total_fncall_invocations) =
                aggregate_fncall_telemetry(&edges);
            let snapshot = FleetSnapshot {
                version: next_seq,
                timestamp_ms: now,
                edges,
                on_prem_utilization,
                total_paused_sandboxes,
                total_auto_pause_count,
                total_auto_resume_count,
                total_reclaimed_bytes,
                total_paused_gib_hours_saved,
                total_fncall_warm_hits,
                total_fncall_invocations,
            };

            guard.snapshot_seq = next_seq;
            guard.aggregated_counts = aggregated_counts;
            guard.latest_snapshot = snapshot.clone();
            tracing::debug!(
                fleet_version = next_seq,
                total_edges = snapshot.edges.len(),
                healthy_edges,
                on_prem_utilization = snapshot.on_prem_utilization,
                duration_ms = poll_start_instant.elapsed().as_millis() as u64,
                "watcher fleet poll cycle completed"
            );
            snapshot
        };

        if !snapshot.edges.is_empty() {
            let maybe_iam = self.iam_reconciler.read().clone();
            if let Some(iam) = maybe_iam {
                let _ = iam.reconcile_fleet(&snapshot, Some(poll_started)).await;
            }
        }

        (snapshot, poll_started)
    }

    /// Spawn background periodic polling loop using `poll_interval` from `WatcherConfig`.
    pub fn spawn_poller(self: &Arc<Self>) -> WatcherPollerHandle {
        self.spawn_poller_with_interval(self.config.poll_interval)
    }

    /// Spawn background periodic polling loop with explicit `interval`.
    pub fn spawn_poller_with_interval(self: &Arc<Self>, interval: Duration) -> WatcherPollerHandle {
        let svc = Arc::clone(self);
        let period = interval.max(Duration::from_millis(5));
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let join = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(period);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = ticker.tick() => {}
                    res = shutdown_rx.changed() => {
                        if res.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                }
                if *shutdown_rx.borrow() {
                    break;
                }
                let _ = svc.poll_once().await;
            }
        });
        WatcherPollerHandle {
            shutdown_tx,
            abort_handle: join.abort_handle(),
        }
    }
}
