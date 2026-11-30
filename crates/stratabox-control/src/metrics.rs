//! Prometheus Exposition Format 0.0.4 metrics registry for `stratabox-control`.
//!
//! Tracks low-cardinality Control Plane telemetry using lock-free atomics and `DashMap` counters:
//! - HTTP ingress counters and latency histograms keyed by Axum `MatchedPath` template
//!   (never raw paths containing `sandbox_id`)
//! - Placement retry, failure (`reason`), and cloud-burst selection counters
//! - Real-time `Watcher` fleet gauges (`healthy`/`is_cloud`, on-prem utilization, active/paused
//!   sandboxes, reclaimed bytes, fleet snapshot version)
//! - IAM authentication/authorization failure (`reason`) and quota-exceeded counters

use dashmap::DashMap;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use stratabox_proto::metrics::{LatencyHistogram, PrometheusBuilder};
use stratabox_proto::models::FleetSnapshot;

/// Point-in-time snapshot of [`IamMetrics`] counters exported to `ApiServer` `/metrics`.
#[derive(Debug, Clone, Default)]
pub struct IamMetricsSnapshot {
    pub auth_failures: BTreeMap<String, u64>,
    pub quota_exceeded: u64,
}

/// Lock-free atomic metrics owned by [`crate::IamService`].
#[derive(Debug, Default)]
pub struct IamMetrics {
    auth_failures: DashMap<String, AtomicU64>,
    quota_exceeded: AtomicU64,
}

impl IamMetrics {
    pub fn record_auth_failure(&self, reason: &str) {
        if let Some(counter) = self.auth_failures.get(reason) {
            counter.fetch_add(1, Ordering::Relaxed);
            return;
        }
        self.auth_failures
            .entry(reason.to_string())
            .or_insert_with(|| AtomicU64::new(0))
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_quota_exceeded(&self) {
        self.quota_exceeded.fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> IamMetricsSnapshot {
        let mut auth_failures = BTreeMap::new();
        for entry in self.auth_failures.iter() {
            auth_failures.insert(entry.key().clone(), entry.value().load(Ordering::Relaxed));
        }
        IamMetricsSnapshot {
            auth_failures,
            quota_exceeded: self.quota_exceeded.load(Ordering::Relaxed),
        }
    }
}

/// Point-in-time snapshot of [`PlacementMetrics`] counters exported to `ApiServer` `/metrics`.
#[derive(Debug, Clone, Default)]
pub struct PlacementMetricsSnapshot {
    pub failures: BTreeMap<String, u64>,
    pub cloud_burst_selections: u64,
}

/// Lock-free atomic metrics owned by [`crate::PlacementEngine`].
#[derive(Debug, Default)]
pub struct PlacementMetrics {
    failures: DashMap<String, AtomicU64>,
    cloud_burst_selections: AtomicU64,
}

impl PlacementMetrics {
    pub fn record_failure(&self, reason: &str) {
        if let Some(counter) = self.failures.get(reason) {
            counter.fetch_add(1, Ordering::Relaxed);
            return;
        }
        self.failures
            .entry(reason.to_string())
            .or_insert_with(|| AtomicU64::new(0))
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_cloud_burst_selection(&self) {
        self.cloud_burst_selections.fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> PlacementMetricsSnapshot {
        let mut failures = BTreeMap::new();
        for entry in self.failures.iter() {
            failures.insert(entry.key().clone(), entry.value().load(Ordering::Relaxed));
        }
        PlacementMetricsSnapshot {
            failures,
            cloud_burst_selections: self.cloud_burst_selections.load(Ordering::Relaxed),
        }
    }
}

/// Lock-free atomic metrics owned by [`crate::ApiServer`].
#[derive(Debug, Default)]
pub struct ControlMetrics {
    /// `(method, matched_route, status_code) -> count`.
    http_requests: DashMap<(String, String, u16), AtomicU64>,
    /// `(method, matched_route) -> LatencyHistogram`.
    http_durations: DashMap<(String, String), LatencyHistogram>,
    placement_retries: AtomicU64,
    placement_failures: DashMap<String, AtomicU64>,
    cloud_burst_selections: AtomicU64,
    iam_auth_failures: DashMap<String, AtomicU64>,
    iam_quota_exceeded: AtomicU64,
}

impl ControlMetrics {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a completed HTTP request with its `method`, low-cardinality `MatchedPath` template
    /// `route` (or `"unmatched"`), HTTP `status` code, and elapsed duration.
    pub fn record_http_request(&self, method: &str, route: &str, status: u16, elapsed: Duration) {
        let req_key = (method.to_string(), route.to_string(), status);
        if let Some(counter) = self.http_requests.get(&req_key) {
            counter.fetch_add(1, Ordering::Relaxed);
        } else {
            self.http_requests
                .entry(req_key)
                .or_insert_with(|| AtomicU64::new(0))
                .fetch_add(1, Ordering::Relaxed);
        }

        let hist_key = (method.to_string(), route.to_string());
        if let Some(hist) = self.http_durations.get(&hist_key) {
            hist.observe_duration(elapsed);
        } else {
            self.http_durations
                .entry(hist_key)
                .or_insert_with(LatencyHistogram::default_http)
                .observe_duration(elapsed);
        }
    }

    pub fn record_placement_retry(&self) {
        self.placement_retries.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_placement_failure(&self, reason: &str) {
        if let Some(counter) = self.placement_failures.get(reason) {
            counter.fetch_add(1, Ordering::Relaxed);
            return;
        }
        self.placement_failures
            .entry(reason.to_string())
            .or_insert_with(|| AtomicU64::new(0))
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_cloud_burst_selection(&self) {
        self.cloud_burst_selections.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_iam_auth_failure(&self, reason: &str) {
        if let Some(counter) = self.iam_auth_failures.get(reason) {
            counter.fetch_add(1, Ordering::Relaxed);
            return;
        }
        self.iam_auth_failures
            .entry(reason.to_string())
            .or_insert_with(|| AtomicU64::new(0))
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_iam_quota_exceeded(&self) {
        self.iam_quota_exceeded.fetch_add(1, Ordering::Relaxed);
    }

    /// Render all Control Plane metrics in standard Prometheus Exposition Format 0.0.4.
    pub fn render_prometheus(
        &self,
        fleet: Option<&FleetSnapshot>,
        iam_snap: Option<&IamMetricsSnapshot>,
        placement_snap: Option<&PlacementMetricsSnapshot>,
    ) -> String {
        let mut b = PrometheusBuilder::new();

        // 1. HTTP Request Counter (`method`, `route`, `status`)
        b.help(
            "stratabox_control_http_requests_total",
            "Total HTTP requests handled by the StrataBox Control Plane ApiServer.",
        )
        .metric_type("stratabox_control_http_requests_total", "counter");

        let mut req_rows: BTreeMap<(String, String, u16), u64> = BTreeMap::new();
        for entry in self.http_requests.iter() {
            req_rows.insert(entry.key().clone(), entry.value().load(Ordering::Relaxed));
        }
        for ((method, route, status), count) in &req_rows {
            let status_str = status.to_string();
            b.counter(
                "stratabox_control_http_requests_total",
                &[("method", method), ("route", route), ("status", &status_str)],
                *count,
            );
        }

        // 2. HTTP Request Duration Histogram (`method`, `route`)
        b.help(
            "stratabox_control_http_request_duration_seconds",
            "HTTP request latency histogram on the StrataBox Control Plane ApiServer in seconds.",
        )
        .metric_type(
            "stratabox_control_http_request_duration_seconds",
            "histogram",
        );

        let mut dur_rows: BTreeMap<(String, String), stratabox_proto::metrics::LatencyHistogramSnapshot> =
            BTreeMap::new();
        for entry in self.http_durations.iter() {
            dur_rows.insert(entry.key().clone(), entry.value().snapshot());
        }
        for ((method, route), snap) in &dur_rows {
            b.histogram_snapshot(
                "stratabox_control_http_request_duration_seconds",
                &[("method", method), ("route", route)],
                snap,
            );
        }

        // 3. Placement & Cloud-Burst Metrics
        let placement_retries = self.placement_retries.load(Ordering::Relaxed);
        b.help(
            "stratabox_control_placement_retries_total",
            "Total placement retry attempts triggered by 503 RESOURCE_EXHAUSTED responses from Edge nodes.",
        )
        .metric_type("stratabox_control_placement_retries_total", "counter")
        .counter(
            "stratabox_control_placement_retries_total",
            &[],
            placement_retries,
        );

        let mut placement_failures: BTreeMap<String, u64> = BTreeMap::new();
        for entry in self.placement_failures.iter() {
            *placement_failures.entry(entry.key().clone()).or_insert(0) +=
                entry.value().load(Ordering::Relaxed);
        }
        if let Some(ps) = placement_snap {
            for (reason, count) in &ps.failures {
                *placement_failures.entry(reason.clone()).or_insert(0) += *count;
            }
        }
        b.help(
            "stratabox_control_placement_failures_total",
            "Total sandbox or FnCall placement failures partitioned by failure reason.",
        )
        .metric_type("stratabox_control_placement_failures_total", "counter");
        for (reason, count) in &placement_failures {
            b.counter(
                "stratabox_control_placement_failures_total",
                &[("reason", reason)],
                *count,
            );
        }

        let cloud_burst = self
            .cloud_burst_selections
            .load(Ordering::Relaxed)
            .saturating_add(
                placement_snap
                    .map(|ps| ps.cloud_burst_selections)
                    .unwrap_or(0),
            );
        b.help(
            "stratabox_control_cloud_burst_selections_total",
            "Total placements routed to elastic cloud-burst Edge nodes.",
        )
        .metric_type("stratabox_control_cloud_burst_selections_total", "counter")
        .counter(
            "stratabox_control_cloud_burst_selections_total",
            &[],
            cloud_burst,
        );

        // 4. Real-Time Fleet / Watcher Gauges & Counters
        let mut edge_counts = [[0u64; 2]; 2]; // [healthy as usize][is_cloud as usize]
        let mut active_sandboxes: u64 = 0;
        let mut paused_sandboxes: u64 = 0;
        let mut reclaimed_bytes_total: u64 = 0;
        let mut on_prem_utilization: f64 = 0.0;
        let mut fleet_version: u64 = 0;

        if let Some(snap) = fleet {
            fleet_version = snap.version;
            on_prem_utilization = snap.on_prem_utilization;
            reclaimed_bytes_total = snap.total_reclaimed_bytes;
            let mut sum_paused: u64 = 0;
            for edge in &snap.edges {
                edge_counts[usize::from(edge.healthy)][usize::from(edge.is_cloud)] += 1;
                active_sandboxes = active_sandboxes.saturating_add(u64::from(edge.active_sandboxes));
                sum_paused = sum_paused.saturating_add(u64::from(edge.paused_sandboxes));
            }
            paused_sandboxes = sum_paused.max(u64::from(snap.total_paused_sandboxes));
        }

        b.help(
            "stratabox_control_fleet_edges",
            "Current number of registered Edge nodes partitioned by health and cloud pool status.",
        )
        .metric_type("stratabox_control_fleet_edges", "gauge");
        for (healthy_idx, healthy_str) in [(0, "false"), (1, "true")] {
            for (cloud_idx, cloud_str) in [(0, "false"), (1, "true")] {
                b.gauge_u64(
                    "stratabox_control_fleet_edges",
                    &[("healthy", healthy_str), ("is_cloud", cloud_str)],
                    edge_counts[healthy_idx][cloud_idx],
                );
            }
        }

        b.help(
            "stratabox_control_fleet_on_prem_utilization",
            "Aggregate on-premise Edge cluster utilization ratio in [0.0, 1.0+].",
        )
        .metric_type("stratabox_control_fleet_on_prem_utilization", "gauge")
        .gauge(
            "stratabox_control_fleet_on_prem_utilization",
            &[],
            on_prem_utilization,
        );

        b.help(
            "stratabox_control_fleet_active_sandboxes",
            "Current number of active sandboxes across the Edge fleet.",
        )
        .metric_type("stratabox_control_fleet_active_sandboxes", "gauge")
        .gauge_u64(
            "stratabox_control_fleet_active_sandboxes",
            &[],
            active_sandboxes,
        );

        b.help(
            "stratabox_control_fleet_paused_sandboxes",
            "Current number of paused sandboxes across the Edge fleet.",
        )
        .metric_type("stratabox_control_fleet_paused_sandboxes", "gauge")
        .gauge_u64(
            "stratabox_control_fleet_paused_sandboxes",
            &[],
            paused_sandboxes,
        );

        b.help(
            "stratabox_control_fleet_reclaimed_bytes_total",
            "Cumulative memory bytes reclaimed by sandbox pause/auto-pause across the fleet.",
        )
        .metric_type("stratabox_control_fleet_reclaimed_bytes_total", "counter")
        .counter(
            "stratabox_control_fleet_reclaimed_bytes_total",
            &[],
            reclaimed_bytes_total,
        );

        b.help(
            "stratabox_control_watcher_fleet_version",
            "Monotonic Watcher FleetSnapshot sequence number.",
        )
        .metric_type("stratabox_control_watcher_fleet_version", "gauge")
        .gauge_u64(
            "stratabox_control_watcher_fleet_version",
            &[],
            fleet_version,
        );

        // 5. IAM Authentication Failure & Quota Exceeded Metrics
        let mut iam_auth_failures: BTreeMap<String, u64> = BTreeMap::new();
        for entry in self.iam_auth_failures.iter() {
            *iam_auth_failures.entry(entry.key().clone()).or_insert(0) +=
                entry.value().load(Ordering::Relaxed);
        }
        if let Some(is) = iam_snap {
            for (reason, count) in &is.auth_failures {
                *iam_auth_failures.entry(reason.clone()).or_insert(0) += *count;
            }
        }
        b.help(
            "stratabox_control_iam_auth_failures_total",
            "Total IAM authentication and authorization failures partitioned by reason.",
        )
        .metric_type("stratabox_control_iam_auth_failures_total", "counter");
        for (reason, count) in &iam_auth_failures {
            b.counter(
                "stratabox_control_iam_auth_failures_total",
                &[("reason", reason)],
                *count,
            );
        }

        let quota_exceeded = self
            .iam_quota_exceeded
            .load(Ordering::Relaxed)
            .saturating_add(iam_snap.map(|is| is.quota_exceeded).unwrap_or(0));
        b.help(
            "stratabox_control_iam_quota_exceeded_total",
            "Total IAM requests rejected with 429 QUOTA_EXCEEDED.",
        )
        .metric_type("stratabox_control_iam_quota_exceeded_total", "counter")
        .counter(
            "stratabox_control_iam_quota_exceeded_total",
            &[],
            quota_exceeded,
        );

        b.finish()
    }
}
