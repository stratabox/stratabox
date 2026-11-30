//! Host resource gauges, HTTP route latency histograms, hot-upgrade recovery counters, and
//! L7 Time-Machine counters for Prometheus Exposition Format 0.0.4.

use super::prometheus::MIB;
use crate::service::EdgeDaemon;
use std::sync::atomic::Ordering;
use stratabox_proto::metrics::PrometheusBuilder;

impl EdgeDaemon {
    pub(super) fn append_host_http_recovery_and_l7_metrics(
        &self,
        b: &mut PrometheusBuilder,
        edge_id: &str,
    ) {
        let edge_label = [("edge_id", edge_id)];
        let host = self.inner.host_probe.sample();

        b.help(
            "stratabox_edge_host_cpu_utilization",
            "Real host CPU utilization ratio in [0.0, 1.0] sampled from /proc/stat.",
        )
        .metric_type("stratabox_edge_host_cpu_utilization", "gauge")
        .gauge(
            "stratabox_edge_host_cpu_utilization",
            &edge_label,
            host.host_cpu_utilization.clamp(0.0, 1.0),
        );

        b.help(
            "stratabox_edge_host_mem_available_bytes",
            "Real host MemAvailable in bytes sampled from /proc/meminfo.",
        )
        .metric_type("stratabox_edge_host_mem_available_bytes", "gauge")
        .gauge_u64(
            "stratabox_edge_host_mem_available_bytes",
            &edge_label,
            host.mem_available_mb.saturating_mul(MIB),
        );

        b.help(
            "stratabox_edge_host_mem_total_bytes",
            "Real host MemTotal in bytes sampled from /proc/meminfo.",
        )
        .metric_type("stratabox_edge_host_mem_total_bytes", "gauge")
        .gauge_u64(
            "stratabox_edge_host_mem_total_bytes",
            &edge_label,
            host.mem_total_mb.saturating_mul(MIB),
        );

        b.help(
            "stratabox_edge_host_swap_free_bytes",
            "Real host SwapFree in bytes sampled from /proc/meminfo.",
        )
        .metric_type("stratabox_edge_host_swap_free_bytes", "gauge")
        .gauge_u64(
            "stratabox_edge_host_swap_free_bytes",
            &edge_label,
            host.swap_free_mb.saturating_mul(MIB),
        );

        b.help(
            "stratabox_edge_host_swap_total_bytes",
            "Real host SwapTotal in bytes sampled from /proc/meminfo.",
        )
        .metric_type("stratabox_edge_host_swap_total_bytes", "gauge")
        .gauge_u64(
            "stratabox_edge_host_swap_total_bytes",
            &edge_label,
            host.swap_total_mb.saturating_mul(MIB),
        );

        b.help(
            "stratabox_edge_host_disk_available_bytes",
            "Available disk space in bytes on the edge runtime volume.",
        )
        .metric_type("stratabox_edge_host_disk_available_bytes", "gauge")
        .gauge_u64(
            "stratabox_edge_host_disk_available_bytes",
            &edge_label,
            host.disk_available_mb.saturating_mul(MIB),
        );

        b.help(
            "stratabox_edge_host_disk_total_bytes",
            "Total disk capacity in bytes on the edge runtime volume.",
        )
        .metric_type("stratabox_edge_host_disk_total_bytes", "gauge")
        .gauge_u64(
            "stratabox_edge_host_disk_total_bytes",
            &edge_label,
            host.disk_total_mb.saturating_mul(MIB),
        );

        b.help(
            "stratabox_edge_host_inode_free_ratio",
            "Free inode ratio in [0.0, 1.0] on the edge runtime volume.",
        )
        .metric_type("stratabox_edge_host_inode_free_ratio", "gauge")
        .gauge(
            "stratabox_edge_host_inode_free_ratio",
            &edge_label,
            (host.inode_free_pct / 100.0).clamp(0.0, 100.0),
        );

        let req_rows = self.inner.http_metrics.sorted_requests();
        b.help(
            "stratabox_edge_http_requests_total",
            "Cumulative HTTP requests handled by this edge daemon grouped by method, route template, and status.",
        )
        .metric_type("stratabox_edge_http_requests_total", "counter");
        for (method, route, status, count) in &req_rows {
            let status_str = status.to_string();
            b.counter(
                "stratabox_edge_http_requests_total",
                &[
                    ("edge_id", edge_id),
                    ("method", method.as_str()),
                    ("route", route.as_str()),
                    ("status", status_str.as_str()),
                ],
                *count,
            );
        }

        let dur_rows = self.inner.http_metrics.sorted_durations();
        b.help(
            "stratabox_edge_http_request_duration_seconds",
            "HTTP request latency distribution in seconds on this edge daemon.",
        )
        .metric_type("stratabox_edge_http_request_duration_seconds", "histogram");
        for (method, route, snap) in &dur_rows {
            b.histogram_snapshot(
                "stratabox_edge_http_request_duration_seconds",
                &[
                    ("edge_id", edge_id),
                    ("method", method.as_str()),
                    ("route", route.as_str()),
                ],
                snap,
            );
        }

        b.help(
            "stratabox_edge_recovered_sandboxes_total",
            "Cumulative live sandboxes re-attached from state.json during EdgeDaemon startup recovery.",
        )
        .metric_type("stratabox_edge_recovered_sandboxes_total", "counter")
        .counter(
            "stratabox_edge_recovered_sandboxes_total",
            &edge_label,
            self.inner
                .total_recovered_sandboxes
                .load(Ordering::Relaxed),
        );

        b.help(
            "stratabox_edge_cleaned_orphans_total",
            "Cumulative dead or corrupt orphan sandboxes cleaned up during EdgeDaemon startup recovery.",
        )
        .metric_type("stratabox_edge_cleaned_orphans_total", "counter")
        .counter(
            "stratabox_edge_cleaned_orphans_total",
            &edge_label,
            self.inner.total_cleaned_orphans.load(Ordering::Relaxed),
        );

        let l7_snap = self.inner.time_machine.metrics_snapshot();
        b.help(
            "stratabox_edge_l7_filtered_packages_total",
            "Cumulative count of post-cutoff PyPI and npm package releases stripped by the L7 Time-Machine gateway.",
        )
        .metric_type("stratabox_edge_l7_filtered_packages_total", "counter")
        .counter(
            "stratabox_edge_l7_filtered_packages_total",
            &edge_label,
            l7_snap.filtered_packages_total,
        );

        b.help(
            "stratabox_edge_l7_blocked_repo_requests_total",
            "Cumulative count of Git/forge HTTP and CONNECT requests rejected by L7 blocked_repos policy.",
        )
        .metric_type("stratabox_edge_l7_blocked_repo_requests_total", "counter")
        .counter(
            "stratabox_edge_l7_blocked_repo_requests_total",
            &edge_label,
            l7_snap.blocked_repo_requests_total,
        );

        b.help(
            "stratabox_edge_l7_active_sessions",
            "Current number of active per-sandbox capability tokens registered in the L7 Time-Machine gateway.",
        )
        .metric_type("stratabox_edge_l7_active_sessions", "gauge")
        .gauge_u64(
            "stratabox_edge_l7_active_sessions",
            &edge_label,
            l7_snap.active_sessions,
        );
    }
}
