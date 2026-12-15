//! Prometheus Exposition Format 0.0.4 renderer (`GET /metrics`) for sandbox lifecycle,
//! admission, auto-pause/resume, snapshot I/O, FnCall, and storage counters.

use super::BYTES_MS_PER_GIB_HOUR;
use crate::service::EdgeDaemon;
use std::sync::atomic::Ordering;
use stratabox_proto::metrics::PrometheusBuilder;
use stratabox_proto::{now_epoch_ms, SandboxState};

pub(super) const MIB: u64 = 1024 * 1024;

impl EdgeDaemon {
    /// Render Edge metrics in Prometheus Exposition Format 0.0.4 (`GET /metrics`).
    pub fn render_prometheus_metrics(&self) -> String {
        let edge_id = self.inner.config.edge_id.as_str();
        let edge_label = [("edge_id", edge_id)];
        let admission_snap = self.inner.admission.snapshot();
        let rejections = self.inner.admission.rejection_snapshot();
        let storage_stats = self.inner.storage.storage_stats();

        let now = now_epoch_ms();
        let mut creating_count = 0u64;
        let mut running_count = 0u64;
        let mut paused_count = 0u64;
        let mut stopping_count = 0u64;
        let mut stopped_count = 0u64;
        let mut failed_count = 0u64;
        let mut live_paused_byte_ms = 0u128;

        for entry in self.inner.sandboxes.iter() {
            let rec = entry.value();
            match rec.state() {
                SandboxState::Creating => creating_count += 1,
                SandboxState::Running => running_count += 1,
                SandboxState::Paused => {
                    paused_count += 1;
                    live_paused_byte_ms =
                        live_paused_byte_ms.saturating_add(rec.live_paused_byte_ms(now));
                }
                SandboxState::Stopping => stopping_count += 1,
                SandboxState::Stopped => stopped_count += 1,
                SandboxState::Failed => failed_count += 1,
            }
        }

        let completed_byte_ms = *self.inner.completed_paused_byte_ms.lock();
        let paused_gib_hours_saved =
            (completed_byte_ms.saturating_add(live_paused_byte_ms) as f64) / BYTES_MS_PER_GIB_HOUR;
        let fncall_tel = self.inner.runtime.fncall_pool_telemetry();
        let fncall_warm_hits = fncall_tel
            .warm_hits
            .max(self.inner.total_fncall_warm_hits.load(Ordering::Relaxed));
        let fncall_invocations = fncall_tel
            .total_invocations
            .max(self.inner.total_fncall_invocations.load(Ordering::Relaxed));

        let mut b = PrometheusBuilder::new();

        b.help(
            "stratabox_edge_sandboxes_state",
            "Current number of sandbox records on this edge node grouped by lifecycle state.",
        )
        .metric_type("stratabox_edge_sandboxes_state", "gauge")
        .gauge_u64(
            "stratabox_edge_sandboxes_state",
            &[("edge_id", edge_id), ("state", "creating")],
            creating_count,
        )
        .gauge_u64(
            "stratabox_edge_sandboxes_state",
            &[("edge_id", edge_id), ("state", "running")],
            running_count,
        )
        .gauge_u64(
            "stratabox_edge_sandboxes_state",
            &[("edge_id", edge_id), ("state", "paused")],
            paused_count,
        )
        .gauge_u64(
            "stratabox_edge_sandboxes_state",
            &[("edge_id", edge_id), ("state", "stopping")],
            stopping_count,
        )
        .gauge_u64(
            "stratabox_edge_sandboxes_state",
            &[("edge_id", edge_id), ("state", "stopped")],
            stopped_count,
        )
        .gauge_u64(
            "stratabox_edge_sandboxes_state",
            &[("edge_id", edge_id), ("state", "failed")],
            failed_count,
        );

        b.help(
            "stratabox_edge_active_sandboxes",
            "Current number of admitted active sandboxes and in-flight FnCall slots.",
        )
        .metric_type("stratabox_edge_active_sandboxes", "gauge")
        .gauge_u64(
            "stratabox_edge_active_sandboxes",
            &edge_label,
            u64::from(admission_snap.active_sandboxes),
        );

        b.help(
            "stratabox_edge_max_sandboxes",
            "Configured hard slot capacity ceiling on this edge node.",
        )
        .metric_type("stratabox_edge_max_sandboxes", "gauge")
        .gauge_u64(
            "stratabox_edge_max_sandboxes",
            &edge_label,
            u64::from(self.inner.config.max_sandboxes),
        );

        b.help(
            "stratabox_edge_reserved_memory_bytes",
            "Logical sandbox memory currently reserved by AdmissionController in bytes.",
        )
        .metric_type("stratabox_edge_reserved_memory_bytes", "gauge")
        .gauge_u64(
            "stratabox_edge_reserved_memory_bytes",
            &edge_label,
            admission_snap.reserved_memory_mb.saturating_mul(MIB),
        );

        b.help(
            "stratabox_edge_memory_capacity_bytes",
            "Configured logical sandbox memory admission budget in bytes.",
        )
        .metric_type("stratabox_edge_memory_capacity_bytes", "gauge")
        .gauge_u64(
            "stratabox_edge_memory_capacity_bytes",
            &edge_label,
            self.inner.config.memory_capacity_mb.saturating_mul(MIB),
        );

        b.help(
            "stratabox_edge_admission_rejections_total",
            "Cumulative node-local admission rejections grouped by reason.",
        )
        .metric_type("stratabox_edge_admission_rejections_total", "counter");
        for (reason, count) in [
            ("slot", rejections.slot),
            ("mem", rejections.mem),
            ("host_mem", rejections.host_mem),
            ("host_swap", rejections.host_swap),
            ("host_disk", rejections.host_disk),
            ("host_inode", rejections.host_inode),
            ("host_cpu", rejections.host_cpu),
            ("unsupported_backend", rejections.unsupported_backend),
            ("missing_hardware_tag", rejections.missing_hardware_tag),
        ] {
            b.counter(
                "stratabox_edge_admission_rejections_total",
                &[("edge_id", edge_id), ("reason", reason)],
                count,
            );
        }

        b.help(
            "stratabox_edge_auto_pause_total",
            "Cumulative count of idle sandboxes automatically paused.",
        )
        .metric_type("stratabox_edge_auto_pause_total", "counter")
        .counter(
            "stratabox_edge_auto_pause_total",
            &edge_label,
            self.inner.total_auto_pause_count.load(Ordering::Acquire),
        );

        b.help(
            "stratabox_edge_auto_resume_total",
            "Cumulative count of paused sandboxes transparently auto-resumed.",
        )
        .metric_type("stratabox_edge_auto_resume_total", "counter")
        .counter(
            "stratabox_edge_auto_resume_total",
            &edge_label,
            self.inner.total_auto_resume_count.load(Ordering::Acquire),
        );

        b.help(
            "stratabox_edge_reclaimed_bytes_total",
            "Cumulative physical memory bytes reclaimed by sandbox pause operations.",
        )
        .metric_type("stratabox_edge_reclaimed_bytes_total", "counter")
        .counter(
            "stratabox_edge_reclaimed_bytes_total",
            &edge_label,
            self.inner.total_reclaimed_bytes.load(Ordering::Acquire),
        );

        b.help(
            "stratabox_edge_paused_gib_hours_saved",
            "Cumulative memory GiB-hours saved while sandboxes remained paused.",
        )
        .metric_type("stratabox_edge_paused_gib_hours_saved", "counter")
        .counter_f64(
            "stratabox_edge_paused_gib_hours_saved",
            &edge_label,
            paused_gib_hours_saved,
        );

        b.help(
            "stratabox_edge_terminal_records_evicted_total",
            "Cumulative count of Stopped/Failed sandbox records evicted from memory.",
        )
        .metric_type("stratabox_edge_terminal_records_evicted_total", "counter")
        .counter(
            "stratabox_edge_terminal_records_evicted_total",
            &edge_label,
            self.inner
                .total_terminal_records_evicted
                .load(Ordering::Relaxed),
        );

        b.help(
            "stratabox_edge_snapshot_io_in_flight",
            "Current number of active heavy snapshot/pause disk I/O operations holding a semaphore permit.",
        )
        .metric_type("stratabox_edge_snapshot_io_in_flight", "gauge")
        .gauge_u64(
            "stratabox_edge_snapshot_io_in_flight",
            &edge_label,
            self.inner.snapshot_io_in_flight.load(Ordering::Acquire),
        );

        b.help(
            "stratabox_edge_snapshot_io_max_concurrency",
            "Configured maximum concurrent snapshot/pause heavy disk I/O permits on this edge.",
        )
        .metric_type("stratabox_edge_snapshot_io_max_concurrency", "gauge")
        .gauge_u64(
            "stratabox_edge_snapshot_io_max_concurrency",
            &edge_label,
            self.inner.config.max_concurrent_snapshots.max(1) as u64,
        );

        b.help(
            "stratabox_edge_snapshot_io_waiting",
            "Current number of callers queued waiting for a snapshot heavy-I/O semaphore permit.",
        )
        .metric_type("stratabox_edge_snapshot_io_waiting", "gauge")
        .gauge_u64(
            "stratabox_edge_snapshot_io_waiting",
            &edge_label,
            self.inner.snapshot_io_waiting.load(Ordering::Acquire),
        );

        b.help(
            "stratabox_edge_snapshot_io_acquired_total",
            "Cumulative count of snapshot heavy-I/O semaphore permits acquired.",
        )
        .metric_type("stratabox_edge_snapshot_io_acquired_total", "counter")
        .counter(
            "stratabox_edge_snapshot_io_acquired_total",
            &edge_label,
            self.inner
                .snapshot_io_acquired_total
                .load(Ordering::Relaxed),
        );

        b.help(
            "stratabox_edge_snapshot_io_timeouts_total",
            "Cumulative count of snapshot heavy-I/O semaphore permit wait timeouts.",
        )
        .metric_type("stratabox_edge_snapshot_io_timeouts_total", "counter")
        .counter(
            "stratabox_edge_snapshot_io_timeouts_total",
            &edge_label,
            self.inner
                .snapshot_io_timeouts_total
                .load(Ordering::Relaxed),
        );

        b.help(
            "stratabox_edge_fncall_warm_pool",
            "Current number of warm FnCall worker slots on this edge node.",
        )
        .metric_type("stratabox_edge_fncall_warm_pool", "gauge")
        .gauge_u64(
            "stratabox_edge_fncall_warm_pool",
            &edge_label,
            fncall_tel.warm_pool_slots,
        );

        b.help(
            "stratabox_edge_fncall_warm_hits_total",
            "Cumulative FnCall invocations served by a warm worker.",
        )
        .metric_type("stratabox_edge_fncall_warm_hits_total", "counter")
        .counter(
            "stratabox_edge_fncall_warm_hits_total",
            &edge_label,
            fncall_warm_hits,
        );

        b.help(
            "stratabox_edge_fncall_invocations_total",
            "Cumulative FnCall invocations processed by this edge node.",
        )
        .metric_type("stratabox_edge_fncall_invocations_total", "counter")
        .counter(
            "stratabox_edge_fncall_invocations_total",
            &edge_label,
            fncall_invocations,
        );

        b.help(
            "stratabox_storage_l2_cache_hits_total",
            "Cumulative 256 KiB L2 chunk cache hits.",
        )
        .metric_type("stratabox_storage_l2_cache_hits_total", "counter")
        .counter(
            "stratabox_storage_l2_cache_hits_total",
            &edge_label,
            storage_stats.cache_hits,
        );

        b.help(
            "stratabox_storage_chunks_fetched_remote_total",
            "Cumulative 256 KiB chunks fetched from remote shared storage.",
        )
        .metric_type("stratabox_storage_chunks_fetched_remote_total", "counter")
        .counter(
            "stratabox_storage_chunks_fetched_remote_total",
            &edge_label,
            storage_stats.chunks_fetched,
        );

        b.help(
            "stratabox_storage_bytes_fetched_remote_total",
            "Cumulative bytes fetched from remote shared storage.",
        )
        .metric_type("stratabox_storage_bytes_fetched_remote_total", "counter")
        .counter(
            "stratabox_storage_bytes_fetched_remote_total",
            &edge_label,
            storage_stats.bytes_fetched_remote,
        );

        b.help(
            "stratabox_storage_bytes_written_local_total",
            "Cumulative bytes written to local edge storage.",
        )
        .metric_type("stratabox_storage_bytes_written_local_total", "counter")
        .counter(
            "stratabox_storage_bytes_written_local_total",
            &edge_label,
            storage_stats.bytes_written_local,
        );

        self.append_host_http_recovery_and_l7_metrics(&mut b, edge_id);
        self.append_uffd_and_block_metrics(&mut b, edge_id);

        b.finish()
    }
}
