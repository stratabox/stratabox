//! Prometheus Exposition Format 0.0.4 renderers for `userfaultfd` demand-paging (`UffdTelemetry`)
//! and virtual block / OverlayBD storage (`BlockIoTelemetry`) metric families.

use crate::service::EdgeDaemon;
use stratabox_proto::metrics::PrometheusBuilder;

impl EdgeDaemon {
    pub(super) fn append_uffd_and_block_metrics(&self, b: &mut PrometheusBuilder, edge_id: &str) {
        let edge_label = [("edge_id", edge_id)];
        let uffd = self.inner.runtime.uffd_telemetry();
        let block = self.inner.storage.block_io_telemetry();

        b.help(
            "stratabox_uffd_active_sessions",
            "Current number of active userfaultfd demand-paging sessions on this edge node.",
        )
        .metric_type("stratabox_uffd_active_sessions", "gauge")
        .gauge_u64(
            "stratabox_uffd_active_sessions",
            &edge_label,
            uffd.active_sessions,
        );

        b.help(
            "stratabox_uffd_faults_served_total",
            "Cumulative guest memory page faults served via userfaultfd.",
        )
        .metric_type("stratabox_uffd_faults_served_total", "counter")
        .counter(
            "stratabox_uffd_faults_served_total",
            &edge_label,
            uffd.faults_served_total,
        );

        b.help(
            "stratabox_uffd_bytes_copied_total",
            "Cumulative memory bytes copied into guest address spaces via UFFDIO_COPY.",
        )
        .metric_type("stratabox_uffd_bytes_copied_total", "counter")
        .counter(
            "stratabox_uffd_bytes_copied_total",
            &edge_label,
            uffd.bytes_copied_total,
        );

        b.help(
            "stratabox_uffd_zero_pages_served_total",
            "Cumulative sparse hole page faults satisfied via UFFDIO_ZEROPAGE.",
        )
        .metric_type("stratabox_uffd_zero_pages_served_total", "counter")
        .counter(
            "stratabox_uffd_zero_pages_served_total",
            &edge_label,
            uffd.zero_pages_served_total,
        );

        b.help(
            "stratabox_uffd_layer_hits_total",
            "Cumulative userfaultfd page faults resolved from snapshot diff or base memory layers.",
        )
        .metric_type("stratabox_uffd_layer_hits_total", "counter")
        .counter(
            "stratabox_uffd_layer_hits_total",
            &[("edge_id", edge_id), ("layer", "diff")],
            uffd.diff_layer_hits_total,
        )
        .counter(
            "stratabox_uffd_layer_hits_total",
            &[("edge_id", edge_id), ("layer", "base")],
            uffd.base_layer_hits_total,
        );

        b.help(
            "stratabox_uffd_concurrent_eexist_total",
            "Cumulative benign EEXIST races encountered when resolving concurrent vCPU page faults.",
        )
        .metric_type("stratabox_uffd_concurrent_eexist_total", "counter")
        .counter(
            "stratabox_uffd_concurrent_eexist_total",
            &edge_label,
            uffd.concurrent_eexist_total,
        );

        b.help(
            "stratabox_uffd_remove_events_total",
            "Cumulative UFFD_EVENT_REMOVE ballooning or MADV_DONTNEED events processed.",
        )
        .metric_type("stratabox_uffd_remove_events_total", "counter")
        .counter(
            "stratabox_uffd_remove_events_total",
            &edge_label,
            uffd.remove_events_total,
        );

        b.help(
            "stratabox_uffd_eagain_retries_total",
            "Cumulative EAGAIN retries during userfaultfd ioctl operations.",
        )
        .metric_type("stratabox_uffd_eagain_retries_total", "counter")
        .counter(
            "stratabox_uffd_eagain_retries_total",
            &edge_label,
            uffd.eagain_retries_total,
        );

        b.help(
            "stratabox_uffd_errors_total",
            "Cumulative non-recoverable userfaultfd fault handling errors.",
        )
        .metric_type("stratabox_uffd_errors_total", "counter")
        .counter(
            "stratabox_uffd_errors_total",
            &edge_label,
            uffd.errors_total,
        );

        b.help(
            "stratabox_storage_block_devices_active",
            "Current number of attached virtual block devices grouped by backend.",
        )
        .metric_type("stratabox_storage_block_devices_active", "gauge")
        .gauge_u64(
            "stratabox_storage_block_devices_active",
            &[("edge_id", edge_id), ("backend", "ublk")],
            block.active_ublk_devices,
        )
        .gauge_u64(
            "stratabox_storage_block_devices_active",
            &[("edge_id", edge_id), ("backend", "loop_fuse")],
            block.active_loop_fuse_devices,
        );

        b.help(
            "stratabox_storage_overlaybd_volumes_active",
            "Current number of active OverlayBD block volumes mounted on this edge node.",
        )
        .metric_type("stratabox_storage_overlaybd_volumes_active", "gauge")
        .gauge_u64(
            "stratabox_storage_overlaybd_volumes_active",
            &edge_label,
            block.active_overlaybd_volumes,
        );

        b.help(
            "stratabox_storage_overlaybd_dirty_bytes",
            "Current writable upper-layer dirty bytes across active OverlayBD volumes.",
        )
        .metric_type("stratabox_storage_overlaybd_dirty_bytes", "gauge")
        .gauge_u64(
            "stratabox_storage_overlaybd_dirty_bytes",
            &edge_label,
            block.overlaybd_dirty_bytes,
        );

        b.help(
            "stratabox_storage_block_ops_total",
            "Cumulative virtual block device I/O operations grouped by operation kind.",
        )
        .metric_type("stratabox_storage_block_ops_total", "counter")
        .counter(
            "stratabox_storage_block_ops_total",
            &[("edge_id", edge_id), ("op", "read")],
            block.read_ops_total,
        )
        .counter(
            "stratabox_storage_block_ops_total",
            &[("edge_id", edge_id), ("op", "write")],
            block.write_ops_total,
        )
        .counter(
            "stratabox_storage_block_ops_total",
            &[("edge_id", edge_id), ("op", "flush")],
            block.flush_ops_total,
        )
        .counter(
            "stratabox_storage_block_ops_total",
            &[("edge_id", edge_id), ("op", "discard")],
            block.discard_ops_total,
        );

        b.help(
            "stratabox_storage_block_bytes_total",
            "Cumulative bytes transferred across virtual block devices grouped by operation kind.",
        )
        .metric_type("stratabox_storage_block_bytes_total", "counter")
        .counter(
            "stratabox_storage_block_bytes_total",
            &[("edge_id", edge_id), ("op", "read")],
            block.read_bytes_total,
        )
        .counter(
            "stratabox_storage_block_bytes_total",
            &[("edge_id", edge_id), ("op", "write")],
            block.write_bytes_total,
        );

        b.help(
            "stratabox_storage_block_errors_total",
            "Cumulative virtual block device I/O errors.",
        )
        .metric_type("stratabox_storage_block_errors_total", "counter")
        .counter(
            "stratabox_storage_block_errors_total",
            &edge_label,
            block.io_errors_total,
        );

        b.help(
            "stratabox_storage_block_io_duration_seconds",
            "Virtual block device read and write I/O latency distribution in seconds.",
        )
        .metric_type("stratabox_storage_block_io_duration_seconds", "histogram")
        .histogram_snapshot(
            "stratabox_storage_block_io_duration_seconds",
            &[("edge_id", edge_id), ("op", "read")],
            &block.read_duration,
        )
        .histogram_snapshot(
            "stratabox_storage_block_io_duration_seconds",
            &[("edge_id", edge_id), ("op", "write")],
            &block.write_duration,
        );
    }
}
