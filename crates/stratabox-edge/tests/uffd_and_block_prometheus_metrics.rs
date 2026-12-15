//! Integration tests for UFFD (`UffdTelemetry`) and virtual block / OverlayBD
//! (`BlockIoTelemetry`) Prometheus Exposition Format 0.0.4 metrics on `GET /metrics`.

mod common;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use common::{send_json, test_config, InstrumentedRuntime};
use http_body_util::BodyExt;
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use stratabox_edge::EdgeDaemon;
use stratabox_proto::metrics::{
    LatencyHistogram, DEFAULT_BLOCK_IO_LATENCY_BUCKETS, PROMETHEUS_CONTENT_TYPE,
};
use stratabox_proto::routes;
use stratabox_proto::{
    ApiResult, BlockIoTelemetry, CreateSandboxRequest, LayerInfo, MockSandboxRuntime,
    MockStorageProvider, ModifiedFileEntry, MountedRootfs, PackDiffRequest, PackDiffResponse,
    RootfsSpec, SandboxId, SandboxInfo, StorageProvider, UffdTelemetry, UploadLayerRequest,
};
use tower::ServiceExt;

async fn scrape_metrics(app: &axum::Router) -> String {
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(routes::METRICS)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(axum::http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some(PROMETHEUS_CONTENT_TYPE)
    );
    String::from_utf8(
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap()
}

/// Validate Prometheus Exposition Format 0.0.4 syntax and ensure `# HELP` and `# TYPE`
/// headers are emitted at most once per metric family.
fn assert_valid_prometheus_0_0_4(body: &str) {
    let mut help_families = BTreeSet::new();
    let mut type_families = BTreeSet::new();

    for line in body.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("# HELP ") {
            let (family, doc) = rest
                .split_once(' ')
                .unwrap_or_else(|| panic!("malformed HELP header: {trimmed}"));
            assert!(!family.is_empty() && !doc.is_empty());
            assert!(
                help_families.insert(family.to_string()),
                "duplicate # HELP for family {family}"
            );
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("# TYPE ") {
            let (family, kind) = rest
                .split_once(' ')
                .unwrap_or_else(|| panic!("malformed TYPE header: {trimmed}"));
            assert!(
                matches!(
                    kind,
                    "counter" | "gauge" | "histogram" | "summary" | "untyped"
                ),
                "unexpected metric kind {kind} on line: {trimmed}"
            );
            assert!(
                type_families.insert(family.to_string()),
                "duplicate # TYPE for family {family}"
            );
            continue;
        }
        if trimmed.starts_with('#') {
            continue;
        }
        let (metric_part, value_part) = trimmed
            .rsplit_once(' ')
            .unwrap_or_else(|| panic!("invalid prometheus sample line: {trimmed}"));
        assert!(
            !metric_part.is_empty(),
            "empty metric identifier on line: {trimmed}"
        );
        assert!(
            value_part == "NaN"
                || value_part == "+Inf"
                || value_part == "-Inf"
                || value_part.parse::<f64>().is_ok(),
            "invalid numeric sample value on line: {trimmed}"
        );
    }
}

#[tokio::test]
async fn uffd_and_block_prometheus_metrics_default_zero_state() {
    let temp = tempfile::tempdir().unwrap();
    let mut cfg = test_config(&temp, "edge-subsys-zero");
    cfg.ttl_check_interval = Duration::ZERO;
    cfg.health_check_interval = Duration::ZERO;

    let probe = Arc::new(stratabox_edge::MockHostResourceProbe::healthy());
    let edge = EdgeDaemon::with_host_probe(
        cfg,
        Arc::new(MockStorageProvider::default()),
        Arc::new(MockSandboxRuntime::default()),
        probe,
    );
    let app = edge.router();
    let body = scrape_metrics(&app).await;
    assert_valid_prometheus_0_0_4(&body);

    let expected_types: &[(&str, &str)] = &[
        ("stratabox_uffd_active_sessions", "gauge"),
        ("stratabox_uffd_faults_served_total", "counter"),
        ("stratabox_uffd_bytes_copied_total", "counter"),
        ("stratabox_uffd_zero_pages_served_total", "counter"),
        ("stratabox_uffd_layer_hits_total", "counter"),
        ("stratabox_uffd_concurrent_eexist_total", "counter"),
        ("stratabox_uffd_remove_events_total", "counter"),
        ("stratabox_uffd_eagain_retries_total", "counter"),
        ("stratabox_uffd_errors_total", "counter"),
        ("stratabox_storage_block_devices_active", "gauge"),
        ("stratabox_storage_overlaybd_volumes_active", "gauge"),
        ("stratabox_storage_overlaybd_dirty_bytes", "gauge"),
        ("stratabox_storage_block_ops_total", "counter"),
        ("stratabox_storage_block_bytes_total", "counter"),
        ("stratabox_storage_block_errors_total", "counter"),
        ("stratabox_storage_block_io_duration_seconds", "histogram"),
    ];
    for (name, kind) in expected_types {
        assert!(
            body.contains(&format!("# HELP {name} ")),
            "missing # HELP for {name}"
        );
        assert!(
            body.contains(&format!("# TYPE {name} {kind}\n")),
            "missing # TYPE {name} {kind}"
        );
    }

    let expected_zero_lines = [
        "stratabox_uffd_active_sessions{edge_id=\"edge-subsys-zero\"} 0\n",
        "stratabox_uffd_faults_served_total{edge_id=\"edge-subsys-zero\"} 0\n",
        "stratabox_uffd_bytes_copied_total{edge_id=\"edge-subsys-zero\"} 0\n",
        "stratabox_uffd_zero_pages_served_total{edge_id=\"edge-subsys-zero\"} 0\n",
        "stratabox_uffd_layer_hits_total{edge_id=\"edge-subsys-zero\",layer=\"diff\"} 0\n",
        "stratabox_uffd_layer_hits_total{edge_id=\"edge-subsys-zero\",layer=\"base\"} 0\n",
        "stratabox_uffd_concurrent_eexist_total{edge_id=\"edge-subsys-zero\"} 0\n",
        "stratabox_uffd_remove_events_total{edge_id=\"edge-subsys-zero\"} 0\n",
        "stratabox_uffd_eagain_retries_total{edge_id=\"edge-subsys-zero\"} 0\n",
        "stratabox_uffd_errors_total{edge_id=\"edge-subsys-zero\"} 0\n",
        "stratabox_storage_block_devices_active{edge_id=\"edge-subsys-zero\",backend=\"ublk\"} 0\n",
        "stratabox_storage_block_devices_active{edge_id=\"edge-subsys-zero\",backend=\"loop_fuse\"} 0\n",
        "stratabox_storage_overlaybd_volumes_active{edge_id=\"edge-subsys-zero\"} 0\n",
        "stratabox_storage_overlaybd_dirty_bytes{edge_id=\"edge-subsys-zero\"} 0\n",
        "stratabox_storage_block_ops_total{edge_id=\"edge-subsys-zero\",op=\"read\"} 0\n",
        "stratabox_storage_block_ops_total{edge_id=\"edge-subsys-zero\",op=\"write\"} 0\n",
        "stratabox_storage_block_ops_total{edge_id=\"edge-subsys-zero\",op=\"flush\"} 0\n",
        "stratabox_storage_block_ops_total{edge_id=\"edge-subsys-zero\",op=\"discard\"} 0\n",
        "stratabox_storage_block_bytes_total{edge_id=\"edge-subsys-zero\",op=\"read\"} 0\n",
        "stratabox_storage_block_bytes_total{edge_id=\"edge-subsys-zero\",op=\"write\"} 0\n",
        "stratabox_storage_block_errors_total{edge_id=\"edge-subsys-zero\"} 0\n",
        "stratabox_storage_block_io_duration_seconds_bucket{edge_id=\"edge-subsys-zero\",op=\"read\",le=\"+Inf\"} 0\n",
        "stratabox_storage_block_io_duration_seconds_sum{edge_id=\"edge-subsys-zero\",op=\"read\"} 0\n",
        "stratabox_storage_block_io_duration_seconds_count{edge_id=\"edge-subsys-zero\",op=\"read\"} 0\n",
        "stratabox_storage_block_io_duration_seconds_bucket{edge_id=\"edge-subsys-zero\",op=\"write\",le=\"+Inf\"} 0\n",
        "stratabox_storage_block_io_duration_seconds_sum{edge_id=\"edge-subsys-zero\",op=\"write\"} 0\n",
        "stratabox_storage_block_io_duration_seconds_count{edge_id=\"edge-subsys-zero\",op=\"write\"} 0\n",
    ];
    for line in expected_zero_lines {
        assert!(body.contains(line), "missing zero-state line: {line}");
    }

    assert_eq!(DEFAULT_BLOCK_IO_LATENCY_BUCKETS.len(), 12);
    for op in ["read", "write"] {
        for &le in DEFAULT_BLOCK_IO_LATENCY_BUCKETS {
            let expected_bucket = format!(
                "stratabox_storage_block_io_duration_seconds_bucket{{edge_id=\"edge-subsys-zero\",op=\"{op}\",le=\"{le}\"}} 0\n"
            );
            assert!(
                body.contains(&expected_bucket),
                "missing default block-IO bucket line: {expected_bucket}"
            );
        }
    }
}

#[tokio::test]
async fn uffd_and_block_prometheus_metrics_populated_and_monotonic_transitions() {
    let temp = tempfile::tempdir().unwrap();
    let mut cfg = test_config(&temp, "edge-subsys-live");
    cfg.ttl_check_interval = Duration::ZERO;
    cfg.health_check_interval = Duration::ZERO;

    let storage = Arc::new(MockStorageProvider::default());
    let runtime = Arc::new(MockSandboxRuntime::default());
    let probe = Arc::new(stratabox_edge::MockHostResourceProbe::healthy());
    let edge = EdgeDaemon::with_host_probe(cfg, storage.clone(), runtime.clone(), probe);
    let app = edge.router();

    let (status, sbx_res) = send_json::<_, SandboxInfo>(
        &app,
        Method::POST,
        routes::EDGE_SANDBOXES,
        Some(&CreateSandboxRequest::default()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let sbx = sbx_res.unwrap();

    runtime.set_uffd_telemetry(UffdTelemetry {
        active_sessions: 3,
        faults_served_total: 1_420,
        bytes_copied_total: 5_816_320,
        zero_pages_served_total: 310,
        diff_layer_hits_total: 410,
        base_layer_hits_total: 700,
        concurrent_eexist_total: 19,
        remove_events_total: 7,
        eagain_retries_total: 13,
        errors_total: 2,
    });

    let read_hist = LatencyHistogram::default_block_io();
    read_hist.observe(0.00008); // <= 0.0001
    read_hist.observe(0.0004); // <= 0.0005
    read_hist.observe(0.004); // <= 0.005
    read_hist.observe(0.2); // <= 0.25

    let write_hist = LatencyHistogram::default_block_io();
    write_hist.observe(0.0009); // <= 0.001
    write_hist.observe(0.02); // <= 0.025
    write_hist.observe(2.5); // <= 5.0
    write_hist.observe(7.0); // > 5.0 (+Inf overflow)

    storage.set_block_io_telemetry(BlockIoTelemetry {
        active_ublk_devices: 4,
        active_loop_fuse_devices: 1,
        active_overlaybd_volumes: 5,
        overlaybd_dirty_bytes: 67_108_864,
        read_ops_total: 9_100,
        write_ops_total: 2_340,
        flush_ops_total: 185,
        discard_ops_total: 42,
        read_bytes_total: 37_273_600,
        write_bytes_total: 9_584_640,
        io_errors_total: 3,
        read_duration: read_hist.snapshot(),
        write_duration: write_hist.snapshot(),
    });

    let body = scrape_metrics(&app).await;
    assert_valid_prometheus_0_0_4(&body);
    assert!(
        !body.contains(sbx.sandbox_id.as_str()),
        "sandbox_id leaked into Prometheus labels"
    );

    let expected_populated_lines = [
        "stratabox_uffd_active_sessions{edge_id=\"edge-subsys-live\"} 3\n",
        "stratabox_uffd_faults_served_total{edge_id=\"edge-subsys-live\"} 1420\n",
        "stratabox_uffd_bytes_copied_total{edge_id=\"edge-subsys-live\"} 5816320\n",
        "stratabox_uffd_zero_pages_served_total{edge_id=\"edge-subsys-live\"} 310\n",
        "stratabox_uffd_layer_hits_total{edge_id=\"edge-subsys-live\",layer=\"diff\"} 410\n",
        "stratabox_uffd_layer_hits_total{edge_id=\"edge-subsys-live\",layer=\"base\"} 700\n",
        "stratabox_uffd_concurrent_eexist_total{edge_id=\"edge-subsys-live\"} 19\n",
        "stratabox_uffd_remove_events_total{edge_id=\"edge-subsys-live\"} 7\n",
        "stratabox_uffd_eagain_retries_total{edge_id=\"edge-subsys-live\"} 13\n",
        "stratabox_uffd_errors_total{edge_id=\"edge-subsys-live\"} 2\n",
        "stratabox_storage_block_devices_active{edge_id=\"edge-subsys-live\",backend=\"ublk\"} 4\n",
        "stratabox_storage_block_devices_active{edge_id=\"edge-subsys-live\",backend=\"loop_fuse\"} 1\n",
        "stratabox_storage_overlaybd_volumes_active{edge_id=\"edge-subsys-live\"} 5\n",
        "stratabox_storage_overlaybd_dirty_bytes{edge_id=\"edge-subsys-live\"} 67108864\n",
        "stratabox_storage_block_ops_total{edge_id=\"edge-subsys-live\",op=\"read\"} 9100\n",
        "stratabox_storage_block_ops_total{edge_id=\"edge-subsys-live\",op=\"write\"} 2340\n",
        "stratabox_storage_block_ops_total{edge_id=\"edge-subsys-live\",op=\"flush\"} 185\n",
        "stratabox_storage_block_ops_total{edge_id=\"edge-subsys-live\",op=\"discard\"} 42\n",
        "stratabox_storage_block_bytes_total{edge_id=\"edge-subsys-live\",op=\"read\"} 37273600\n",
        "stratabox_storage_block_bytes_total{edge_id=\"edge-subsys-live\",op=\"write\"} 9584640\n",
        "stratabox_storage_block_errors_total{edge_id=\"edge-subsys-live\"} 3\n",
        "stratabox_storage_block_io_duration_seconds_bucket{edge_id=\"edge-subsys-live\",op=\"read\",le=\"0.0001\"} 1\n",
        "stratabox_storage_block_io_duration_seconds_bucket{edge_id=\"edge-subsys-live\",op=\"read\",le=\"0.0005\"} 2\n",
        "stratabox_storage_block_io_duration_seconds_bucket{edge_id=\"edge-subsys-live\",op=\"read\",le=\"0.001\"} 2\n",
        "stratabox_storage_block_io_duration_seconds_bucket{edge_id=\"edge-subsys-live\",op=\"read\",le=\"0.005\"} 3\n",
        "stratabox_storage_block_io_duration_seconds_bucket{edge_id=\"edge-subsys-live\",op=\"read\",le=\"0.1\"} 3\n",
        "stratabox_storage_block_io_duration_seconds_bucket{edge_id=\"edge-subsys-live\",op=\"read\",le=\"0.25\"} 4\n",
        "stratabox_storage_block_io_duration_seconds_bucket{edge_id=\"edge-subsys-live\",op=\"read\",le=\"5\"} 4\n",
        "stratabox_storage_block_io_duration_seconds_bucket{edge_id=\"edge-subsys-live\",op=\"read\",le=\"+Inf\"} 4\n",
        "stratabox_storage_block_io_duration_seconds_count{edge_id=\"edge-subsys-live\",op=\"read\"} 4\n",
        "stratabox_storage_block_io_duration_seconds_bucket{edge_id=\"edge-subsys-live\",op=\"write\",le=\"0.0005\"} 0\n",
        "stratabox_storage_block_io_duration_seconds_bucket{edge_id=\"edge-subsys-live\",op=\"write\",le=\"0.001\"} 1\n",
        "stratabox_storage_block_io_duration_seconds_bucket{edge_id=\"edge-subsys-live\",op=\"write\",le=\"0.025\"} 2\n",
        "stratabox_storage_block_io_duration_seconds_bucket{edge_id=\"edge-subsys-live\",op=\"write\",le=\"1\"} 2\n",
        "stratabox_storage_block_io_duration_seconds_bucket{edge_id=\"edge-subsys-live\",op=\"write\",le=\"5\"} 3\n",
        "stratabox_storage_block_io_duration_seconds_bucket{edge_id=\"edge-subsys-live\",op=\"write\",le=\"+Inf\"} 4\n",
        "stratabox_storage_block_io_duration_seconds_count{edge_id=\"edge-subsys-live\",op=\"write\"} 4\n",
    ];
    for line in expected_populated_lines {
        assert!(body.contains(line), "missing populated line: {line}");
    }

    let read_sum = extract_sample_f64(
        &body,
        "stratabox_storage_block_io_duration_seconds_sum{edge_id=\"edge-subsys-live\",op=\"read\"} ",
    );
    assert!(
        (read_sum - 0.20448).abs() < 1e-9,
        "unexpected read_sum: {read_sum}"
    );
    let write_sum = extract_sample_f64(
        &body,
        "stratabox_storage_block_io_duration_seconds_sum{edge_id=\"edge-subsys-live\",op=\"write\"} ",
    );
    assert!(
        (write_sum - 9.5209).abs() < 1e-9,
        "unexpected write_sum: {write_sum}"
    );

    // Simulate VM and block device retirement: active gauges drop to 0 while cumulative totals persist.
    edge.stop_sandbox(sbx.sandbox_id.as_str()).await.unwrap();
    read_hist.observe(0.01);
    runtime.set_uffd_telemetry(UffdTelemetry {
        active_sessions: 0,
        faults_served_total: 1_500,
        bytes_copied_total: 6_144_000,
        zero_pages_served_total: 320,
        diff_layer_hits_total: 430,
        base_layer_hits_total: 750,
        concurrent_eexist_total: 20,
        remove_events_total: 9,
        eagain_retries_total: 14,
        errors_total: 2,
    });
    storage.set_block_io_telemetry(BlockIoTelemetry {
        active_ublk_devices: 0,
        active_loop_fuse_devices: 0,
        active_overlaybd_volumes: 0,
        overlaybd_dirty_bytes: 0,
        read_ops_total: 9_101,
        write_ops_total: 2_340,
        flush_ops_total: 186,
        discard_ops_total: 42,
        read_bytes_total: 37_277_696,
        write_bytes_total: 9_584_640,
        io_errors_total: 3,
        read_duration: read_hist.snapshot(),
        write_duration: write_hist.snapshot(),
    });

    let body_after = scrape_metrics(&app).await;
    assert_valid_prometheus_0_0_4(&body_after);
    for retired_line in [
        "stratabox_uffd_active_sessions{edge_id=\"edge-subsys-live\"} 0\n",
        "stratabox_uffd_faults_served_total{edge_id=\"edge-subsys-live\"} 1500\n",
        "stratabox_storage_block_devices_active{edge_id=\"edge-subsys-live\",backend=\"ublk\"} 0\n",
        "stratabox_storage_block_devices_active{edge_id=\"edge-subsys-live\",backend=\"loop_fuse\"} 0\n",
        "stratabox_storage_overlaybd_volumes_active{edge_id=\"edge-subsys-live\"} 0\n",
        "stratabox_storage_overlaybd_dirty_bytes{edge_id=\"edge-subsys-live\"} 0\n",
        "stratabox_storage_block_ops_total{edge_id=\"edge-subsys-live\",op=\"read\"} 9101\n",
        "stratabox_storage_block_ops_total{edge_id=\"edge-subsys-live\",op=\"flush\"} 186\n",
        "stratabox_storage_block_io_duration_seconds_count{edge_id=\"edge-subsys-live\",op=\"read\"} 5\n",
    ] {
        assert!(
            body_after.contains(retired_line),
            "missing post-retirement line: {retired_line}"
        );
    }
}

fn extract_sample_f64(body: &str, prefix: &str) -> f64 {
    let line = body
        .lines()
        .find(|l| l.starts_with(prefix))
        .unwrap_or_else(|| panic!("sample line starting with `{prefix}` not found"));
    line.strip_prefix(prefix)
        .unwrap()
        .trim()
        .parse::<f64>()
        .unwrap()
}

/// Delegating `StorageProvider` that intentionally relies on the default trait implementation
/// of `StorageProvider::block_io_telemetry(&self)`.
struct DefaultTelemetryStorage {
    inner: MockStorageProvider,
}

#[async_trait]
impl StorageProvider for DefaultTelemetryStorage {
    async fn prepare_rootfs(&self, spec: &RootfsSpec) -> ApiResult<MountedRootfs> {
        self.inner.prepare_rootfs(spec).await
    }

    async fn pack_diff(
        &self,
        sandbox_id: &SandboxId,
        upper_dir: &Path,
        req: &PackDiffRequest,
    ) -> ApiResult<PackDiffResponse> {
        self.inner.pack_diff(sandbox_id, upper_dir, req).await
    }

    async fn cleanup_rootfs(
        &self,
        sandbox_id: &SandboxId,
        rootfs: &MountedRootfs,
    ) -> ApiResult<()> {
        self.inner.cleanup_rootfs(sandbox_id, rootfs).await
    }

    fn cleanup_rootfs_blocking(
        &self,
        sandbox_id: &SandboxId,
        rootfs: &MountedRootfs,
    ) -> ApiResult<()> {
        self.inner.cleanup_rootfs_blocking(sandbox_id, rootfs)
    }

    fn cached_layers(&self) -> Vec<String> {
        self.inner.cached_layers()
    }

    fn list_layer_infos(&self) -> Vec<LayerInfo> {
        self.inner.list_layer_infos()
    }

    fn get_layer_info(&self, layer_id: &str) -> Option<LayerInfo> {
        self.inner.get_layer_info(layer_id)
    }

    async fn upload_layer_archive(&self, req: &UploadLayerRequest) -> ApiResult<LayerInfo> {
        self.inner.upload_layer_archive(req).await
    }

    async fn delete_layer(&self, layer_id: &str) -> ApiResult<bool> {
        self.inner.delete_layer(layer_id).await
    }

    fn list_modified_files(&self, rootfs: &MountedRootfs) -> ApiResult<Vec<ModifiedFileEntry>> {
        self.inner.list_modified_files(rootfs)
    }
}

#[tokio::test]
async fn default_trait_telemetry_and_label_escaping_render_cleanly() {
    let temp = tempfile::tempdir().unwrap();
    let mut cfg = test_config(&temp, "edge-\"quoted\"\\node");
    cfg.ttl_check_interval = Duration::ZERO;
    cfg.health_check_interval = Duration::ZERO;

    let storage = Arc::new(DefaultTelemetryStorage {
        inner: MockStorageProvider::default(),
    });
    let runtime = Arc::new(InstrumentedRuntime::new(Duration::ZERO));
    let probe = Arc::new(stratabox_edge::MockHostResourceProbe::healthy());
    let edge = EdgeDaemon::with_host_probe(cfg, storage, runtime, probe);

    let body = scrape_metrics(&edge.router()).await;
    assert_valid_prometheus_0_0_4(&body);

    let escaped_id = "edge-\\\"quoted\\\"\\\\node";
    assert!(body.contains(&format!(
        "stratabox_uffd_layer_hits_total{{edge_id=\"{escaped_id}\",layer=\"diff\"}} 0\n"
    )));
    assert!(body.contains(&format!(
        "stratabox_storage_block_devices_active{{edge_id=\"{escaped_id}\",backend=\"ublk\"}} 0\n"
    )));
    assert!(body.contains(&format!(
        "stratabox_storage_block_io_duration_seconds_bucket{{edge_id=\"{escaped_id}\",op=\"read\",le=\"0.0001\"}} 0\n"
    )));
}
