//! Host resource telemetry (`/proc/stat`, `/proc/meminfo`, `statvfs`), admission watermark
//! circuit-breaker, and Prometheus `/metrics` endpoint tests.

mod common;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use common::{send_json, test_config};
use http_body_util::BodyExt;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;
use stratabox_edge::EdgeDaemon;
use stratabox_proto::routes;
use stratabox_proto::{
    CreateSandboxRequest, EdgeHeartbeatSnapshot, ErrorCode, FnCallInvokeRequest, GpuMode,
    MockSandboxRuntime, MockStorageProvider, SandboxInfo,
};
use tower::ServiceExt;

#[test]
fn proc_stat_meminfo_and_stat_fs_parsers() {
    use stratabox_edge::{
        compute_cpu_utilization, parse_proc_meminfo, parse_proc_stat_cpu, parse_stat_fs_output,
        HostResourceProbe, LinuxHostResourceProbe, ProcStatCpuSample,
    };

    let stat_t0 = "\
cpu  1000 100 400 8000 500 0 0 0 50 10
cpu0 500 50 200 4000 250 0 0 0 25 5
";
    let stat_t1 = "\
cpu  1600 150 650 8100 500 0 0 0 70 10
cpu0 800 75 325 4050 250 0 0 0 35 5
";
    let s0 = parse_proc_stat_cpu(stat_t0).unwrap();
    let s1 = parse_proc_stat_cpu(stat_t1).unwrap();
    // t0: total = 1000+100+400+8000+500 = 10000, idle = 8000+500 = 8500
    assert_eq!(
        s0,
        ProcStatCpuSample {
            total: 10_000,
            idle: 8_500
        }
    );
    // t1: total = 1600+150+650+8100+500 = 11000, idle = 8100+500 = 8600
    // delta total = 1000, delta idle = 100 -> busy = 900 -> 0.90
    assert_eq!(
        s1,
        ProcStatCpuSample {
            total: 11_000,
            idle: 8_600
        }
    );
    assert!((compute_cpu_utilization(s0, s1) - 0.90).abs() < 1e-9);
    // Zero delta and regressed sample must never divide by zero or underflow.
    assert_eq!(compute_cpu_utilization(s1, s1), 0.0);
    assert_eq!(compute_cpu_utilization(s1, s0), 0.0);
    assert!(parse_proc_stat_cpu("cpu0 1 2 3 4\n").is_none());
    assert!(parse_proc_stat_cpu("cpu 1 2\n").is_none());

    let meminfo = "\
MemTotal:       33554432 kB
MemFree:         2097152 kB
MemAvailable:   16777216 kB
Buffers:          524288 kB
Cached:          4194304 kB
SwapTotal:       8388608 kB
SwapFree:        6291456 kB
";
    let parsed_mem = parse_proc_meminfo(meminfo);
    assert_eq!(parsed_mem.mem_total_mb, 32 * 1024);
    assert_eq!(parsed_mem.mem_available_mb, 16 * 1024);
    assert_eq!(parsed_mem.swap_total_mb, 8 * 1024);
    assert_eq!(parsed_mem.swap_free_mb, 6 * 1024);

    // Fallback when MemAvailable is absent (older kernels).
    let legacy_meminfo =
        "MemTotal: 4194304 kB\nMemFree: 1048576 kB\nBuffers: 524288 kB\nCached: 524288 kB\n";
    let legacy_mem = parse_proc_meminfo(legacy_meminfo);
    assert_eq!(legacy_mem.mem_total_mb, 4096);
    assert_eq!(legacy_mem.mem_available_mb, 2048);

    // Fallback `stat -f` parser.
    let (avail_mb, total_mb, inode_pct) =
        parse_stat_fs_output("262144 1048576 4096 75000 100000").unwrap();
    assert_eq!(avail_mb, 1024);
    assert_eq!(total_mb, 4096);
    assert!((inode_pct - 75.0).abs() < 1e-6);
    let (_, _, unbounded_inodes) = parse_stat_fs_output("1024 2048 4096 0 0").unwrap();
    assert!((unbounded_inodes - 100.0).abs() < 1e-6);

    // End-to-end file-backed LinuxHostResourceProbe with injected DiskStatFn.
    let tmp = tempfile::tempdir().unwrap();
    let proc_stat = tmp.path().join("stat");
    let proc_mem = tmp.path().join("meminfo");
    std::fs::write(&proc_stat, stat_t0).unwrap();
    std::fs::write(&proc_mem, meminfo).unwrap();

    let disk_fn: stratabox_edge::DiskStatFn = Arc::new(|_p| Some((20_480, 102_400, 62.5)));
    let probe = LinuxHostResourceProbe::with_proc_paths(
        tmp.path().join("nonexistent-subdir"),
        proc_stat.clone(),
        proc_mem,
        Some(disk_fn),
    )
    .with_refresh_interval(Duration::ZERO);

    std::fs::write(&proc_stat, stat_t1).unwrap();
    let sample = probe.sample();
    assert!((sample.host_cpu_utilization - 0.90).abs() < 1e-9);
    assert_eq!(sample.mem_available_mb, 16 * 1024);
    assert_eq!(sample.mem_total_mb, 32 * 1024);
    assert_eq!(sample.swap_free_mb, 6 * 1024);
    assert_eq!(sample.swap_total_mb, 8 * 1024);
    assert_eq!(sample.disk_available_mb, 20_480);
    assert_eq!(sample.disk_total_mb, 102_400);
    assert!((sample.inode_free_pct - 62.5).abs() < 1e-6);
}

#[tokio::test]
async fn heartbeat_backfills_real_cpu_and_host_resources() {
    let temp = tempfile::tempdir().unwrap();
    let mut cfg = test_config(&temp, "edge-telemetry-host");
    cfg.ttl_check_interval = Duration::ZERO;
    cfg.health_check_interval = Duration::ZERO;

    let expected = stratabox_proto::HostResourceMetrics {
        host_cpu_utilization: 0.63,
        mem_available_mb: 12_345,
        mem_total_mb: 32_768,
        swap_free_mb: 4_096,
        swap_total_mb: 8_192,
        disk_available_mb: 50_000,
        disk_total_mb: 200_000,
        inode_free_pct: 77.5,
    };
    let probe = Arc::new(stratabox_edge::MockHostResourceProbe::new(expected.clone()));
    let edge = EdgeDaemon::with_host_probe(
        cfg,
        Arc::new(MockStorageProvider::default()),
        Arc::new(MockSandboxRuntime::default()),
        probe.clone(),
    );
    let app = edge.router();

    let (status, hb_res) =
        send_json::<(), EdgeHeartbeatSnapshot>(&app, Method::GET, routes::EDGE_HEARTBEAT, None)
            .await;
    assert_eq!(status, StatusCode::OK);
    let hb = hb_res.unwrap();
    assert!((hb.cpu_utilization - 0.63).abs() < 1e-9);
    assert_eq!(hb.host_resources, Some(expected));

    probe.update(|m| m.host_cpu_utilization = 0.41);
    let hb2 = edge.heartbeat_snapshot();
    assert!((hb2.cpu_utilization - 0.41).abs() < 1e-9);
    assert!((hb2.host_resources.unwrap().host_cpu_utilization - 0.41).abs() < 1e-9);
}

#[tokio::test]
async fn admission_watermark_circuit_breaker_all_resources() {
    use stratabox_edge::HostResourceProbe as _;

    let temp = tempfile::tempdir().unwrap();
    let mut cfg = test_config(&temp, "edge-watermark-01");
    cfg.ttl_check_interval = Duration::ZERO;
    cfg.health_check_interval = Duration::ZERO;
    cfg.min_host_mem_available_mb = 512;
    cfg.min_host_disk_available_mb = 1024;
    cfg.min_host_inode_free_pct = 10.0;
    cfg.max_host_cpu_utilization = 0.90;
    cfg.min_host_swap_free_pct = 10.0;

    let probe = Arc::new(stratabox_edge::MockHostResourceProbe::healthy());
    let edge = EdgeDaemon::with_host_probe(
        cfg,
        Arc::new(MockStorageProvider::default()),
        Arc::new(MockSandboxRuntime::default()),
        probe.clone(),
    );
    let app = edge.router();

    // 1) Normal watermark -> admitted (200 OK).
    let (status, ok_res) = send_json::<_, SandboxInfo>(
        &app,
        Method::POST,
        routes::EDGE_SANDBOXES,
        Some(&CreateSandboxRequest::default()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let sbx = ok_res.unwrap();
    assert_eq!(edge.heartbeat_snapshot().active_sandboxes, 1);

    // 2) Low host MemAvailable -> 503 RESOURCE_EXHAUSTED (host_mem).
    probe.set(stratabox_proto::HostResourceMetrics {
        mem_available_mb: 256,
        ..stratabox_edge::MockHostResourceProbe::healthy().sample()
    });
    let (status, err_res) = send_json::<_, SandboxInfo>(
        &app,
        Method::POST,
        routes::EDGE_SANDBOXES,
        Some(&CreateSandboxRequest::default()),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    let err = err_res.unwrap_err();
    assert_eq!(err.code, ErrorCode::ResourceExhausted);
    assert_eq!(err.edge_id.as_deref(), Some("edge-watermark-01"));
    assert!(err.message.contains("MemAvailable"));

    // 3) Low host SwapFree % -> 503 RESOURCE_EXHAUSTED (host_swap).
    probe.set(stratabox_proto::HostResourceMetrics {
        swap_free_mb: 200,
        swap_total_mb: 4096,
        ..stratabox_edge::MockHostResourceProbe::healthy().sample()
    });
    let (status, err_res) = send_json::<_, SandboxInfo>(
        &app,
        Method::POST,
        routes::EDGE_SANDBOXES,
        Some(&CreateSandboxRequest::default()),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(err_res.unwrap_err().code, ErrorCode::ResourceExhausted);

    // Swapless host (`swap_total_mb == 0`) must not trip the swap circuit breaker.
    probe.set(stratabox_proto::HostResourceMetrics {
        swap_free_mb: 0,
        swap_total_mb: 0,
        ..stratabox_edge::MockHostResourceProbe::healthy().sample()
    });
    let (status, ok_swapless) = send_json::<_, SandboxInfo>(
        &app,
        Method::POST,
        routes::EDGE_SANDBOXES,
        Some(&CreateSandboxRequest::default()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    edge.stop_sandbox(ok_swapless.unwrap().sandbox_id.as_str())
        .await
        .unwrap();

    // 4) Low host disk available -> 503 RESOURCE_EXHAUSTED (host_disk).
    probe.set(stratabox_proto::HostResourceMetrics {
        disk_available_mb: 512,
        ..stratabox_edge::MockHostResourceProbe::healthy().sample()
    });
    let (status, err_res) = send_json::<_, SandboxInfo>(
        &app,
        Method::POST,
        routes::EDGE_SANDBOXES,
        Some(&CreateSandboxRequest::default()),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    let err = err_res.unwrap_err();
    assert_eq!(err.code, ErrorCode::ResourceExhausted);
    assert!(err.message.contains("DiskAvailable"));

    // 5) Low host inode free % -> 503 RESOURCE_EXHAUSTED (host_inode).
    probe.set(stratabox_proto::HostResourceMetrics {
        inode_free_pct: 4.5,
        ..stratabox_edge::MockHostResourceProbe::healthy().sample()
    });
    let (status, err_res) = send_json::<_, SandboxInfo>(
        &app,
        Method::POST,
        routes::EDGE_SANDBOXES,
        Some(&CreateSandboxRequest::default()),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    let err = err_res.unwrap_err();
    assert_eq!(err.code, ErrorCode::ResourceExhausted);
    assert!(err.message.contains("inode_free_pct"));

    // 6) High host CPU -> 503 RESOURCE_EXHAUSTED (host_cpu) for both sandbox & fncall.
    probe.set(stratabox_proto::HostResourceMetrics {
        host_cpu_utilization: 0.95,
        ..stratabox_edge::MockHostResourceProbe::healthy().sample()
    });
    let (status, err_res) = send_json::<_, SandboxInfo>(
        &app,
        Method::POST,
        routes::EDGE_SANDBOXES,
        Some(&CreateSandboxRequest::default()),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    let err = err_res.unwrap_err();
    assert_eq!(err.code, ErrorCode::ResourceExhausted);
    assert!(err.message.contains("cpu_utilization"));

    let fncall_err = edge
        .invoke_fncall(FnCallInvokeRequest {
            language: "python".into(),
            code: "print(1)".into(),
            files: BTreeMap::new(),
            files_b64: BTreeMap::new(),
            compile_cmd: None,
            run_cmd: None,
            stdin: None,
            use_warm_python: true,
            gpu_mode: GpuMode::None,
            timeout_ms: 5000,
            max_output_bytes: 1024,
            project_id: None,
            task_id: None,
            env: BTreeMap::new(),
            return_workspace_files: false,
        })
        .await
        .unwrap_err();
    assert_eq!(fncall_err.code, ErrorCode::ResourceExhausted);

    let rej = edge.admission_rejections();
    assert_eq!(rej.host_mem, 1);
    assert_eq!(rej.host_swap, 1);
    assert_eq!(rej.host_disk, 1);
    assert_eq!(rej.host_inode, 1);
    assert_eq!(rej.host_cpu, 2);
    // Rejected admissions must not leak slots.
    assert_eq!(edge.heartbeat_snapshot().active_sandboxes, 1);

    edge.stop_sandbox(sbx.sandbox_id.as_str()).await.unwrap();
}

#[tokio::test]
async fn edge_prometheus_metrics_endpoint_and_live_updates() {
    use stratabox_edge::HostResourceProbe as _;
    use stratabox_proto::metrics::PROMETHEUS_CONTENT_TYPE;

    let temp = tempfile::tempdir().unwrap();
    let mut cfg = test_config(&temp, "edge-metrics-01");
    cfg.ttl_check_interval = Duration::ZERO;
    cfg.health_check_interval = Duration::ZERO;
    cfg.max_sandboxes = 1;
    cfg.memory_capacity_mb = 4096;
    cfg.min_host_mem_available_mb = 512;

    let probe = Arc::new(stratabox_edge::MockHostResourceProbe::healthy());
    let edge = EdgeDaemon::with_host_probe(
        cfg,
        Arc::new(MockStorageProvider::default()),
        Arc::new(MockSandboxRuntime::default()),
        probe.clone(),
    );
    let app = edge.router();

    // 1) Initial GET /metrics check: 200 OK + Prometheus 0.0.4 Content-Type + valid format.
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
    let body0 = String::from_utf8(
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(body0.contains("# TYPE stratabox_edge_sandboxes_state gauge\n"));
    assert!(body0.contains("stratabox_edge_max_sandboxes{edge_id=\"edge-metrics-01\"} 1\n"));
    assert!(body0.contains(
        "stratabox_edge_sandboxes_state{edge_id=\"edge-metrics-01\",state=\"running\"} 0\n"
    ));
    assert!(
        body0.contains("stratabox_edge_host_cpu_utilization{edge_id=\"edge-metrics-01\"} 0.25\n")
    );
    assert!(
        body0.contains("stratabox_edge_host_inode_free_ratio{edge_id=\"edge-metrics-01\"} 0.9\n")
    );

    // 2) Create 1 sandbox -> 200 OK.
    let (status, sbx_res) = send_json::<_, SandboxInfo>(
        &app,
        Method::POST,
        routes::EDGE_SANDBOXES,
        Some(&CreateSandboxRequest {
            memory_limit_mb: 1024,
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let sbx = sbx_res.unwrap();

    // 3) 2nd sandbox -> 503 slot rejection.
    let (status, _) = send_json::<_, SandboxInfo>(
        &app,
        Method::POST,
        routes::EDGE_SANDBOXES,
        Some(&CreateSandboxRequest::default()),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);

    // 4) Low host memory -> 503 host_mem rejection.
    probe.set(stratabox_proto::HostResourceMetrics {
        mem_available_mb: 128,
        ..stratabox_edge::MockHostResourceProbe::healthy().sample()
    });
    let (status, _) = send_json::<_, SandboxInfo>(
        &app,
        Method::POST,
        routes::EDGE_SANDBOXES,
        Some(&CreateSandboxRequest::default()),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);

    // 5) Fetch concrete sandbox by ID to verify HTTP route label uses template `{id}`, not concrete sandbox_id.
    let (status, _) = send_json::<(), SandboxInfo>(
        &app,
        Method::GET,
        &format!("/v1/edge/sandboxes/{}", sbx.sandbox_id),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // 6) Scrape /metrics again and validate live metric increments & zero sandbox_id cardinality leak.
    let resp2 = app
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
    assert_eq!(resp2.status(), StatusCode::OK);
    let body2 = String::from_utf8(
        resp2
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();

    // Basic structural Prometheus 0.0.4 sanity check across every line.
    for line in body2.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let (metric_part, value_part) = trimmed
            .rsplit_once(' ')
            .unwrap_or_else(|| panic!("invalid prometheus sample line: {trimmed}"));
        assert!(
            !metric_part.is_empty(),
            "empty metric name on line: {trimmed}"
        );
        assert!(
            value_part == "NaN"
                || value_part == "+Inf"
                || value_part == "-Inf"
                || value_part.parse::<f64>().is_ok(),
            "invalid prometheus numeric value on line: {trimmed}"
        );
    }

    assert!(body2.contains(
        "stratabox_edge_sandboxes_state{edge_id=\"edge-metrics-01\",state=\"running\"} 1\n"
    ));
    assert!(body2.contains("stratabox_edge_active_sandboxes{edge_id=\"edge-metrics-01\"} 1\n"));
    assert!(body2.contains(
        "stratabox_edge_admission_rejections_total{edge_id=\"edge-metrics-01\",reason=\"slot\"} 1\n"
    ));
    assert!(body2.contains(
        "stratabox_edge_admission_rejections_total{edge_id=\"edge-metrics-01\",reason=\"host_mem\"} 1\n"
    ));
    assert!(body2.contains(
        "stratabox_edge_http_requests_total{edge_id=\"edge-metrics-01\",method=\"POST\",route=\"/v1/edge/sandboxes\",status=\"200\"} 1\n"
    ));
    assert!(body2.contains(
        "stratabox_edge_http_requests_total{edge_id=\"edge-metrics-01\",method=\"POST\",route=\"/v1/edge/sandboxes\",status=\"503\"} 2\n"
    ));
    assert!(body2.contains(
        "stratabox_edge_http_requests_total{edge_id=\"edge-metrics-01\",method=\"GET\",route=\"/v1/edge/sandboxes/{id}\",status=\"200\"} 1\n"
    ));
    assert!(body2.contains(
        "stratabox_edge_http_request_duration_seconds_count{edge_id=\"edge-metrics-01\",method=\"POST\",route=\"/v1/edge/sandboxes\"} 3\n"
    ));
    assert!(body2.contains("stratabox_edge_auto_pause_total{edge_id=\"edge-metrics-01\"} 0\n"));
    assert!(body2.contains("stratabox_edge_auto_resume_total{edge_id=\"edge-metrics-01\"} 0\n"));
    assert!(body2.contains("stratabox_edge_reclaimed_bytes_total{edge_id=\"edge-metrics-01\"} 0\n"));
    assert!(body2.contains("stratabox_edge_fncall_warm_pool{edge_id=\"edge-metrics-01\"} 0\n"));
    assert!(
        body2.contains("stratabox_edge_fncall_warm_hits_total{edge_id=\"edge-metrics-01\"} 0\n")
    );
    assert!(
        body2.contains("stratabox_edge_fncall_invocations_total{edge_id=\"edge-metrics-01\"} 0\n")
    );
    assert!(body2.contains(
        "stratabox_edge_host_mem_available_bytes{edge_id=\"edge-metrics-01\"} 134217728\n"
    ));
    assert!(
        !body2.contains(sbx.sandbox_id.as_str()),
        "sandbox_id must never leak into Prometheus metrics labels!"
    );

    edge.stop_sandbox(sbx.sandbox_id.as_str()).await.unwrap();
}
