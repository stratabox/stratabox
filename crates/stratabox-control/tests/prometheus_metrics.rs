//! Prometheus `/metrics` exposition, `MatchedPath` low-cardinality labeling, and counter checks.

mod common;
use common::*;

#[tokio::test]
async fn control_plane_metrics_endpoint_tracks_http_placement_fleet_iam_without_high_cardinality() {
    let onprem_busy = RunningMockEdge::spawn("edge-m1", false, 10, 65_536, vec![]).await;
    let onprem_ok = RunningMockEdge::spawn("edge-m2", false, 10, 65_536, vec![]).await;
    let cloud_edge = RunningMockEdge::spawn(
        "edge-cloud-m3",
        true,
        10,
        65_536,
        vec!["base:default".into()],
    )
    .await;

    onprem_busy.state.force_503.store(true, Ordering::SeqCst);
    *onprem_busy.state.cpu_utilization.write() = 0.01;
    *onprem_ok.state.cpu_utilization.write() = 0.50;
    onprem_ok
        .state
        .reclaimed_bytes_total
        .store(64 * 1024 * 1024, Ordering::SeqCst);

    let cp = ControlPlane::new(ControlPlaneConfig {
        iam: IamConfig {
            root_quotas: ProjectQuotas {
                max_cpu_cores: 32,
                max_memory_mb: 65_536,
                max_sandboxes_total: 2,
                max_sandboxes_per_backend: BTreeMap::new(),
            },
            ..Default::default()
        },
        watcher: WatcherConfig::with_seed_endpoints([
            &onprem_busy.url,
            &onprem_ok.url,
            &cloud_edge.url,
        ]),
        placement: PlacementConfig {
            k: 2,
            cloud_burst_threshold: 0.80,
            cloud_synced_layers: BTreeSet::from(["base:default".into()]),
        },
        ..Default::default()
    });
    let _ = cp.watcher.poll_once().await;

    let (api_url, _srv_abort) = spawn_router_server(cp.router()).await;
    let http = build_http_client(Some(Duration::from_secs(10)));

    let initial_metrics_resp = http
        .get(format!("{api_url}{}", routes::METRICS))
        .send()
        .await
        .unwrap();
    assert_eq!(initial_metrics_resp.status().as_u16(), 200);
    assert_eq!(
        initial_metrics_resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some(stratabox_proto::metrics::PROMETHEUS_CONTENT_TYPE)
    );
    let initial_text = initial_metrics_resp.text().await.unwrap();
    assert!(initial_text.contains("# TYPE stratabox_control_fleet_edges gauge"));
    assert!(
        initial_text.contains("stratabox_control_fleet_edges{healthy=\"true\",is_cloud=\"false\"} 2\n")
    );
    assert!(
        initial_text.contains("stratabox_control_fleet_edges{healthy=\"true\",is_cloud=\"true\"} 1\n")
    );
    assert!(initial_text.contains("stratabox_control_fleet_reclaimed_bytes_total 67108864\n"));

    let missing_auth = http
        .get(format!("{api_url}{}", routes::SANDBOXES))
        .send()
        .await
        .unwrap();
    assert_eq!(missing_auth.status().as_u16(), 401);

    let bad_tok = http
        .get(format!("{api_url}{}", routes::SANDBOXES))
        .bearer_auth("totally-wrong-secret-token")
        .send()
        .await
        .unwrap();
    assert_eq!(bad_tok.status().as_u16(), 401);

    // Create 1 sandbox -> hits `edge-m1` (503) and retries onto `edge-m2` (200).
    let create_res = http
        .post(format!("{api_url}{}", routes::SANDBOXES))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .json(&CreateSandboxRequest::default())
        .send()
        .await
        .unwrap();
    assert_eq!(create_res.status().as_u16(), 200);
    let created: SandboxInfo = create_res.json().await.unwrap();
    let sbx_id = created.sandbox_id.to_string();
    assert_eq!(created.edge_id, "edge-m2");

    // Exercise parameterized per-sandbox routes to verify `MatchedPath` template labeling.
    let get_res = http
        .get(format!("{api_url}/v1/sandboxes/{sbx_id}"))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(get_res.status().as_u16(), 200);

    let exec_res = http
        .post(format!("{api_url}/v1/sandboxes/{sbx_id}/exec"))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .json(&ExecRequest {
            cmd: "echo hi".into(),
            ..Default::default()
        })
        .send()
        .await
        .unwrap();
    assert_eq!(exec_res.status().as_u16(), 200);

    let pause_res = http
        .post(format!("{api_url}/v1/sandboxes/{sbx_id}/pause"))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(pause_res.status().as_u16(), 200);

    let _ = cp.watcher.poll_once().await;

    // Trigger cloud-burst (>80% on-prem utilization) so the second sandbox lands on `edge-cloud-m3`.
    *onprem_busy.state.active_override.write() = Some(9);
    *onprem_ok.state.active_override.write() = Some(9);
    onprem_ok.state.force_503.store(true, Ordering::SeqCst);
    let _ = cp.watcher.poll_once().await;

    let cloud_create = http
        .post(format!("{api_url}{}", routes::SANDBOXES))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .json(&CreateSandboxRequest {
            base_layer: Some("base:default".into()),
            ..Default::default()
        })
        .send()
        .await
        .unwrap();
    assert_eq!(cloud_create.status().as_u16(), 200);
    let cloud_sbx: SandboxInfo = cloud_create.json().await.unwrap();
    let cloud_sbx_id = cloud_sbx.sandbox_id.to_string();
    assert_eq!(cloud_sbx.edge_id, "edge-cloud-m3");

    let quota_res = http
        .post(format!("{api_url}{}", routes::SANDBOXES))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .json(&CreateSandboxRequest::default())
        .send()
        .await
        .unwrap();
    assert_eq!(quota_res.status().as_u16(), 429);

    let no_cand = http
        .post(format!("{api_url}{}", routes::PLACEMENT_SELECT))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .json(&PlacementSelectRequest {
            backend: BackendKind::Container,
            hardware_tags: vec!["nonexistent-tpu-v99".into()],
            ..Default::default()
        })
        .send()
        .await
        .unwrap();
    assert_eq!(no_cand.status().as_u16(), 503);

    let fake_id = "stratabox-edge-m2-ctr-deadbeef9999";
    let unmatched = http
        .get(format!("{api_url}/v1/unknown/{fake_id}/probe"))
        .send()
        .await
        .unwrap();
    assert_eq!(unmatched.status().as_u16(), 404);

    let metrics_resp = http
        .get(format!("{api_url}{}", routes::METRICS))
        .send()
        .await
        .unwrap();
    assert_eq!(metrics_resp.status().as_u16(), 200);
    assert_eq!(
        metrics_resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some(stratabox_proto::metrics::PROMETHEUS_CONTENT_TYPE)
    );
    let body = metrics_resp.text().await.unwrap();

    assert!(
        !body.contains(&sbx_id),
        "metrics must not contain raw sandbox_id '{sbx_id}':\n{body}"
    );
    assert!(
        !body.contains(&cloud_sbx_id),
        "metrics must not contain raw cloud sandbox_id '{cloud_sbx_id}':\n{body}"
    );
    assert!(
        !body.contains(fake_id),
        "metrics must not contain unmatched raw path '{fake_id}':\n{body}"
    );
    assert!(
        !body.contains("totally-wrong-secret-token") && !body.contains(DEFAULT_ROOT_TOKEN),
        "metrics must not contain bearer tokens"
    );

    assert!(
        body.contains(
            "stratabox_control_http_requests_total{method=\"POST\",route=\"/v1/sandboxes\",status=\"200\"} 2\n"
        ),
        "expected POST /v1/sandboxes 200 == 2:\n{body}"
    );
    assert!(
        body.contains(
            "stratabox_control_http_requests_total{method=\"POST\",route=\"/v1/sandboxes\",status=\"429\"} 1\n"
        ),
        "expected POST /v1/sandboxes 429 == 1:\n{body}"
    );
    assert!(
        body.contains(
            "stratabox_control_http_requests_total{method=\"GET\",route=\"/v1/sandboxes/{id}\",status=\"200\"} 1\n"
        ),
        "expected MatchedPath template /v1/sandboxes/{{id}}:\n{body}"
    );
    assert!(
        body.contains(
            "stratabox_control_http_requests_total{method=\"POST\",route=\"/v1/sandboxes/{id}/exec\",status=\"200\"} 1\n"
        ),
        "expected MatchedPath template /v1/sandboxes/{{id}}/exec:\n{body}"
    );
    assert!(
        body.contains(
            "stratabox_control_http_requests_total{method=\"GET\",route=\"unmatched\",status=\"404\"} 1\n"
        ),
        "expected unmatched 404 counter:\n{body}"
    );
    assert!(
        body.contains(
            "stratabox_control_http_request_duration_seconds_count{method=\"POST\",route=\"/v1/sandboxes/{id}/exec\"} 1\n"
        ),
        "expected HTTP duration histogram for /v1/sandboxes/{{id}}/exec:\n{body}"
    );
    assert!(body.contains("le=\"+Inf\""));

    let parse_metric = |prefix: &str| -> u64 {
        body.lines()
            .find_map(|line| line.strip_prefix(prefix).and_then(|v| v.trim().parse().ok()))
            .unwrap_or_else(|| panic!("missing metric '{prefix}' in:\n{body}"))
    };
    assert!(
        parse_metric("stratabox_control_placement_retries_total ") >= 1,
        "expected placement retries >= 1:\n{body}"
    );
    assert!(
        parse_metric("stratabox_control_placement_failures_total{reason=\"no_candidate\"} ") >= 1,
        "expected no_candidate placement failure >= 1:\n{body}"
    );
    assert!(
        parse_metric("stratabox_control_cloud_burst_selections_total ") >= 1,
        "expected cloud burst selection >= 1:\n{body}"
    );

    assert!(body.contains("stratabox_control_fleet_on_prem_utilization 0.9\n"));
    assert!(parse_metric("stratabox_control_fleet_active_sandboxes ") >= 18);
    assert!(parse_metric("stratabox_control_fleet_paused_sandboxes ") >= 1);
    assert_eq!(
        parse_metric("stratabox_control_fleet_reclaimed_bytes_total "),
        64 * 1024 * 1024
    );

    assert!(
        parse_metric("stratabox_control_iam_auth_failures_total{reason=\"missing_header\"} ") >= 1,
        "expected missing_header auth failure >= 1:\n{body}"
    );
    assert!(
        parse_metric("stratabox_control_iam_auth_failures_total{reason=\"invalid_token\"} ") >= 1,
        "expected invalid_token auth failure >= 1:\n{body}"
    );
    assert!(
        parse_metric("stratabox_control_iam_quota_exceeded_total ") >= 1,
        "expected quota_exceeded >= 1:\n{body}"
    );
}
