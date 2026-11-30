//! Power-of-k burst spread with `LocalInFlightDelta`, `503` placement retry, and 80% cloud-burst gate.

mod common;
use common::*;

#[tokio::test]
async fn subsecond_200_request_burst_spreads_evenly_before_watcher_refresh() {
    let mut edges = Vec::new();
    for idx in 1..=4 {
        let e = RunningMockEdge::spawn(
            &format!("edge-burst-{idx:02}"),
            false,
            200,
            2_048_000,
            vec!["base:default".into()],
        )
        .await;
        // Give `edge-burst-01` slightly lower baseline CPU utilization (0.01 vs 0.04) so that
        // without `LocalInFlightDelta`, Power-of-2-Choices would concentrate traffic on node 1.
        *e.state.cpu_utilization.write() = if idx == 1 { 0.01 } else { 0.04 };
        edges.push(e);
    }

    let seed_urls: Vec<String> = edges.iter().map(|e| e.url.clone()).collect();
    let cp = ControlPlane::new(ControlPlaneConfig {
        watcher: WatcherConfig::with_seed_endpoints(seed_urls),
        placement: PlacementConfig {
            k: 2,
            ..Default::default()
        },
        ..Default::default()
    });

    // Poll once (`snapshot_seq == 1`) without starting the background poller so `snapshot_seq`
    // stays frozen at 1 throughout the 200-request burst.
    let initial_snap = cp.watcher.poll_once().await;
    assert_eq!(initial_snap.version, 1);
    assert_eq!(initial_snap.edges.len(), 4);

    let (api_url, _srv_abort) = spawn_router_server(cp.router()).await;
    let http = build_http_client(Some(Duration::from_secs(15)));

    let start = Instant::now();
    let burst_futs = (0..200).map(|i| {
        let client = http.clone();
        let url = format!("{api_url}{}", routes::SANDBOXES);
        async move {
            let resp = client
                .post(&url)
                .bearer_auth(DEFAULT_ROOT_TOKEN)
                .json(&CreateSandboxRequest {
                    backend: BackendKind::Container,
                    task_id: Some(format!("burst-job-{i}")),
                    ..Default::default()
                })
                .send()
                .await
                .expect("burst HTTP request");
            assert_eq!(resp.status().as_u16(), 200);
            resp.json::<SandboxInfo>().await.expect("decode SandboxInfo")
        }
    });

    let created: Vec<SandboxInfo> = join_all(burst_futs).await;
    let elapsed = start.elapsed();

    assert_eq!(created.len(), 200);
    assert!(
        elapsed < Duration::from_secs(3),
        "200-request local burst took {elapsed:?}"
    );

    assert_eq!(cp.watcher.snapshot_seq(), 1);
    assert_eq!(cp.placement.overlay_snapshot_seq(), 1);
    assert_eq!(cp.placement.total_in_flight(), 200);

    let mut total_on_edges = 0usize;
    for e in &edges {
        let cnt = e.state.create_calls.load(Ordering::SeqCst);
        total_on_edges += cnt;
        assert!(
            (35..=65).contains(&cnt),
            "expected even ~50 spread on {}, got {cnt}",
            e.state.edge_id
        );
    }
    assert_eq!(total_on_edges, 200);

    // Advancing `snapshot_seq` to 2 clears the in-flight delta overlay from `snapshot_seq == 1`.
    let snap2 = cp.watcher.poll_once().await;
    assert_eq!(snap2.version, 2);

    let sel = cp
        .placement
        .select(&PlacementSelectRequest {
            backend: BackendKind::Container,
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(!sel.edge_id.is_empty());
    assert_eq!(cp.placement.overlay_snapshot_seq(), 2);
    assert_eq!(
        cp.placement.total_in_flight(),
        1,
        "stale in-flight deltas from snapshot 1 must be cleared on snapshot 2"
    );
}

#[tokio::test]
async fn placement_retries_transparently_on_503_and_rolls_back_iam_on_exhaustion() {
    let mut edges = Vec::new();
    for name in ["edge-r1", "edge-r2", "edge-r3", "edge-r4"] {
        edges.push(RunningMockEdge::spawn(name, false, 50, 256_000, vec![]).await);
    }
    edges[0].state.force_503.store(true, Ordering::SeqCst);
    edges[1].state.force_503.store(true, Ordering::SeqCst);
    edges[2].state.force_503.store(true, Ordering::SeqCst);

    let seed_urls: Vec<String> = edges.iter().map(|e| e.url.clone()).collect();
    let cp = ControlPlane::new(ControlPlaneConfig {
        iam: IamConfig {
            root_quotas: ProjectQuotas {
                max_cpu_cores: 16,
                max_memory_mb: 32_768,
                max_sandboxes_total: 2,
                max_sandboxes_per_backend: BTreeMap::new(),
            },
            ..Default::default()
        },
        watcher: WatcherConfig::with_seed_endpoints(seed_urls),
        ..Default::default()
    });
    let _ = cp.watcher.poll_once().await;

    let (api_url, _srv_abort) = spawn_router_server(cp.router()).await;
    let http = build_http_client(Some(Duration::from_secs(10)));

    let create_res = http
        .post(format!("{api_url}{}", routes::SANDBOXES))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .json(&CreateSandboxRequest::default())
        .send()
        .await
        .unwrap();
    assert_eq!(create_res.status().as_u16(), 200);
    let info: SandboxInfo = create_res.json().await.unwrap();
    assert_eq!(info.edge_id, "edge-r4");
    assert_eq!(
        SandboxId::extract_edge_id(info.sandbox_id.as_str()).unwrap(),
        "edge-r4"
    );

    let fn_res = http
        .post(format!("{api_url}{}", routes::FNCALL_INVOKE))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .json(&FnCallInvokeRequest {
            language: "python".into(),
            code: "print(42)".into(),
            files: BTreeMap::new(),
            files_b64: BTreeMap::new(),
            compile_cmd: None,
            run_cmd: None,
            stdin: None,
            use_warm_python: true,
            gpu_mode: GpuMode::None,
            timeout_ms: 5000,
            max_output_bytes: 1024 * 1024,
            project_id: None,
            task_id: None,
            env: BTreeMap::new(),
            return_workspace_files: false,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(fn_res.status().as_u16(), 200);
    let fn_out: FnCallInvokeResponse = fn_res.json().await.unwrap();
    assert_eq!(fn_out.edge_id, "edge-r4");
    assert_eq!(fn_out.stdout, "fn@edge-r4:print(42)");

    edges[3].state.force_503.store(true, Ordering::SeqCst);

    let failed_res = http
        .post(format!("{api_url}{}", routes::SANDBOXES))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .json(&CreateSandboxRequest::default())
        .send()
        .await
        .unwrap();
    assert_eq!(failed_res.status().as_u16(), 503);
    let err_body: ApiError = failed_res.json().await.unwrap();
    assert_eq!(err_body.code, ErrorCode::ResourceExhausted);
    assert!(err_body.edge_id.is_some());

    // Failed creation rolls back its IAM reservation, leaving only the first sandbox counted.
    let root_proj: Project = http
        .get(format!("{api_url}/v1/iam/projects/root"))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(root_proj.self_usage.sandboxes_total, 1);
}

#[tokio::test]
async fn cloud_bursting_80_percent_gate_and_synced_layers_enforced() {
    let on_prem_1 = RunningMockEdge::spawn("edge-onprem-1", false, 100, 256_000, vec![]).await;
    let on_prem_2 = RunningMockEdge::spawn("edge-onprem-2", false, 100, 256_000, vec![]).await;
    let cloud_1 = RunningMockEdge::spawn(
        "edge-cloud-1",
        true,
        100,
        256_000,
        vec!["tk/cloud-cached-extra:v1".into()],
    )
    .await;

    *on_prem_1.state.active_override.write() = Some(50);
    *on_prem_2.state.active_override.write() = Some(50);

    let watcher = Arc::new(WatcherService::with_seed_endpoints([
        &on_prem_1.url,
        &on_prem_2.url,
        &cloud_1.url,
    ]));
    let snap_low = watcher.poll_once().await;
    assert!((snap_low.on_prem_utilization - 0.50).abs() < 1e-6);

    let placement = Arc::new(PlacementEngine::new(
        PlacementConfig {
            k: 2,
            cloud_burst_threshold: 0.80,
            cloud_synced_layers: BTreeSet::from([
                "base/ubuntu:24.04".into(),
                "ws/swe-django:v1".into(),
            ]),
        },
        Arc::clone(&watcher),
    ));

    // At 50% on-prem utilization (<= 80%), cloud edges remain excluded even for synced layers.
    for _ in 0..40 {
        let sel = placement
            .select(&PlacementSelectRequest {
                backend: BackendKind::Container,
                required_layers: vec!["base/ubuntu:24.04".into(), "ws/swe-django:v1".into()],
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(
            !sel.is_cloud,
            "cloud edge must not be selected when on-prem utilization (50%) <= 80%"
        );
    }

    // Raise aggregate on-prem utilization to 85% (> 80%).
    *on_prem_1.state.active_override.write() = Some(85);
    *on_prem_2.state.active_override.write() = Some(85);
    let snap_high = watcher.poll_once().await;
    assert!((snap_high.on_prem_utilization - 0.85).abs() < 1e-6);

    // Unsynced layer stays on-prem even above 80% utilization.
    for _ in 0..25 {
        let sel = placement
            .select(&PlacementSelectRequest {
                backend: BackendKind::Container,
                required_layers: vec!["base/ubuntu:24.04".into(), "ws/internal-secret:v9".into()],
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(
            !sel.is_cloud,
            "cloud edge must reject tasks requiring layers outside the cloud-synced set"
        );
    }

    // Synced and edge-cached layers become eligible on `edge-cloud-1` above 80% utilization.
    let mut cloud_hits = 0usize;
    for _ in 0..30 {
        let sel = placement
            .select(&PlacementSelectRequest {
                backend: BackendKind::Container,
                required_layers: vec![
                    "base/ubuntu:24.04".into(),
                    "ws/swe-django:v1".into(),
                    "tk/cloud-cached-extra:v1".into(),
                ],
                ..Default::default()
            })
            .await
            .unwrap();
        if sel.is_cloud {
            assert_eq!(sel.edge_id, "edge-cloud-1");
            cloud_hits += 1;
        }
    }
    assert!(
        cloud_hits > 0,
        "expected cloud bursting onto edge-cloud-1 when on-prem utilization is 85% > 80%"
    );

    // If all on-prem nodes become unhealthy, the cloud node serves synced workloads.
    on_prem_1.state.healthy.store(false, Ordering::SeqCst);
    on_prem_2.state.healthy.store(false, Ordering::SeqCst);
    let _ = watcher.poll_once().await;

    let fallback = placement
        .select(&PlacementSelectRequest {
            backend: BackendKind::Container,
            required_layers: vec!["base/ubuntu:24.04".into()],
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(fallback.is_cloud);
    assert_eq!(fallback.edge_id, "edge-cloud-1");
}
