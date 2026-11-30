//! Hardware-tag filtering, dead-edge transition, tenant isolation, >2 MiB body limits, and TTL quota reconciliation.

mod common;
use common::*;

#[tokio::test]
async fn hardware_tags_dead_edge_detection_and_cross_tenant_isolation() {
    let cpu_edge = RunningMockEdge::spawn("edge-cpu-only", false, 32, 128_000, vec![]).await;
    let mig_edge = RunningMockEdge::spawn("edge-gpu-mig", false, 32, 128_000, vec![]).await;

    let cp = ControlPlane::new(ControlPlaneConfig {
        watcher: WatcherConfig::with_seed_endpoints([&cpu_edge.url, &mig_edge.url]),
        ..Default::default()
    });
    let mut snap = cp.watcher.poll_once().await;
    for e in &mut snap.edges {
        if e.edge_id == "edge-cpu-only" {
            e.hardware_tags = vec!["cpu".into()];
        } else {
            e.hardware_tags = vec!["cpu".into(), "gpu".into(), "mig".into()];
        }
    }
    cp.watcher.replace_snapshot(snap);

    for _ in 0..10 {
        let sel = cp
            .placement
            .select(&PlacementSelectRequest {
                backend: BackendKind::FnCall,
                hardware_tags: vec!["gpu".into(), "mig".into()],
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(sel.edge_id, "edge-gpu-mig");
    }

    let (api_url, _api_abort) = spawn_router_server(cp.router()).await;
    let http = build_http_client(Some(Duration::from_secs(10)));

    let bad_id_res = http
        .get(format!("{api_url}/v1/sandboxes/invalid-id-format"))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(bad_id_res.status().as_u16(), 400);

    let unknown_edge_res = http
        .get(format!(
            "{api_url}/v1/sandboxes/stratabox-ghost-edge-99-ctr-000011112222"
        ))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(unknown_edge_res.status().as_u16(), 404);

    // Partial `max_sandboxes_per_backend` clamping and sibling tenant isolation.
    let _ = http
        .patch(format!("{api_url}/v1/iam/projects/root/quotas"))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .json(&UpdateProjectQuotasRequest {
            quotas: ProjectQuotas {
                max_cpu_cores: 32,
                max_memory_mb: 65_536,
                max_sandboxes_total: 8,
                max_sandboxes_per_backend: BTreeMap::from([
                    (BackendKind::Container, 8),
                    (BackendKind::MicroVm, 1),
                ]),
            },
        })
        .send()
        .await
        .unwrap();

    let tenant_a: stratabox_proto::iam::CreateProjectResponse = http
        .post(format!("{api_url}{}", routes::IAM_PROJECTS))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .json(&CreateProjectRequest {
            project_id: Some("tenant-a".into()),
            name: "Tenant A".into(),
            parent_project_id: Some("root".into()),
            quotas: ProjectQuotas {
                max_cpu_cores: 8,
                max_memory_mb: 16_384,
                max_sandboxes_total: 4,
                max_sandboxes_per_backend: BTreeMap::from([(BackendKind::Container, 4)]),
            },
            permissions: None,
            issue_initial_token: true,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        tenant_a.project.quotas.backend_limit(BackendKind::MicroVm),
        1
    );
    let tok_a = tenant_a.initial_token.unwrap();

    let tenant_b: stratabox_proto::iam::CreateProjectResponse = http
        .post(format!("{api_url}{}", routes::IAM_PROJECTS))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .json(&CreateProjectRequest {
            project_id: Some("tenant-b".into()),
            name: "Tenant B".into(),
            parent_project_id: Some("root".into()),
            quotas: ProjectQuotas {
                max_cpu_cores: 8,
                max_memory_mb: 16_384,
                max_sandboxes_total: 4,
                max_sandboxes_per_backend: BTreeMap::from([(BackendKind::Container, 4)]),
            },
            permissions: None,
            issue_initial_token: true,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        tenant_b.project.quotas.backend_limit(BackendKind::MicroVm),
        0
    );
    let tok_b = tenant_b.initial_token.unwrap();

    let sbx_a: SandboxInfo = http
        .post(format!("{api_url}{}", routes::SANDBOXES))
        .bearer_auth(&tok_a)
        .json(&CreateSandboxRequest::default())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let cross_get = http
        .get(format!("{api_url}/v1/sandboxes/{}", sbx_a.sandbox_id))
        .bearer_auth(&tok_b)
        .send()
        .await
        .unwrap();
    assert_eq!(cross_get.status().as_u16(), 403);

    let cross_del = http
        .delete(format!("{api_url}/v1/sandboxes/{}", sbx_a.sandbox_id))
        .bearer_auth(&tok_b)
        .send()
        .await
        .unwrap();
    assert_eq!(cross_del.status().as_u16(), 403);

    cpu_edge.abort.abort();
    let snap_after_crash = cp.watcher.poll_once().await;
    let dead_entry = snap_after_crash
        .edges
        .iter()
        .find(|e| e.edge_id == "edge-cpu-only")
        .unwrap();
    assert!(!dead_entry.healthy);
}

#[tokio::test]
async fn large_file_write_above_2mib_succeeds_under_64mib_body_limit() {
    let edge = RunningMockEdge::spawn("edge-large-io", false, 16, 128_000, vec![]).await;
    let cp = ControlPlane::new(ControlPlaneConfig {
        watcher: WatcherConfig::with_seed_endpoints([&edge.url]),
        ..Default::default()
    });
    let _ = cp.watcher.poll_once().await;

    let (api_url, _api_abort) = spawn_router_server(cp.router()).await;
    let http = build_http_client(Some(Duration::from_secs(15)));

    let sbx: SandboxInfo = http
        .post(format!("{api_url}{}", routes::SANDBOXES))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .json(&CreateSandboxRequest::default())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // 3 MiB binary payload (~4 MiB base64 JSON wire body, above Axum's 2 MiB default cap).
    let payload: Vec<u8> = (0..(3 * 1024 * 1024)).map(|i| (i % 251) as u8).collect();
    let wr_resp = http
        .post(format!(
            "{api_url}/v1/sandboxes/{}/files/write",
            sbx.sandbox_id
        ))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .json(&FileWriteRequest::from_bytes(
            "/workspace/three_mb.bin",
            &payload,
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(wr_resp.status().as_u16(), 200);
    let wr_body: FileWriteResponse = wr_resp.json().await.unwrap();
    assert_eq!(wr_body.bytes_written, payload.len() as u64);

    let rd_resp = http
        .post(format!(
            "{api_url}/v1/sandboxes/{}/files/read",
            sbx.sandbox_id
        ))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .json(&FileReadRequest {
            path: "/workspace/three_mb.bin".into(),
            offset: None,
            max_bytes: None,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(rd_resp.status().as_u16(), 200);
    let rd_body: FileReadResponse = rd_resp.json().await.unwrap();
    assert_eq!(rd_body.decode_bytes().unwrap(), payload);
}

#[tokio::test]
async fn iam_quota_reclaimed_after_edge_ttl_expiry_and_failed_crash() {
    let edge = RunningMockEdge::spawn("edge-ttl-01", false, 32, 128_000, vec![]).await;

    let cp = ControlPlane::new(ControlPlaneConfig {
        iam: IamConfig {
            root_quotas: ProjectQuotas {
                max_cpu_cores: 4,
                max_memory_mb: 4_096,
                max_sandboxes_total: 1,
                max_sandboxes_per_backend: BTreeMap::from([(BackendKind::Container, 1)]),
            },
            ..Default::default()
        },
        watcher: WatcherConfig {
            seed_endpoints: vec![edge.url.clone()],
            poll_interval: Duration::from_millis(25),
            ..Default::default()
        },
        ..Default::default()
    });
    let poller = cp.start_watcher_poller();
    let (api_url, _api_abort) = spawn_router_server(cp.router()).await;
    let http = build_http_client(Some(Duration::from_secs(10)));

    let sbx1: SandboxInfo = http
        .post(format!("{api_url}{}", routes::SANDBOXES))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .json(&CreateSandboxRequest::default())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let blocked = http
        .post(format!("{api_url}{}", routes::SANDBOXES))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .json(&CreateSandboxRequest::default())
        .send()
        .await
        .unwrap();
    assert_eq!(blocked.status().as_u16(), 429);

    // Simulate edge TTL auto-stop and verify background poller reconciles IAM usage.
    edge.state
        .sandboxes
        .get_mut(sbx1.sandbox_id.as_str())
        .unwrap()
        .info
        .state = SandboxState::Stopped;

    tokio::time::sleep(Duration::from_millis(80)).await;

    let proj_after_poller: Project = http
        .get(format!("{api_url}/v1/iam/projects/root"))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(proj_after_poller.self_usage.sandboxes_total, 0);

    let sbx2_res = http
        .post(format!("{api_url}{}", routes::SANDBOXES))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .json(&CreateSandboxRequest::default())
        .send()
        .await
        .unwrap();
    assert_eq!(sbx2_res.status().as_u16(), 200);
    let sbx2: SandboxInfo = sbx2_res.json().await.unwrap();

    // Stop background poller and verify sub-interval `Failed` transition triggers on-demand reconcile.
    poller.stop();
    edge.state
        .sandboxes
        .get_mut(sbx2.sandbox_id.as_str())
        .unwrap()
        .info
        .state = SandboxState::Failed;

    let sbx3_res = http
        .post(format!("{api_url}{}", routes::SANDBOXES))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .json(&CreateSandboxRequest::default())
        .send()
        .await
        .unwrap();
    assert_eq!(
        sbx3_res.status().as_u16(),
        200,
        "sub-poll-interval FAILED transition must trigger on-demand reconcile and succeed"
    );

    // Verify `CausalStamp` prevents a poll started before `commit_reservation` from clobbering usage.
    let stale_poll_started = CausalStamp::now();
    let stale_empty_snap = FleetSnapshot {
        version: 999,
        timestamp_ms: now_epoch_ms(),
        edges: vec![EdgeHeartbeatSnapshot {
            edge_id: "edge-ttl-01".into(),
            healthy: true,
            endpoint: edge.url.clone(),
            is_cloud: false,
            supported_backends: vec![BackendKind::Container],
            hardware_tags: vec!["cpu".into()],
            cached_layers: vec![],
            cached_snapshots: vec![],
            cpu_utilization: 0.0,
            cpu_cores_total: 16,
            memory_used_mb: 0,
            memory_total_mb: 128_000,
            active_sandboxes: 0,
            max_sandboxes: 32,
            counts_by_group: vec![],
            timestamp_ms: now_epoch_ms(),
            paused_sandboxes: 0,
            auto_pause_count: 0,
            auto_resume_count: 0,
            reclaimed_bytes_total: 0,
            paused_gib_hours_saved: 0.0,
            fncall_warm_pool: 0,
            fncall_warm_hits: 0,
            fncall_invocations: 0,
            host_resources: None,
        }],
        on_prem_utilization: 0.0,
        ..Default::default()
    };
    cp.iam.commit_reservation("root");
    cp.iam
        .reconcile_from_fleet_stamped(&stale_empty_snap, Some(stale_poll_started));

    let root_after_stale = cp
        .iam
        .get_project(&cp.iam.authenticate(DEFAULT_ROOT_TOKEN).unwrap(), "root")
        .unwrap();
    assert_eq!(
        root_after_stale.self_usage.sandboxes_total, 1,
        "stale poll started before commit_reservation must not clobber newly committed usage"
    );
}

#[tokio::test]
async fn cross_tenant_rbac_blocks_dataplane_lifecycle_snapshots_and_preview_auth() {
    let edge = RunningMockEdge::spawn("edge-rbac-01", false, 32, 128_000, vec![]).await;
    let cp = ControlPlane::new(ControlPlaneConfig {
        watcher: WatcherConfig::with_seed_endpoints([&edge.url]),
        ..Default::default()
    });
    cp.watcher.poll_once().await;

    let (api_url, _api_abort) = spawn_router_server(cp.router()).await;
    let http = build_http_client(Some(Duration::from_secs(10)));

    let make_proj = |id: &str| {
        let http = http.clone();
        let api_url = api_url.clone();
        let id = id.to_string();
        async move {
            let res: stratabox_proto::iam::CreateProjectResponse = http
                .post(format!("{api_url}{}", routes::IAM_PROJECTS))
                .bearer_auth(DEFAULT_ROOT_TOKEN)
                .json(&CreateProjectRequest {
                    project_id: Some(id.clone()),
                    name: id,
                    parent_project_id: Some("root".into()),
                    quotas: ProjectQuotas {
                        max_cpu_cores: 8,
                        max_memory_mb: 8_192,
                        max_sandboxes_total: 4,
                        max_sandboxes_per_backend: BTreeMap::from([(BackendKind::MicroVm, 4)]),
                    },
                    permissions: None,
                    issue_initial_token: true,
                })
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            res.initial_token.unwrap()
        }
    };
    let tok_a = make_proj("rbac-a").await;
    let tok_b = make_proj("rbac-b").await;

    let sbx_a: SandboxInfo = http
        .post(format!("{api_url}{}", routes::SANDBOXES))
        .bearer_auth(&tok_a)
        .json(&CreateSandboxRequest {
            backend: BackendKind::MicroVm,
            ..Default::default()
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let id = sbx_a.sandbox_id.as_str();

    let snap_a: stratabox_proto::models::CreateSnapshotResponse = http
        .post(format!("{api_url}/v1/sandboxes/{id}/snapshots"))
        .bearer_auth(&tok_a)
        .json(&stratabox_proto::models::CreateSnapshotRequest {
            snapshot_id: Some("snap-rbac-a".into()),
            ..Default::default()
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(snap_a.snapshot.project_id.as_deref(), Some("rbac-a"));

    // Sibling tenant-b must be rejected with 403 across data-plane, lifecycle, ticket, WS, and snapshot routes.
    for resp in [
        http.post(format!("{api_url}/v1/sandboxes/{id}/exec"))
            .bearer_auth(&tok_b)
            .json(&serde_json::json!({"cmd": "id"}))
            .send()
            .await
            .unwrap(),
        http.put(format!("{api_url}/v1/sandboxes/{id}/files/raw?path=/tmp/x"))
            .bearer_auth(&tok_b)
            .body("unauthorized")
            .send()
            .await
            .unwrap(),
        http.get(format!("{api_url}/v1/sandboxes/{id}/files/raw?path=/tmp/x"))
            .bearer_auth(&tok_b)
            .send()
            .await
            .unwrap(),
        http.post(format!("{api_url}/v1/sandboxes/{id}/transfer_ticket"))
            .bearer_auth(&tok_b)
            .json(&serde_json::json!({}))
            .send()
            .await
            .unwrap(),
        http.post(format!("{api_url}/v1/sandboxes/{id}/pause"))
            .bearer_auth(&tok_b)
            .json(&serde_json::json!({}))
            .send()
            .await
            .unwrap(),
        http.patch(format!("{api_url}/v1/sandboxes/{id}/network_rules"))
            .bearer_auth(&tok_b)
            .json(&serde_json::json!({"network_rules": {}}))
            .send()
            .await
            .unwrap(),
        http.post(format!("{api_url}/v1/sandboxes/{id}/snapshots"))
            .bearer_auth(&tok_b)
            .json(&serde_json::json!({}))
            .send()
            .await
            .unwrap(),
        http.get(format!("{api_url}/v1/snapshots/snap-rbac-a"))
            .bearer_auth(&tok_b)
            .send()
            .await
            .unwrap(),
        http.post(format!("{api_url}/v1/snapshots/snap-rbac-a/clone"))
            .bearer_auth(&tok_b)
            .json(&serde_json::json!({}))
            .send()
            .await
            .unwrap(),
        http.delete(format!("{api_url}/v1/snapshots/snap-rbac-a"))
            .bearer_auth(&tok_b)
            .send()
            .await
            .unwrap(),
        http.post(format!("{api_url}{}", routes::SANDBOXES))
            .bearer_auth(&tok_b)
            .json(&CreateSandboxRequest {
                backend: BackendKind::MicroVm,
                from_snapshot_id: Some("snap-rbac-a".into()),
                ..Default::default()
            })
            .send()
            .await
            .unwrap(),
        http.get(format!("{api_url}/health"))
            .header("Host", format!("8080-{id}.sandbox.localhost"))
            .bearer_auth(&tok_b)
            .send()
            .await
            .unwrap(),
    ] {
        assert_eq!(resp.status().as_u16(), 403);
    }

    let list_b: stratabox_proto::models::ListSnapshotsResponse = http
        .get(format!("{api_url}/v1/snapshots"))
        .bearer_auth(&tok_b)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(list_b.snapshots.is_empty());
    assert_eq!(cp.apiserver.resting_sandbox_state_len(), 0);
}
