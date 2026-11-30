//! Multi-edge VM snapshot CRUD, owner discovery after cold restart, and UFFD/File clone routing.

mod common;
use common::*;

#[tokio::test]
async fn snapshot_template_crud_clone_and_iam_routing_across_multi_edge_fleet() {
    let edge1 = RunningMockEdge::spawn(
        "edge-snap-01",
        false,
        16,
        32_768,
        vec!["base/edge1:v1".into()],
    )
    .await;
    let edge2 = RunningMockEdge::spawn(
        "edge-snap-02",
        false,
        16,
        32_768,
        vec!["base/edge2:v1".into()],
    )
    .await;

    let cp = ControlPlane::new(ControlPlaneConfig {
        watcher: WatcherConfig {
            poll_interval: Duration::from_secs(60),
            ..Default::default()
        },
        ..Default::default()
    });
    cp.watcher
        .register_edge(RegisterEdgeRequest {
            edge_id: "edge-snap-01".into(),
            endpoint: edge1.url.clone(),
            is_cloud: false,
        })
        .await
        .unwrap();
    cp.watcher
        .register_edge(RegisterEdgeRequest {
            edge_id: "edge-snap-02".into(),
            endpoint: edge2.url.clone(),
            is_cloud: false,
        })
        .await
        .unwrap();
    cp.watcher.poll_once().await;

    let (api_url, _api_abort) = spawn_router_server(cp.router()).await;
    let http = build_http_client(Some(Duration::from_secs(10)));

    let root_auth = cp.iam.authenticate(DEFAULT_ROOT_TOKEN).unwrap();
    let proj_resp = cp
        .iam
        .create_project(
            &root_auth,
            CreateProjectRequest {
                project_id: Some("proj-snap-quota".into()),
                name: "SnapQuota".into(),
                parent_project_id: Some(DEFAULT_ROOT_PROJECT_ID.into()),
                quotas: ProjectQuotas {
                    max_cpu_cores: 4,
                    max_memory_mb: 512,
                    max_sandboxes_total: 1,
                    max_sandboxes_per_backend: BTreeMap::from([(BackendKind::MicroVm, 1)]),
                },
                permissions: Some(BTreeSet::from([Permission::Create, Permission::Delete])),
                issue_initial_token: true,
            },
        )
        .unwrap();
    let create_only_token = cp
        .iam
        .issue_token(
            &root_auth,
            IssueTokenRequest {
                project_id: "proj-snap-quota".into(),
                principal: "clone-worker".into(),
                permissions: Some(BTreeSet::from([Permission::Create])),
                ttl_secs: None,
            },
        )
        .unwrap()
        .token;
    let quota_admin_token = proj_resp.initial_token.unwrap();

    // Steer initial sandboxes onto `edge-snap-01` and `edge-snap-02` deterministically via load.
    *edge2.state.cpu_utilization.write() = 0.90;
    cp.watcher.poll_once().await;
    let sbx1: SandboxInfo = http
        .post(format!("{api_url}{}", routes::SANDBOXES))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .json(&CreateSandboxRequest {
            backend: BackendKind::MicroVm,
            base_layer: Some("base/edge1:v1".into()),
            memory_limit_mb: 512,
            cpu_cores_limit: 2,
            ..Default::default()
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(sbx1.edge_id, "edge-snap-01");

    *edge1.state.cpu_utilization.write() = 0.90;
    *edge2.state.cpu_utilization.write() = 0.05;
    cp.watcher.poll_once().await;
    let sbx2: SandboxInfo = http
        .post(format!("{api_url}{}", routes::SANDBOXES))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .json(&CreateSandboxRequest {
            backend: BackendKind::MicroVm,
            base_layer: Some("base/edge2:v1".into()),
            memory_limit_mb: 256,
            cpu_cores_limit: 1,
            ..Default::default()
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(sbx2.edge_id, "edge-snap-02");
    *edge1.state.cpu_utilization.write() = 0.05;
    cp.watcher.poll_once().await;

    // IAM checks on snapshot creation: 401 without token, 403 without Pause/PackDiff.
    let unauth_snap = http
        .post(format!(
            "{api_url}/v1/sandboxes/{}/snapshots",
            sbx1.sandbox_id
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_snap.status().as_u16(), 401);

    let forbidden_snap = http
        .post(format!(
            "{api_url}/v1/sandboxes/{}/snapshots",
            sbx1.sandbox_id
        ))
        .bearer_auth(&create_only_token)
        .json(&CreateSnapshotRequest::default())
        .send()
        .await
        .unwrap();
    assert_eq!(forbidden_snap.status().as_u16(), 403);

    let snap1_full: CreateSnapshotResponse = http
        .post(format!(
            "{api_url}/v1/sandboxes/{}/snapshots",
            sbx1.sandbox_id
        ))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .json(&CreateSnapshotRequest {
            snapshot_id: Some("snap-e1-full".into()),
            snapshot_kind: SnapshotKind::Full,
            keep_running: true,
            labels: BTreeMap::from([("tier".into(), "gold".into())]),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(snap1_full.snapshot.edge_id, "edge-snap-01");
    assert_eq!(snap1_full.snapshot.snapshot_kind, SnapshotKind::Full);

    let snap1_diff: CreateSnapshotResponse = http
        .post(format!(
            "{api_url}/v1/sandboxes/{}/snapshots",
            sbx1.sandbox_id
        ))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .json(&CreateSnapshotRequest {
            snapshot_id: Some("snap-e1-diff".into()),
            snapshot_kind: SnapshotKind::Diff,
            keep_running: true,
            labels: BTreeMap::new(),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        snap1_diff.snapshot.parent_snapshot_id.as_deref(),
        Some("snap-e1-full")
    );

    let snap2_default: CreateSnapshotResponse = http
        .post(format!(
            "{api_url}/v1/sandboxes/{}/snapshots",
            sbx2.sandbox_id
        ))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(snap2_default.snapshot.edge_id, "edge-snap-02");
    let snap2_id = snap2_default.snapshot.snapshot_id.clone();

    let listed: ListSnapshotsResponse = http
        .get(format!("{api_url}{}", routes::SNAPSHOTS))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(listed.snapshots.len(), 3);
    assert!(listed
        .snapshots
        .iter()
        .any(|s| s.snapshot_id == "snap-e1-full"));
    assert!(listed
        .snapshots
        .iter()
        .any(|s| s.snapshot_id == "snap-e1-diff"));
    assert!(listed.snapshots.iter().any(|s| s.snapshot_id == snap2_id));

    // Cold-restarted ApiServer (empty snapshot hint cache) discovers snapshot owner via fanout.
    let cold_apiserver = Arc::new(ApiServer::new(
        ApiServerConfig::default(),
        Arc::clone(&cp.iam),
        Arc::clone(&cp.watcher),
        Arc::clone(&cp.placement),
    ));
    let (cold_url, _cold_abort) = spawn_router_server(cold_apiserver.router()).await;

    let fetched: SnapshotInfo = http
        .get(format!("{cold_url}/v1/snapshots/{snap2_id}"))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(fetched.edge_id, "edge-snap-02");
    assert_eq!(fetched.memory_limit_mb, 256);

    let dot_snap = http
        .post(format!(
            "{cold_url}/v1/sandboxes/{}/snapshots",
            sbx1.sandbox_id
        ))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .json(&CreateSnapshotRequest {
            snapshot_id: Some(".".into()),
            ..Default::default()
        })
        .send()
        .await
        .unwrap();
    assert_eq!(dot_snap.status().as_u16(), 400);

    // Failed clone (503 from owning edge) rolls back its IAM reservation so the next clone succeeds.
    edge1.state.force_503.store(true, Ordering::SeqCst);
    let failed_clone = http
        .post(format!("{cold_url}/v1/snapshots/snap-e1-diff/clone"))
        .bearer_auth(&create_only_token)
        .json(&CloneSnapshotRequest {
            restore_mode: SnapshotRestoreMode::Uffd,
            ..Default::default()
        })
        .send()
        .await
        .unwrap();
    assert_eq!(failed_clone.status().as_u16(), 503);
    edge1.state.force_503.store(false, Ordering::SeqCst);

    let cloned1: SandboxInfo = http
        .post(format!("{cold_url}/v1/snapshots/snap-e1-diff/clone"))
        .bearer_auth(&create_only_token)
        .json(&CloneSnapshotRequest {
            restore_mode: SnapshotRestoreMode::Uffd,
            task_id: Some("clone-task-1".into()),
            ..Default::default()
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(cloned1.edge_id, "edge-snap-01");
    assert_eq!(cloned1.project_id, "proj-snap-quota");
    assert_eq!(cloned1.memory_limit_mb, 512);
    assert_eq!(
        *edge1.state.last_clone_restore_mode.read(),
        Some(SnapshotRestoreMode::Uffd)
    );

    let quota_exceeded = http
        .post(format!("{cold_url}/v1/snapshots/snap-e1-diff/clone"))
        .bearer_auth(&create_only_token)
        .json(&CloneSnapshotRequest::default())
        .send()
        .await
        .unwrap();
    assert_eq!(quota_exceeded.status().as_u16(), 429);

    let exec_out: ExecResponse = http
        .post(format!(
            "{cold_url}/v1/sandboxes/{}/exec",
            cloned1.sandbox_id
        ))
        .bearer_auth(&create_only_token)
        .json(&ExecRequest {
            cmd: "whoami".into(),
            ..Default::default()
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(exec_out.stdout, "[edge-snap-01]whoami\n");

    let stop_res: StopSandboxResponse = http
        .delete(format!("{cold_url}/v1/sandboxes/{}", cloned1.sandbox_id))
        .bearer_auth(&quota_admin_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(stop_res.state, SandboxState::Stopped);

    // Creating a sandbox with `from_snapshot_id` routes directly to `edge-snap-02`.
    let cloned2: SandboxInfo = http
        .post(format!("{cold_url}{}", routes::SANDBOXES))
        .bearer_auth(&create_only_token)
        .json(&CreateSandboxRequest {
            from_snapshot_id: Some(snap2_id.clone()),
            snapshot_restore_mode: Some(SnapshotRestoreMode::File),
            ..Default::default()
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(cloned2.edge_id, "edge-snap-02");
    assert_eq!(cloned2.backend, BackendKind::MicroVm);
    assert_eq!(cloned2.memory_limit_mb, 256);
    assert_eq!(
        *edge2.state.last_clone_restore_mode.read(),
        Some(SnapshotRestoreMode::File)
    );

    let forbidden_del = http
        .delete(format!("{cold_url}/v1/snapshots/{snap2_id}"))
        .bearer_auth(&create_only_token)
        .send()
        .await
        .unwrap();
    assert_eq!(forbidden_del.status().as_u16(), 403);

    let del_out: DeleteSnapshotResponse = http
        .delete(format!("{cold_url}/v1/snapshots/{snap2_id}"))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(del_out.snapshot_id, snap2_id);
    assert!(del_out.deleted);

    let missing_after_del = http
        .get(format!("{cold_url}/v1/snapshots/{snap2_id}"))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(missing_after_del.status().as_u16(), 404);

    assert_eq!(cp.apiserver.resting_sandbox_state_len(), 0);
    assert_eq!(cold_apiserver.resting_sandbox_state_len(), 0);
}

fn seed_mock_snapshot(edge: &RunningMockEdge, snapshot_id: &str, mem_mb: u64, cpu_cores: u32) {
    let source_id = SandboxId::new(&edge.state.edge_id, BackendKind::MicroVm, "tpl00001").unwrap();
    edge.state.snapshots.insert(
        snapshot_id.to_string(),
        SnapshotInfo {
            snapshot_id: snapshot_id.to_string(),
            source_sandbox_id: source_id,
            edge_id: edge.state.edge_id.clone(),
            project_id: None,
            backend: BackendKind::MicroVm,
            snapshot_kind: SnapshotKind::Full,
            parent_snapshot_id: None,
            mem_size_bytes: mem_mb.saturating_mul(1024 * 1024),
            dirty_bytes: mem_mb.saturating_mul(1024 * 1024),
            memory_limit_mb: mem_mb,
            cpu_cores_limit: cpu_cores,
            created_at_ms: now_epoch_ms(),
            labels: BTreeMap::from([("template".into(), "shared".into())]),
        },
    );
}

#[tokio::test]
async fn multi_edge_replicated_snapshot_spreads_via_power_of_k_and_retries_503() {
    use futures::future::join_all;
    use stratabox_proto::HEADER_PLACEMENT_RETRIES;

    let edge_a = RunningMockEdge::spawn("edge-tpl-a", false, 64, 65_536, vec![]).await;
    let edge_b = RunningMockEdge::spawn("edge-tpl-b", false, 64, 65_536, vec![]).await;
    let edge_c = RunningMockEdge::spawn("edge-tpl-c", false, 64, 65_536, vec![]).await;
    // Healthy idle edge that does not hold the shared snapshot template — must never receive traffic.
    let edge_no_snap = RunningMockEdge::spawn("edge-no-snap", false, 64, 65_536, vec![]).await;

    seed_mock_snapshot(&edge_a, "snap-shared-v1", 256, 2);
    seed_mock_snapshot(&edge_b, "snap-shared-v1", 256, 2);
    seed_mock_snapshot(&edge_c, "snap-shared-v1", 256, 2);

    let cp = ControlPlane::new(ControlPlaneConfig {
        watcher: WatcherConfig {
            poll_interval: Duration::from_secs(60),
            ..Default::default()
        },
        ..Default::default()
    });
    for edge in [&edge_a, &edge_b, &edge_c, &edge_no_snap] {
        cp.watcher
            .register_edge(RegisterEdgeRequest {
                edge_id: edge.state.edge_id.clone(),
                endpoint: edge.url.clone(),
                is_cloud: false,
            })
            .await
            .unwrap();
    }
    let fleet = cp.watcher.poll_once().await;
    for eid in ["edge-tpl-a", "edge-tpl-b", "edge-tpl-c"] {
        let e = fleet.edges.iter().find(|e| e.edge_id == eid).unwrap();
        assert_eq!(e.cached_snapshots, vec!["snap-shared-v1".to_string()]);
    }
    let no_snap_entry = fleet
        .edges
        .iter()
        .find(|e| e.edge_id == "edge-no-snap")
        .unwrap();
    assert!(no_snap_entry.cached_snapshots.is_empty());

    let (api_url, _api_abort) = spawn_router_server(cp.router()).await;
    let http = build_http_client(Some(Duration::from_secs(10)));

    // (a) Concurrent `POST /v1/sandboxes` (`from_snapshot_id`) spread across multiple owning edges.
    let create_futs = (0..24).map(|i| {
        let http = http.clone();
        let url = format!("{api_url}{}", routes::SANDBOXES);
        async move {
            let info: SandboxInfo = http
                .post(&url)
                .bearer_auth(DEFAULT_ROOT_TOKEN)
                .json(&CreateSandboxRequest {
                    from_snapshot_id: Some("snap-shared-v1".into()),
                    snapshot_restore_mode: Some(SnapshotRestoreMode::File),
                    task_id: Some(format!("burst-{i}")),
                    ..Default::default()
                })
                .send()
                .await
                .unwrap()
                .error_for_status()
                .unwrap()
                .json()
                .await
                .unwrap();
            info
        }
    });
    let created = join_all(create_futs).await;
    let mut create_counts = BTreeMap::<String, usize>::new();
    for info in &created {
        assert_eq!(info.backend, BackendKind::MicroVm);
        assert_eq!(info.memory_limit_mb, 256);
        assert_eq!(info.cpu_cores_limit, 2);
        *create_counts.entry(info.edge_id.clone()).or_insert(0) += 1;
    }
    assert_eq!(
        create_counts.get("edge-no-snap").copied().unwrap_or(0),
        0,
        "idle edge without cached snapshot must never be scheduled"
    );
    assert!(
        create_counts.len() >= 2,
        "concurrent from_snapshot_id requests must spread across multiple owning edges: {create_counts:?}"
    );
    assert_eq!(create_counts.values().sum::<usize>(), 24);

    // Concurrent `POST /v1/snapshots/{id}/clone` also spreads across owning edges.
    cp.watcher.poll_once().await;
    let clone_futs = (0..18).map(|i| {
        let http = http.clone();
        let url = format!("{api_url}/v1/snapshots/snap-shared-v1/clone");
        async move {
            let info: SandboxInfo = http
                .post(&url)
                .bearer_auth(DEFAULT_ROOT_TOKEN)
                .json(&CloneSnapshotRequest {
                    restore_mode: SnapshotRestoreMode::Uffd,
                    task_id: Some(format!("clone-burst-{i}")),
                    ..Default::default()
                })
                .send()
                .await
                .unwrap()
                .error_for_status()
                .unwrap()
                .json()
                .await
                .unwrap();
            info
        }
    });
    let cloned = join_all(clone_futs).await;
    let mut clone_counts = BTreeMap::<String, usize>::new();
    for info in &cloned {
        *clone_counts.entry(info.edge_id.clone()).or_insert(0) += 1;
    }
    assert_eq!(clone_counts.get("edge-no-snap").copied().unwrap_or(0), 0);
    assert!(
        clone_counts.len() >= 2,
        "concurrent /clone requests must spread across multiple owning edges: {clone_counts:?}"
    );
    assert_eq!(clone_counts.values().sum::<usize>(), 18);

    // (b) 503 RESOURCE_EXHAUSTED on owning edges automatically retries onto healthy owning edge.
    // Force 503 on both `edge-tpl-a` and `edge-tpl-b`, and set `edge-tpl-c` slightly heavier so
    // `PlacementEngine` initially picks one of the 503-failing edges and retries onto `edge-tpl-c`.
    edge_a.state.force_503.store(true, Ordering::SeqCst);
    edge_b.state.force_503.store(true, Ordering::SeqCst);
    *edge_a.state.active_override.write() = Some(0);
    *edge_b.state.active_override.write() = Some(0);
    *edge_c.state.active_override.write() = Some(20);
    cp.watcher.poll_once().await;

    let resp_from_snap = http
        .post(format!("{api_url}{}", routes::SANDBOXES))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .json(&CreateSandboxRequest {
            from_snapshot_id: Some("snap-shared-v1".into()),
            snapshot_restore_mode: Some(SnapshotRestoreMode::File),
            ..Default::default()
        })
        .send()
        .await
        .unwrap();
    assert_eq!(resp_from_snap.status().as_u16(), 200);
    let retries_from_snap: u32 = resp_from_snap
        .headers()
        .get(HEADER_PLACEMENT_RETRIES)
        .expect("missing X-StrataBox-Placement-Retries header")
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(
        retries_from_snap >= 1,
        "expected >= 1 placement retry after 503 on sibling owning edge(s), got {retries_from_snap}"
    );
    let info_from_snap: SandboxInfo = resp_from_snap.json().await.unwrap();
    assert_eq!(info_from_snap.edge_id, "edge-tpl-c");

    // Same 503 failover for `POST /v1/snapshots/{id}/clone`.
    let resp_clone = http
        .post(format!("{api_url}/v1/snapshots/snap-shared-v1/clone"))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .json(&CloneSnapshotRequest {
            restore_mode: SnapshotRestoreMode::Uffd,
            ..Default::default()
        })
        .send()
        .await
        .unwrap();
    assert_eq!(resp_clone.status().as_u16(), 200);
    let retries_clone: u32 = resp_clone
        .headers()
        .get(HEADER_PLACEMENT_RETRIES)
        .expect("missing X-StrataBox-Placement-Retries header on /clone")
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(
        retries_clone >= 1,
        "expected >= 1 placement retry on /clone failover, got {retries_clone}"
    );
    let info_clone: SandboxInfo = resp_clone.json().await.unwrap();
    assert_eq!(info_clone.edge_id, "edge-tpl-c");

    // When all owning edges return 503, fail with 503 and roll back IAM quota cleanly (never use `edge-no-snap`).
    let root_auth = cp.iam.authenticate(DEFAULT_ROOT_TOKEN).unwrap();
    let proj_tok = cp
        .iam
        .create_project(
            &root_auth,
            CreateProjectRequest {
                project_id: Some("proj-snap-503-rb".into()),
                name: "Snap503Rollback".into(),
                parent_project_id: Some(DEFAULT_ROOT_PROJECT_ID.into()),
                quotas: ProjectQuotas {
                    max_cpu_cores: 2,
                    max_memory_mb: 256,
                    max_sandboxes_total: 1,
                    max_sandboxes_per_backend: BTreeMap::from([(BackendKind::MicroVm, 1)]),
                },
                permissions: Some(BTreeSet::from([Permission::Create, Permission::Delete])),
                issue_initial_token: true,
            },
        )
        .unwrap()
        .initial_token
        .unwrap();

    edge_c.state.force_503.store(true, Ordering::SeqCst);
    let all_503 = http
        .post(format!("{api_url}{}", routes::SANDBOXES))
        .bearer_auth(&proj_tok)
        .json(&CreateSandboxRequest {
            from_snapshot_id: Some("snap-shared-v1".into()),
            ..Default::default()
        })
        .send()
        .await
        .unwrap();
    assert_eq!(all_503.status().as_u16(), 503);
    assert_eq!(edge_no_snap.state.create_calls.load(Ordering::SeqCst), 0);

    // Recover `edge-tpl-b`: rolled-back IAM quota allows the next create to succeed immediately.
    edge_b.state.force_503.store(false, Ordering::SeqCst);
    let recovered: SandboxInfo = http
        .post(format!("{api_url}{}", routes::SANDBOXES))
        .bearer_auth(&proj_tok)
        .json(&CreateSandboxRequest {
            from_snapshot_id: Some("snap-shared-v1".into()),
            ..Default::default()
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(recovered.edge_id, "edge-tpl-b");
    assert_eq!(recovered.project_id, "proj-snap-503-rb");
}

#[tokio::test]
async fn uncached_single_edge_snapshot_falls_back_gracefully_to_owner_discovery() {
    let legacy_edge = RunningMockEdge::spawn("edge-legacy-01", false, 16, 32_768, vec![]).await;
    let other_edge = RunningMockEdge::spawn("edge-legacy-02", false, 16, 32_768, vec![]).await;

    // Simulate a legacy edge whose heartbeat does not populate `cached_snapshots`.
    legacy_edge
        .state
        .advertise_cached_snapshots
        .store(false, Ordering::SeqCst);
    seed_mock_snapshot(&legacy_edge, "snap-legacy-only", 512, 2);

    let cp = ControlPlane::new(ControlPlaneConfig {
        watcher: WatcherConfig {
            poll_interval: Duration::from_secs(60),
            ..Default::default()
        },
        ..Default::default()
    });
    for edge in [&legacy_edge, &other_edge] {
        cp.watcher
            .register_edge(RegisterEdgeRequest {
                edge_id: edge.state.edge_id.clone(),
                endpoint: edge.url.clone(),
                is_cloud: false,
            })
            .await
            .unwrap();
    }
    let fleet = cp.watcher.poll_once().await;
    assert!(
        fleet.edges.iter().all(|e| e.cached_snapshots.is_empty()),
        "legacy edges must advertise empty cached_snapshots in this fallback test"
    );

    let (api_url, _api_abort) = spawn_router_server(cp.router()).await;
    let http = build_http_client(Some(Duration::from_secs(10)));

    // Both `POST /v1/sandboxes` (`from_snapshot_id`) and `POST /v1/snapshots/{id}/clone` fall
    // back to `locate_snapshot_owner()` and succeed on `edge-legacy-01`.
    let sbx1: SandboxInfo = http
        .post(format!("{api_url}{}", routes::SANDBOXES))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .json(&CreateSandboxRequest {
            from_snapshot_id: Some("snap-legacy-only".into()),
            snapshot_restore_mode: Some(SnapshotRestoreMode::File),
            ..Default::default()
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(sbx1.edge_id, "edge-legacy-01");
    assert_eq!(sbx1.memory_limit_mb, 512);

    let sbx2: SandboxInfo = http
        .post(format!("{api_url}/v1/snapshots/snap-legacy-only/clone"))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .json(&CloneSnapshotRequest {
            restore_mode: SnapshotRestoreMode::Uffd,
            ..Default::default()
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(sbx2.edge_id, "edge-legacy-01");
    assert_eq!(sbx2.memory_limit_mb, 512);
}
