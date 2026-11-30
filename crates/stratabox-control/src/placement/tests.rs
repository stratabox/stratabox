use super::*;
use stratabox_proto::error::ErrorCode;
use stratabox_proto::models::BackendKind;

#[test]
fn headroom_exclusion_and_monotonic_snapshot_seq_enforced() {
    let watcher = Arc::new(WatcherService::default());
    let engine = PlacementEngine::new(PlacementConfig::default(), Arc::clone(&watcher));

    let snap = FleetSnapshot {
        version: 7,
        timestamp_ms: 1000,
        on_prem_utilization: 0.25,
        edges: vec![
            EdgeHeartbeatSnapshot {
                edge_id: "edge-tight-mem".into(),
                healthy: true,
                endpoint: "http://127.0.0.1:19101".into(),
                is_cloud: false,
                supported_backends: vec![BackendKind::Container],
                hardware_tags: vec!["cpu".into()],
                cached_layers: vec![],
                cached_snapshots: vec![],
                cpu_utilization: 0.1,
                cpu_cores_total: 8,
                memory_used_mb: 30_000,
                memory_total_mb: 32_768,
                active_sandboxes: 1,
                max_sandboxes: 10,
                counts_by_group: vec![],
                timestamp_ms: 1000,
                paused_sandboxes: 0,
                auto_pause_count: 0,
                auto_resume_count: 0,
                reclaimed_bytes_total: 0,
                paused_gib_hours_saved: 0.0,
                fncall_warm_pool: 0,
                fncall_warm_hits: 0,
                fncall_invocations: 0,
                host_resources: None,
            },
            EdgeHeartbeatSnapshot {
                edge_id: "edge-roomy".into(),
                healthy: true,
                endpoint: "http://127.0.0.1:19102".into(),
                is_cloud: false,
                supported_backends: vec![BackendKind::Container],
                hardware_tags: vec!["cpu".into()],
                cached_layers: vec![],
                cached_snapshots: vec![],
                cpu_utilization: 0.1,
                cpu_cores_total: 16,
                memory_used_mb: 4_096,
                memory_total_mb: 65_536,
                active_sandboxes: 1,
                max_sandboxes: 10,
                counts_by_group: vec![],
                timestamp_ms: 1000,
                paused_sandboxes: 0,
                auto_pause_count: 0,
                auto_resume_count: 0,
                reclaimed_bytes_total: 0,
                paused_gib_hours_saved: 0.0,
                fncall_warm_pool: 0,
                fncall_warm_hits: 0,
                fncall_invocations: 0,
                host_resources: None,
            },
        ],
        ..Default::default()
    };

    let sel = engine
        .select_from_snapshot(
            &snap,
            &PlacementSelectRequest {
                backend: BackendKind::Container,
                memory_limit_mb: 8_192,
                cpu_cores_limit: 4,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(sel.edge_id, "edge-roomy");
    assert_eq!(engine.overlay_snapshot_seq(), 7);
    assert_eq!(engine.in_flight_count("edge-roomy"), 1);

    let mut stale_snap = snap.clone();
    stale_snap.version = 6;
    let _ = engine
        .select_from_snapshot(
            &stale_snap,
            &PlacementSelectRequest {
                backend: BackendKind::Container,
                memory_limit_mb: 8_192,
                cpu_cores_limit: 4,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(engine.overlay_snapshot_seq(), 7);
    assert_eq!(engine.in_flight_count("edge-roomy"), 1);

    let err = engine
        .select_from_snapshot(
            &snap,
            &PlacementSelectRequest {
                backend: BackendKind::Container,
                memory_limit_mb: 8_192,
                cpu_cores_limit: 4,
                exclude_edges: vec!["edge-roomy".into()],
                ..Default::default()
            },
        )
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::ResourceExhausted);
}

#[test]
fn required_snapshot_id_filters_and_spreads_via_power_of_k() {
    let watcher = Arc::new(WatcherService::default());
    let engine = PlacementEngine::new(PlacementConfig::default(), Arc::clone(&watcher));

    let make_edge =
        |id: &str, snaps: Vec<&str>, is_cloud: bool, active: u32| EdgeHeartbeatSnapshot {
            edge_id: id.into(),
            healthy: true,
            endpoint: format!("http://127.0.0.1:1920{}", id.len()),
            is_cloud,
            supported_backends: vec![BackendKind::MicroVm],
            hardware_tags: vec!["cpu".into(), "kvm".into()],
            cached_layers: vec![],
            cached_snapshots: snaps.into_iter().map(String::from).collect(),
            cpu_utilization: 0.05,
            cpu_cores_total: 16,
            memory_used_mb: 1_024,
            memory_total_mb: 32_768,
            active_sandboxes: active,
            max_sandboxes: 50,
            counts_by_group: vec![],
            timestamp_ms: 2000,
            paused_sandboxes: 0,
            auto_pause_count: 0,
            auto_resume_count: 0,
            reclaimed_bytes_total: 0,
            paused_gib_hours_saved: 0.0,
            fncall_warm_pool: 0,
            fncall_warm_hits: 0,
            fncall_invocations: 0,
            host_resources: None,
        };

    let snap = FleetSnapshot {
        version: 1,
        timestamp_ms: 2000,
        on_prem_utilization: 0.10,
        edges: vec![
            make_edge("edge-owner-a", vec!["snap-tpl-1"], false, 2),
            make_edge("edge-owner-b", vec!["snap-tpl-1"], false, 2),
            make_edge("edge-idle-no-snap", vec![], false, 0),
            make_edge("edge-cloud-owner", vec!["snap-tpl-1"], true, 0),
        ],
        ..Default::default()
    };

    let mut counts = HashMap::<String, usize>::new();
    for _ in 0..20 {
        let sel = engine
            .select_from_snapshot(
                &snap,
                &PlacementSelectRequest {
                    backend: BackendKind::MicroVm,
                    required_snapshot_id: Some("snap-tpl-1".into()),
                    memory_limit_mb: 512,
                    cpu_cores_limit: 2,
                    ..Default::default()
                },
            )
            .unwrap();
        *counts.entry(sel.edge_id).or_insert(0) += 1;
    }
    assert_eq!(counts.get("edge-owner-a").copied(), Some(10));
    assert_eq!(counts.get("edge-owner-b").copied(), Some(10));
    assert_eq!(counts.get("edge-idle-no-snap").copied(), None);
    assert_eq!(counts.get("edge-cloud-owner").copied(), None);

    let fallback = engine
        .select_from_snapshot(
            &snap,
            &PlacementSelectRequest {
                backend: BackendKind::MicroVm,
                required_snapshot_id: Some("snap-tpl-1".into()),
                exclude_edges: vec!["edge-owner-a".into()],
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(fallback.edge_id, "edge-owner-b");

    let exhausted = engine
        .select_from_snapshot(
            &snap,
            &PlacementSelectRequest {
                backend: BackendKind::MicroVm,
                required_snapshot_id: Some("snap-tpl-1".into()),
                exclude_edges: vec!["edge-owner-a".into(), "edge-owner-b".into()],
                ..Default::default()
            },
        )
        .unwrap_err();
    assert_eq!(exhausted.code, ErrorCode::ResourceExhausted);
}

#[test]
fn preferred_snapshot_id_favors_warm_edges_and_scales_out_to_cold_nodes_when_full() {
    let watcher = Arc::new(WatcherService::default());
    let engine = PlacementEngine::new(PlacementConfig::default(), Arc::clone(&watcher));

    let snap = FleetSnapshot {
        version: 10,
        timestamp_ms: 5000,
        on_prem_utilization: 0.10,
        edges: vec![
            EdgeHeartbeatSnapshot {
                edge_id: "edge-warm-01".into(),
                healthy: true,
                endpoint: "http://127.0.0.1:19301".into(),
                is_cloud: false,
                supported_backends: vec![BackendKind::MicroVm],
                hardware_tags: vec!["cpu".into(), "kvm".into()],
                cached_layers: vec![],
                cached_snapshots: vec!["snap-hot-1".into()],
                cpu_utilization: 0.20,
                cpu_cores_total: 16,
                memory_used_mb: 1_024,
                memory_total_mb: 32_768,
                active_sandboxes: 1,
                max_sandboxes: 3,
                counts_by_group: vec![],
                timestamp_ms: 5000,
                paused_sandboxes: 0,
                auto_pause_count: 0,
                auto_resume_count: 0,
                reclaimed_bytes_total: 0,
                paused_gib_hours_saved: 0.0,
                fncall_warm_pool: 0,
                fncall_warm_hits: 0,
                fncall_invocations: 0,
                host_resources: None,
            },
            EdgeHeartbeatSnapshot {
                edge_id: "edge-cold-02".into(),
                healthy: true,
                endpoint: "http://127.0.0.1:19302".into(),
                is_cloud: false,
                supported_backends: vec![BackendKind::MicroVm],
                hardware_tags: vec!["cpu".into(), "kvm".into()],
                cached_layers: vec![],
                cached_snapshots: vec![],
                cpu_utilization: 0.01,
                cpu_cores_total: 16,
                memory_used_mb: 0,
                memory_total_mb: 32_768,
                active_sandboxes: 0,
                max_sandboxes: 10,
                counts_by_group: vec![],
                timestamp_ms: 5000,
                paused_sandboxes: 0,
                auto_pause_count: 0,
                auto_resume_count: 0,
                reclaimed_bytes_total: 0,
                paused_gib_hours_saved: 0.0,
                fncall_warm_pool: 0,
                fncall_warm_hits: 0,
                fncall_invocations: 0,
                host_resources: None,
            },
        ],
        ..Default::default()
    };

    let req = PlacementSelectRequest {
        backend: BackendKind::MicroVm,
        memory_limit_mb: 512,
        cpu_cores_limit: 2,
        ..Default::default()
    };

    let c1 = engine
        .select_from_snapshot_with_preferred(&snap, &req, Some("snap-hot-1"))
        .unwrap();
    let c2 = engine
        .select_from_snapshot_with_preferred(&snap, &req, Some("snap-hot-1"))
        .unwrap();
    assert_eq!(c1.edge_id, "edge-warm-01");
    assert_eq!(c2.edge_id, "edge-warm-01");

    let c3 = engine
        .select_from_snapshot_with_preferred(&snap, &req, Some("snap-hot-1"))
        .unwrap();
    let c4 = engine
        .select_from_snapshot_with_preferred(&snap, &req, Some("snap-hot-1"))
        .unwrap();
    assert_eq!(c3.edge_id, "edge-cold-02");
    assert_eq!(c4.edge_id, "edge-cold-02");
}

#[test]
fn gpu_mode_routes_exclusive_mig_only_to_mig_edges_and_shared_to_gpu_edges() {
    let watcher = Arc::new(WatcherService::default());
    let engine = PlacementEngine::new(PlacementConfig::default(), Arc::clone(&watcher));

    let make_edge = |id: &str, tags: Vec<&str>| EdgeHeartbeatSnapshot {
        edge_id: id.into(),
        healthy: true,
        endpoint: format!("http://127.0.0.1:1940{}", id.len() % 9),
        is_cloud: false,
        supported_backends: vec![BackendKind::Container],
        hardware_tags: tags.into_iter().map(String::from).collect(),
        cached_layers: vec![],
        cached_snapshots: vec![],
        cpu_utilization: 0.05,
        cpu_cores_total: 32,
        memory_used_mb: 1_024,
        memory_total_mb: 65_536,
        active_sandboxes: 0,
        max_sandboxes: 32,
        counts_by_group: vec![],
        timestamp_ms: 9_000,
        paused_sandboxes: 0,
        auto_pause_count: 0,
        auto_resume_count: 0,
        reclaimed_bytes_total: 0,
        paused_gib_hours_saved: 0.0,
        fncall_warm_pool: 0,
        fncall_warm_hits: 0,
        fncall_invocations: 0,
        host_resources: None,
    };

    let snap = FleetSnapshot {
        version: 21,
        timestamp_ms: 9_000,
        on_prem_utilization: 0.10,
        edges: vec![
            make_edge("edge-cpu-only", vec!["cpu"]),
            make_edge("edge-gpu-shared", vec!["cpu", "gpu"]),
            make_edge("edge-gpu-mig", vec!["cpu", "gpu", "mig"]),
        ],
        ..Default::default()
    };

    for _ in 0..10 {
        let sel = engine
            .select_from_snapshot(
                &snap,
                &PlacementSelectRequest {
                    backend: BackendKind::Container,
                    gpu_mode: GpuMode::ExclusiveMig,
                    gpu_count: Some(1),
                    memory_limit_mb: 1024,
                    cpu_cores_limit: 2,
                    ..Default::default()
                },
            )
            .expect("select mig edge");
        assert_eq!(sel.edge_id, "edge-gpu-mig");
    }

    let mig_err = engine
        .select_from_snapshot(
            &snap,
            &PlacementSelectRequest {
                backend: BackendKind::Container,
                gpu_mode: GpuMode::ExclusiveMig,
                exclude_edges: vec!["edge-gpu-mig".into()],
                ..Default::default()
            },
        )
        .unwrap_err();
    assert_eq!(mig_err.code, ErrorCode::ResourceExhausted);

    let mut snap_v22 = snap.clone();
    snap_v22.version = 22;
    for _ in 0..20 {
        let sel = engine
            .select_from_snapshot(
                &snap_v22,
                &PlacementSelectRequest {
                    backend: BackendKind::Container,
                    gpu_mode: GpuMode::Shared,
                    memory_limit_mb: 1024,
                    cpu_cores_limit: 2,
                    ..Default::default()
                },
            )
            .expect("select gpu edge");
        assert!(sel.edge_id == "edge-gpu-shared" || sel.edge_id == "edge-gpu-mig");
    }

    let gpu_err = engine
        .select_from_snapshot(
            &snap_v22,
            &PlacementSelectRequest {
                backend: BackendKind::Container,
                gpu_mode: GpuMode::Shared,
                exclude_edges: vec!["edge-gpu-shared".into(), "edge-gpu-mig".into()],
                ..Default::default()
            },
        )
        .unwrap_err();
    assert_eq!(gpu_err.code, ErrorCode::ResourceExhausted);
}
