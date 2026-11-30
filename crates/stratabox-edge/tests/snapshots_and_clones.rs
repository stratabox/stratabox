//! Full and incremental `Diff` VM snapshot templates, listing, lookup, deletion, and clone tests.

mod common;
use axum::http::{Method, StatusCode};
use common::{send_json, test_config};
use std::collections::BTreeMap;
use std::sync::Arc;
use stratabox_edge::EdgeDaemon;
use stratabox_proto::routes;
use stratabox_proto::{
    BackendKind, CloneSnapshotRequest, CreateSandboxRequest, CreateSnapshotRequest,
    CreateSnapshotResponse, DeleteSnapshotResponse, ErrorCode, ExecRequest, ExecResponse,
    FileReadRequest, FileReadResponse, FileWriteRequest, FileWriteResponse, ListSnapshotsResponse,
    MockSandboxRuntime, MockStorageProvider, PauseResponse, QoSClass, ResumeResponse, SandboxInfo,
    SandboxState, SnapshotInfo, SnapshotKind, SnapshotRestoreMode, StopSandboxResponse,
};

#[tokio::test]
async fn snapshot_full_diff_list_get_clone_exec_and_delete_roundtrip() {
    let temp = tempfile::tempdir().unwrap();
    let mut cfg = test_config(&temp, "edge-snap-01");
    cfg.max_sandboxes = 4;
    cfg.memory_capacity_mb = 4096;

    let storage = Arc::new(MockStorageProvider::default());
    let runtime = Arc::new(MockSandboxRuntime::default());
    let edge = EdgeDaemon::new(cfg, storage, runtime.clone());
    let app = edge.router();

    // Create source MicroVM sandbox and write state into it.
    let (status, src_res) = send_json::<_, SandboxInfo>(
        &app,
        Method::POST,
        routes::EDGE_SANDBOXES,
        Some(&CreateSandboxRequest {
            backend: BackendKind::MicroVm,
            memory_limit_mb: 512,
            cpu_cores_limit: 2,
            project_id: Some("proj-snap".into()),
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let src = src_res.unwrap();
    let src_id = src.sandbox_id.as_str();

    let (status, _) = send_json::<_, FileWriteResponse>(
        &app,
        Method::POST,
        &format!("/v1/edge/sandboxes/{src_id}/files/write"),
        Some(&FileWriteRequest::from_bytes(
            "/workspace/checkpoint.txt",
            b"step-1-weights",
        )),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Create Full snapshot (`keep_running = true`) with labels.
    let (status, full_res) = send_json::<_, CreateSnapshotResponse>(
        &app,
        Method::POST,
        &format!("/v1/edge/sandboxes/{src_id}/snapshots"),
        Some(&CreateSnapshotRequest {
            snapshot_id: Some("snap-full-v1".into()),
            snapshot_kind: SnapshotKind::Full,
            keep_running: true,
            labels: BTreeMap::from([("stage".into(), "base".into())]),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let full = full_res.unwrap();
    assert_eq!(full.snapshot.snapshot_id, "snap-full-v1");
    assert_eq!(full.snapshot.source_sandbox_id, src.sandbox_id);
    assert_eq!(full.snapshot.edge_id, "edge-snap-01");
    assert_eq!(full.snapshot.backend, BackendKind::MicroVm);
    assert_eq!(full.snapshot.snapshot_kind, SnapshotKind::Full);
    assert_eq!(full.snapshot.parent_snapshot_id, None);
    assert_eq!(full.snapshot.memory_limit_mb, 512);
    assert_eq!(full.snapshot.cpu_cores_limit, 2);
    assert_eq!(
        full.snapshot.labels.get("stage").map(String::as_str),
        Some("base")
    );
    assert_eq!(
        edge.get_sandbox(src_id).unwrap().state,
        SandboxState::Running
    );

    // Duplicate snapshot_id fails with 409 ALREADY_EXISTS.
    let (status, dup_res) = send_json::<_, CreateSnapshotResponse>(
        &app,
        Method::POST,
        &format!("/v1/edge/sandboxes/{src_id}/snapshots"),
        Some(&CreateSnapshotRequest {
            snapshot_id: Some("snap-full-v1".into()),
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(dup_res.unwrap_err().code, ErrorCode::AlreadyExists);

    // Path traversal snapshot_ids fail with 400 INVALID_ARGUMENT.
    for bad_id in [".", "..", "../escape"] {
        let (status, bad_res) = send_json::<_, CreateSnapshotResponse>(
            &app,
            Method::POST,
            &format!("/v1/edge/sandboxes/{src_id}/snapshots"),
            Some(&CreateSnapshotRequest {
                snapshot_id: Some(bad_id.into()),
                ..Default::default()
            }),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(bad_res.unwrap_err().code, ErrorCode::InvalidArgument);
    }

    // Create Diff snapshot (`keep_running = false`), transitioning source to Paused.
    let (status, diff_res) = send_json::<_, CreateSnapshotResponse>(
        &app,
        Method::POST,
        &format!("/v1/edge/sandboxes/{src_id}/snapshots"),
        Some(&CreateSnapshotRequest {
            snapshot_id: Some("snap-diff-v2".into()),
            snapshot_kind: SnapshotKind::Diff,
            keep_running: false,
            labels: BTreeMap::from([("stage".into(), "step2".into())]),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let diff = diff_res.unwrap();
    assert_eq!(diff.snapshot.snapshot_kind, SnapshotKind::Diff);
    assert_eq!(
        diff.snapshot.parent_snapshot_id.as_deref(),
        Some("snap-full-v1")
    );
    assert!(diff.snapshot.dirty_bytes > 0);
    assert_eq!(
        edge.get_sandbox(src_id).unwrap().state,
        SandboxState::Paused
    );

    // List and Get snapshots via Edge router.
    let (status, list_res) =
        send_json::<(), ListSnapshotsResponse>(&app, Method::GET, routes::EDGE_SNAPSHOTS, None)
            .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list_res.unwrap().snapshots.len(), 2);

    let (status, get_res) =
        send_json::<(), SnapshotInfo>(&app, Method::GET, "/v1/edge/snapshots/snap-diff-v2", None)
            .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(get_res.unwrap().snapshot_id, "snap-diff-v2");

    // Clone via `POST /v1/edge/snapshots/{snapshot_id}/clone` with `Uffd` restore mode.
    let (status, clone1_res) = send_json::<_, SandboxInfo>(
        &app,
        Method::POST,
        "/v1/edge/snapshots/snap-diff-v2/clone",
        Some(&CloneSnapshotRequest {
            restore_mode: SnapshotRestoreMode::Uffd,
            project_id: Some("proj-clone".into()),
            task_id: Some("eval-branch-1".into()),
            ttl_running_stop: Some(120),
            ttl_max_lifetime: Some(600),
            network_rules: BTreeMap::from([("pypi".into(), true)]),
            custom_network_allowlist: vec!["api.example.com".into()],
            qos_class: Some(QoSClass::LS),
            idle_auto_pause_ms: Some(30_000),
            knowledge_cutoff: None,
            blocked_repos: Vec::new(),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let clone1 = clone1_res.unwrap();
    assert_ne!(clone1.sandbox_id, src.sandbox_id);
    assert_eq!(clone1.state, SandboxState::Running);
    assert_eq!(clone1.backend, BackendKind::MicroVm);
    assert_eq!(clone1.memory_limit_mb, 512);
    assert_eq!(clone1.cpu_cores_limit, 2);
    assert_eq!(clone1.project_id, "proj-clone");
    assert_eq!(clone1.task_id.as_deref(), Some("eval-branch-1"));
    assert_eq!(clone1.qos_class, QoSClass::LS);
    assert_eq!(clone1.network_rules.get("pypi"), Some(&true));
    assert_eq!(
        runtime.clone_restore_mode(&clone1.sandbox_id),
        Some(SnapshotRestoreMode::Uffd)
    );

    let c1_id = clone1.sandbox_id.as_str();
    let (status, read_res) = send_json::<_, FileReadResponse>(
        &app,
        Method::POST,
        &format!("/v1/edge/sandboxes/{c1_id}/files/read"),
        Some(&FileReadRequest {
            path: "/workspace/checkpoint.txt".into(),
            offset: None,
            max_bytes: None,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(read_res.unwrap().decode_bytes().unwrap(), b"step-1-weights");

    let (status, exec_res) = send_json::<_, ExecResponse>(
        &app,
        Method::POST,
        &format!("/v1/edge/sandboxes/{c1_id}/exec"),
        Some(&ExecRequest {
            cmd: "echo cloned-ok".into(),
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(exec_res.unwrap().stdout, "cloned-ok\n");

    let (status, _) = send_json::<(), PauseResponse>(
        &app,
        Method::POST,
        &format!("/v1/edge/sandboxes/{c1_id}/pause"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = send_json::<(), ResumeResponse>(
        &app,
        Method::POST,
        &format!("/v1/edge/sandboxes/{c1_id}/resume"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Clone via `POST /v1/edge/sandboxes` using `from_snapshot_id` + `File` restore mode.
    let (status, clone2_res) = send_json::<_, SandboxInfo>(
        &app,
        Method::POST,
        routes::EDGE_SANDBOXES,
        Some(&CreateSandboxRequest {
            from_snapshot_id: Some("snap-full-v1".into()),
            snapshot_restore_mode: Some(SnapshotRestoreMode::File),
            project_id: Some("proj-clone-2".into()),
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let clone2 = clone2_res.unwrap();
    assert_eq!(clone2.backend, BackendKind::MicroVm);
    assert_eq!(clone2.memory_limit_mb, 512);
    assert_eq!(clone2.cpu_cores_limit, 2);
    assert_eq!(
        runtime.clone_restore_mode(&clone2.sandbox_id),
        Some(SnapshotRestoreMode::File)
    );

    let (status, exec2_res) = send_json::<_, ExecResponse>(
        &app,
        Method::POST,
        &format!("/v1/edge/sandboxes/{}/exec", clone2.sandbox_id),
        Some(&ExecRequest {
            cmd: "echo clone2-ok".into(),
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(exec2_res.unwrap().stdout, "clone2-ok\n");

    // Stopping source and cloned sandboxes releases all admission counters.
    for sid in [src.sandbox_id.as_str(), c1_id, clone2.sandbox_id.as_str()] {
        let (status, stop_res) = send_json::<(), StopSandboxResponse>(
            &app,
            Method::DELETE,
            &format!("/v1/edge/sandboxes/{sid}"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(stop_res.unwrap().state, SandboxState::Stopped);
    }
    let hb = edge.heartbeat_snapshot();
    assert_eq!(hb.active_sandboxes, 0);
    assert_eq!(hb.memory_used_mb, 0);
    assert!(
        hb.cached_snapshots.iter().any(|s| s == "snap-full-v1"),
        "heartbeat must advertise created full snapshot"
    );
    assert!(
        hb.cached_snapshots.iter().any(|s| s == "snap-diff-v2"),
        "heartbeat must advertise created diff snapshot"
    );

    let (status, stopped_snap) = send_json::<_, CreateSnapshotResponse>(
        &app,
        Method::POST,
        &format!("/v1/edge/sandboxes/{src_id}/snapshots"),
        Some(&CreateSnapshotRequest::default()),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(stopped_snap.unwrap_err().code, ErrorCode::NotFound);

    // Delete snapshot and verify subsequent GET, heartbeat, and clone reflect deletion.
    let (status, del_res) = send_json::<(), DeleteSnapshotResponse>(
        &app,
        Method::DELETE,
        "/v1/edge/snapshots/snap-diff-v2",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let del = del_res.unwrap();
    assert_eq!(del.snapshot_id, "snap-diff-v2");
    assert!(del.deleted);

    let hb_after_del = edge.heartbeat_snapshot();
    assert!(
        !hb_after_del
            .cached_snapshots
            .iter()
            .any(|s| s == "snap-diff-v2"),
        "deleted snapshot must be removed from heartbeat cached_snapshots"
    );
    assert!(
        hb_after_del
            .cached_snapshots
            .iter()
            .any(|s| s == "snap-full-v1"),
        "remaining snapshot must stay advertised in heartbeat cached_snapshots"
    );

    // Pre-existing snapshots on the runtime are discovered asynchronously by a restarted EdgeDaemon.
    let restarted_edge = EdgeDaemon::new(
        test_config(&temp, "edge-snap-restarted"),
        Arc::new(MockStorageProvider::default()),
        runtime.clone(),
    );
    restarted_edge.refresh_cached_snapshots().await;
    let restarted_hb = restarted_edge.heartbeat_snapshot();
    assert_eq!(
        restarted_hb.cached_snapshots,
        vec!["snap-full-v1".to_string()]
    );

    let (status, missing_get) =
        send_json::<(), SnapshotInfo>(&app, Method::GET, "/v1/edge/snapshots/snap-diff-v2", None)
            .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(missing_get.unwrap_err().code, ErrorCode::NotFound);

    let (status, missing_clone) = send_json::<_, SandboxInfo>(
        &app,
        Method::POST,
        "/v1/edge/snapshots/snap-diff-v2/clone",
        Some(&CloneSnapshotRequest::default()),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(missing_clone.unwrap_err().code, ErrorCode::NotFound);
}
