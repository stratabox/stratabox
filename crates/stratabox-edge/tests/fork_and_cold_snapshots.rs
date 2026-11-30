//! Integration tests for cross-node chunked snapshots, sandbox branching (`fork`), and snapshot I/O admission on `EdgeDaemon`:
//! 1. Cross-node 256 KiB chunked snapshot push/pull (both zero-config Peer-Edge HTTP `Range`
//!    and native S3 AWS SigV4 HTTP `Range`), proving:
//!    - 1st clone on cold `edge-02` boots immediately in `UFFD` mode (`restore_mode = Some("uffd")`),
//!    - background singleflight materialization writes the local template atomically, and
//!    - 2nd clone on `edge-02` switches to `File` (`MAP_PRIVATE`) mode (`restore_mode = Some("file")`).
//! 2. First-class `POST /v1/edge/sandboxes/{id}/fork` (`count: 8`), proving parent state + live
//!    session preservation, independent child isolation across all 8 branches, incremental `Diff`
//!    capture on subsequent forks, and `1..=128` count validation.
//! 3. Heavy-I/O bounded semaphore (`max_concurrent_snapshots`) smoothing 36 concurrent `pause` +
//!    `create_snapshot` operations without dropping a single request, plus Prometheus metrics.

mod common;

use async_trait::async_trait;
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, Method, StatusCode};
use axum::response::Response;
use axum::routing::put;
use axum::Router;
use common::{send_json, test_config};
use futures::future::join_all;
use parking_lot::Mutex;
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use stratabox_edge::EdgeDaemon;
use stratabox_proto::routes;
use stratabox_proto::{
    AetherEndpoint, ApiResult, BackendKind, BoxedAetherStream, CloneSnapshotRequest,
    CloseSessionResponse, CreateSandboxRequest, CreateSnapshotRequest, CreateSnapshotResponse,
    ErrorCode, ExecRequest, ExecResponse, FileReadRequest, FileReadResponse, FileWriteRequest,
    FileWriteResponse, FnCallInvokeRequest, FnCallInvokeResponse, ForkSandboxRequest,
    ForkSandboxResponse, MockSandboxRuntime, MockStorageProvider, MountedRootfs, PauseMetrics,
    PauseResponse, RemoteSnapshotS3Config, ResumeMetrics, SandboxId, SandboxInfo, SandboxRuntime,
    SandboxSpawnSpec, SandboxState, SnapshotInfo, SnapshotKind, SnapshotRestoreMode,
    SpawnedSandbox, HEADER_SNAPSHOT_SOURCE,
};

#[tokio::test]
async fn cross_edge_peer_http_cold_uffd_then_background_materialized_file_clone() {
    let temp1 = tempfile::tempdir().unwrap();
    let temp2 = tempfile::tempdir().unwrap();

    let mut cfg1 = test_config(&temp1, "edge-peer-01");
    cfg1.max_sandboxes = 8;
    cfg1.ttl_check_interval = Duration::ZERO;
    cfg1.health_check_interval = Duration::ZERO;

    let mut cfg2 = test_config(&temp2, "edge-peer-02");
    cfg2.max_sandboxes = 8;
    cfg2.ttl_check_interval = Duration::ZERO;
    cfg2.health_check_interval = Duration::ZERO;

    let edge1 = EdgeDaemon::new(
        cfg1,
        Arc::new(MockStorageProvider::default()),
        Arc::new(MockSandboxRuntime::default()),
    );
    let edge2 = EdgeDaemon::new(
        cfg2,
        Arc::new(MockStorageProvider::default()),
        Arc::new(MockSandboxRuntime::default()),
    );

    let l1 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr1 = l1.local_addr().unwrap();
    let e1_srv = edge1.clone();
    let _t1 = tokio::spawn(async move {
        let _ = e1_srv.serve_with_listener(l1).await;
    });

    let l2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = l2.local_addr().unwrap();
    let e2_srv = edge2.clone();
    let _t2 = tokio::spawn(async move {
        let _ = e2_srv.serve_with_listener(l2).await;
    });

    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let url1 = format!("http://{addr1}");
    let url2 = format!("http://{addr2}");

    // 1) Create parent MicroVM on `edge-peer-01`, write workspace file + stateful session variable.
    let parent: SandboxInfo = client
        .post(format!("{url1}{}", routes::EDGE_SANDBOXES))
        .json(&CreateSandboxRequest {
            backend: BackendKind::MicroVm,
            memory_limit_mb: 256,
            cpu_cores_limit: 2,
            project_id: Some("proj-cross-edge".into()),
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

    client
        .post(format!(
            "{url1}/v1/edge/sandboxes/{}/files/write",
            parent.sandbox_id
        ))
        .json(&FileWriteRequest::from_bytes(
            "/workspace/model.ckpt",
            b"epoch-42-weights",
        ))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    let sess_exec: ExecResponse = client
        .post(format!(
            "{url1}/v1/edge/sandboxes/{}/exec",
            parent.sandbox_id
        ))
        .json(&ExecRequest {
            cmd: "export REPL_TOKEN=live-vm-mem-99".into(),
            session_id: "py-repl".into(),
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
    assert_eq!(sess_exec.exit_code, 0);

    // 2) Capture snapshot `snap-cross-v1` on `edge-peer-01`.
    let snap_resp: CreateSnapshotResponse = client
        .post(format!(
            "{url1}/v1/edge/sandboxes/{}/snapshots",
            parent.sandbox_id
        ))
        .json(&CreateSnapshotRequest {
            snapshot_id: Some("snap-cross-v1".into()),
            snapshot_kind: SnapshotKind::Full,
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
    assert_eq!(snap_resp.snapshot.snapshot_id, "snap-cross-v1");
    assert!(
        !edge2
            .heartbeat_snapshot()
            .cached_snapshots
            .contains(&"snap-cross-v1".to_string()),
        "cold edge-02 must NOT have snap-cross-v1 cached initially"
    );

    // 3) 1st clone on cold `edge-peer-02` (`SnapshotRestoreMode::Auto` + `x-stratabox-snapshot-source`):
    //    must immediately boot in `UFFD` mode (`restore_mode == Some("uffd")`).
    let clone1: SandboxInfo = client
        .post(format!("{url2}/v1/edge/snapshots/snap-cross-v1/clone"))
        .header(HEADER_SNAPSHOT_SOURCE, &url1)
        .json(&CloneSnapshotRequest {
            restore_mode: SnapshotRestoreMode::Auto,
            project_id: Some("proj-cross-edge".into()),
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
    assert_eq!(clone1.edge_id, "edge-peer-02");
    assert_eq!(
        clone1.restore_mode.as_deref(),
        Some("uffd"),
        "1st clone on cold edge-02 must report restore_mode = Some(\"uffd\")"
    );

    // Verify 1st cold UFFD clone preserved both `/workspace/model.ckpt` and live session state.
    let read1: FileReadResponse = client
        .post(format!(
            "{url2}/v1/edge/sandboxes/{}/files/read",
            clone1.sandbox_id
        ))
        .json(&FileReadRequest {
            path: "/workspace/model.ckpt".into(),
            offset: None,
            max_bytes: None,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(read1.decode_bytes().unwrap(), b"epoch-42-weights");

    let close_c1: CloseSessionResponse = client
        .post(format!(
            "{url2}/v1/edge/sandboxes/{}/sessions/py-repl/close",
            clone1.sandbox_id
        ))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        close_c1.closed,
        "1st cold UFFD clone must preserve live py-repl session from parent"
    );

    // 4) Wait for background local materialization on `edge-peer-02` to finish.
    edge2.wait_snapshot_materialized("snap-cross-v1").await;
    assert!(
        edge2
            .heartbeat_snapshot()
            .cached_snapshots
            .contains(&"snap-cross-v1".to_string()),
        "background materialization must register snap-cross-v1 in edge-02 cached_snapshots"
    );

    // 5) 2nd clone on now-warm `edge-peer-02` (`SnapshotRestoreMode::Auto`, even without source header):
    //    must automatically switch to `File` (`MAP_PRIVATE`) mode (`restore_mode == Some("file")`).
    let clone2: SandboxInfo = client
        .post(format!("{url2}/v1/edge/snapshots/snap-cross-v1/clone"))
        .json(&CloneSnapshotRequest {
            restore_mode: SnapshotRestoreMode::Auto,
            project_id: Some("proj-cross-edge".into()),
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
    assert_eq!(clone2.edge_id, "edge-peer-02");
    assert_eq!(
        clone2.restore_mode.as_deref(),
        Some("file"),
        "2nd clone after background materialization must report restore_mode = Some(\"file\")"
    );

    edge1.shutdown();
    edge2.shutdown();
}

#[derive(Clone, Default)]
struct MockS3State {
    objects: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    put_count: Arc<AtomicUsize>,
    range_get_count: Arc<AtomicUsize>,
}

async fn mock_s3_put(
    State(st): State<MockS3State>,
    headers: HeaderMap,
    Path((bucket, key)): Path<(String, String)>,
    body: axum::body::Bytes,
) -> StatusCode {
    let has_sigv4 = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s.starts_with("AWS4-HMAC-SHA256 Credential="));
    if !has_sigv4 || !headers.contains_key("x-amz-date") {
        return StatusCode::FORBIDDEN;
    }
    st.objects.lock().insert(format!("{bucket}/{key}"), body.to_vec());
    st.put_count.fetch_add(1, Ordering::Relaxed);
    StatusCode::OK
}

async fn mock_s3_get(
    State(st): State<MockS3State>,
    headers: HeaderMap,
    Path((bucket, key)): Path<(String, String)>,
) -> Response {
    let has_sigv4 = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s.starts_with("AWS4-HMAC-SHA256 Credential="));
    if !has_sigv4 || !headers.contains_key("x-amz-date") {
        let mut r = Response::new(Body::empty());
        *r.status_mut() = StatusCode::FORBIDDEN;
        return r;
    }
    let guard = st.objects.lock();
    let Some(data) = guard.get(&format!("{bucket}/{key}")) else {
        let mut r = Response::new(Body::empty());
        *r.status_mut() = StatusCode::NOT_FOUND;
        return r;
    };
    if let Some(raw_range) = headers.get(header::RANGE).and_then(|v| v.to_str().ok()) {
        st.range_get_count.fetch_add(1, Ordering::Relaxed);
        let spec = raw_range.strip_prefix("bytes=").unwrap();
        let (s_str, e_str) = spec.split_once('-').unwrap();
        let s: usize = s_str.parse().unwrap();
        let e: usize = e_str
            .parse::<usize>()
            .unwrap()
            .min(data.len().saturating_sub(1));
        let slice = if data.is_empty() || s >= data.len() {
            Vec::new()
        } else {
            data[s..=e].to_vec()
        };
        let mut r = Response::new(Body::from(slice));
        *r.status_mut() = StatusCode::PARTIAL_CONTENT;
        return r;
    }
    let mut r = Response::new(Body::from(data.clone()));
    *r.status_mut() = StatusCode::OK;
    r
}

#[tokio::test]
async fn cross_edge_s3_sigv4_push_and_cold_uffd_to_file_transition() {
    let s3_state = MockS3State::default();
    let s3_app = Router::new()
        .route("/{bucket}/{*key}", put(mock_s3_put).get(mock_s3_get))
        .with_state(s3_state.clone());
    let s3_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let s3_addr = s3_listener.local_addr().unwrap();
    let _s3_task = tokio::spawn(async move {
        let _ = axum::serve(s3_listener, s3_app).await;
    });

    let s3_cfg = RemoteSnapshotS3Config {
        endpoint: format!("http://{s3_addr}"),
        bucket: "edge-snapshots".into(),
        prefix: "prod".into(),
        region: "us-east-1".into(),
        access_key: "minio-ak".into(),
        secret_key: "minio-sk".into(),
        path_style: true,
    };

    let temp1 = tempfile::tempdir().unwrap();
    let temp2 = tempfile::tempdir().unwrap();
    let mut cfg1 = test_config(&temp1, "edge-s3-01");
    cfg1.snapshot_s3 = Some(s3_cfg.clone());
    cfg1.ttl_check_interval = Duration::ZERO;
    cfg1.health_check_interval = Duration::ZERO;

    let mut cfg2 = test_config(&temp2, "edge-s3-02");
    cfg2.snapshot_s3 = Some(s3_cfg);
    cfg2.ttl_check_interval = Duration::ZERO;
    cfg2.health_check_interval = Duration::ZERO;

    let edge1 = EdgeDaemon::new(
        cfg1,
        Arc::new(MockStorageProvider::default()),
        Arc::new(MockSandboxRuntime::default()),
    );
    let edge2 = EdgeDaemon::new(
        cfg2,
        Arc::new(MockStorageProvider::default()),
        Arc::new(MockSandboxRuntime::default()),
    );
    let app1 = edge1.router();
    let app2 = edge2.router();

    let (status, src) = send_json::<_, SandboxInfo>(
        &app1,
        Method::POST,
        routes::EDGE_SANDBOXES,
        Some(&CreateSandboxRequest {
            backend: BackendKind::MicroVm,
            memory_limit_mb: 256,
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let src = src.unwrap();

    send_json::<_, FileWriteResponse>(
        &app1,
        Method::POST,
        &format!("/v1/edge/sandboxes/{}/files/write", src.sandbox_id),
        Some(&FileWriteRequest::from_bytes(
            "/workspace/s3.txt",
            b"pushed-via-sigv4",
        )),
    )
    .await
    .1
    .unwrap();

    // `create_snapshot` on `edge-s3-01` automatically pushes 256 KiB chunks + manifest to S3.
    let (status, snap_res) = send_json::<_, CreateSnapshotResponse>(
        &app1,
        Method::POST,
        &format!("/v1/edge/sandboxes/{}/snapshots", src.sandbox_id),
        Some(&CreateSnapshotRequest {
            snapshot_id: Some("snap-s3-auto-1".into()),
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(snap_res.unwrap().snapshot.snapshot_id, "snap-s3-auto-1");
    assert!(
        s3_state.put_count.load(Ordering::Relaxed) >= 2,
        "expected SigV4 S3 PUT uploads for mem.blob + chunk_manifest.json"
    );

    // 1st clone on cold `edge-s3-02` (with no peer header — pulls purely from S3) -> `"uffd"`.
    let (status, c1) = send_json::<_, SandboxInfo>(
        &app2,
        Method::POST,
        "/v1/edge/snapshots/snap-s3-auto-1/clone",
        Some(&CloneSnapshotRequest {
            restore_mode: SnapshotRestoreMode::Auto,
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let c1 = c1.unwrap();
    assert_eq!(c1.restore_mode.as_deref(), Some("uffd"));
    assert!(s3_state.range_get_count.load(Ordering::Relaxed) >= 1);

    let (_, read_res) = send_json::<_, FileReadResponse>(
        &app2,
        Method::POST,
        &format!("/v1/edge/sandboxes/{}/files/read", c1.sandbox_id),
        Some(&FileReadRequest {
            path: "/workspace/s3.txt".into(),
            offset: None,
            max_bytes: None,
        }),
    )
    .await;
    assert_eq!(read_res.unwrap().decode_bytes().unwrap(), b"pushed-via-sigv4");

    // Wait for background local materialization, then verify 2nd clone switches to `"file"`.
    edge2.wait_snapshot_materialized("snap-s3-auto-1").await;
    let (status, c2) = send_json::<_, SandboxInfo>(
        &app2,
        Method::POST,
        "/v1/edge/snapshots/snap-s3-auto-1/clone",
        Some(&CloneSnapshotRequest {
            restore_mode: SnapshotRestoreMode::Auto,
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(c2.unwrap().restore_mode.as_deref(), Some("file"));
}

#[tokio::test]
async fn sandbox_fork_8_parallel_universes_preserves_parent_and_isolates_mutations() {
    let temp = tempfile::tempdir().unwrap();
    let mut cfg = test_config(&temp, "edge-fork-01");
    cfg.max_sandboxes = 20;
    cfg.memory_capacity_mb = 32 * 1024;
    cfg.ttl_check_interval = Duration::ZERO;
    cfg.health_check_interval = Duration::ZERO;

    let edge = EdgeDaemon::new(
        cfg,
        Arc::new(MockStorageProvider::default()),
        Arc::new(MockSandboxRuntime::default()),
    );
    let app = edge.router();

    let (_, parent_res) = send_json::<_, SandboxInfo>(
        &app,
        Method::POST,
        routes::EDGE_SANDBOXES,
        Some(&CreateSandboxRequest {
            backend: BackendKind::MicroVm,
            memory_limit_mb: 256,
            cpu_cores_limit: 1,
            project_id: Some("proj-mcts".into()),
            ..Default::default()
        }),
    )
    .await;
    let parent = parent_res.unwrap();
    let pid = parent.sandbox_id.as_str();

    // Validate `1..=128` bounds on `ForkSandboxRequest.count`.
    for bad_count in [0usize, 129usize] {
        let (st, err) = send_json::<_, ForkSandboxResponse>(
            &app,
            Method::POST,
            &format!("/v1/edge/sandboxes/{pid}/fork"),
            Some(&ForkSandboxRequest {
                count: bad_count,
                ..Default::default()
            }),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        assert_eq!(err.unwrap_err().code, ErrorCode::InvalidArgument);
    }

    // Seed parent filesystem + stateful REPL session.
    send_json::<_, FileWriteResponse>(
        &app,
        Method::POST,
        &format!("/v1/edge/sandboxes/{pid}/files/write"),
        Some(&FileWriteRequest::from_bytes(
            "/workspace/board_state.txt",
            b"root-position",
        )),
    )
    .await
    .1
    .unwrap();

    send_json::<_, ExecResponse>(
        &app,
        Method::POST,
        &format!("/v1/edge/sandboxes/{pid}/exec"),
        Some(&ExecRequest {
            cmd: "export ROLLOUT_BRANCH=parent-seed".into(),
            session_id: "mcts-repl".into(),
            ..Default::default()
        }),
    )
    .await
    .1
    .unwrap();

    // Fork 8 child sandboxes in a single call.
    let (status, fork_res) = send_json::<_, ForkSandboxResponse>(
        &app,
        Method::POST,
        &format!("/v1/edge/sandboxes/{pid}/fork"),
        Some(&ForkSandboxRequest {
            count: 8,
            restore_mode: SnapshotRestoreMode::Auto,
            ttl_secs: Some(900),
            auto_pause_idle_secs: Some(120),
            labels: BTreeMap::from([("tree".into(), "rollout-1".into())]),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let fork_out = fork_res.unwrap();
    assert_eq!(fork_out.parent_id, pid);
    assert_eq!(fork_out.sandboxes.len(), 8);
    assert_eq!(edge.get_sandbox(pid).unwrap().state, SandboxState::Running);

    // Mutate each of the 8 branches independently and verify zero cross-talk.
    for (idx, child) in fork_out.sandboxes.iter().enumerate() {
        assert_eq!(child.state, SandboxState::Running);
        assert_eq!(child.ttl_running_stop, 900);
        assert_eq!(child.idle_auto_pause_ms, Some(120_000));
        assert_eq!(child.restore_mode.as_deref(), Some("file"));

        let cid = child.sandbox_id.as_str();
        let (_, init_file) = send_json::<_, FileReadResponse>(
            &app,
            Method::POST,
            &format!("/v1/edge/sandboxes/{cid}/files/read"),
            Some(&FileReadRequest {
                path: "/workspace/board_state.txt".into(),
                offset: None,
                max_bytes: None,
            }),
        )
        .await;
        assert_eq!(init_file.unwrap().decode_bytes().unwrap(), b"root-position");

        // Verify inherited live `mcts-repl` session exists independently in branch `idx`
        // (closing it in child `idx` returns `closed = true` without closing siblings or parent).
        let (_, closed_sess) = send_json::<(), CloseSessionResponse>(
            &app,
            Method::POST,
            &format!("/v1/edge/sandboxes/{cid}/sessions/mcts-repl/close"),
            None,
        )
        .await;
        assert!(
            closed_sess.unwrap().closed,
            "child universe {idx} must inherit live mcts-repl session independently"
        );

        // Write divergent file & spawn universe-specific session in branch `idx`.
        send_json::<_, FileWriteResponse>(
            &app,
            Method::POST,
            &format!("/v1/edge/sandboxes/{cid}/files/write"),
            Some(&FileWriteRequest::from_bytes(
                "/workspace/board_state.txt",
                format!("universe-{idx}").as_bytes(),
            )),
        )
        .await
        .1
        .unwrap();

        send_json::<_, ExecResponse>(
            &app,
            Method::POST,
            &format!("/v1/edge/sandboxes/{cid}/exec"),
            Some(&ExecRequest {
                cmd: format!("echo branch-{idx}"),
                session_id: format!("sess-u{idx}"),
                ..Default::default()
            }),
        )
        .await
        .1
        .unwrap();
    }

    // Re-read all 8 branches and parent to prove complete isolation.
    for (idx, child) in fork_out.sandboxes.iter().enumerate() {
        let cid = child.sandbox_id.as_str();
        let (_, f_out) = send_json::<_, FileReadResponse>(
            &app,
            Method::POST,
            &format!("/v1/edge/sandboxes/{cid}/files/read"),
            Some(&FileReadRequest {
                path: "/workspace/board_state.txt".into(),
                offset: None,
                max_bytes: None,
            }),
        )
        .await;
        assert_eq!(
            f_out.unwrap().decode_bytes().unwrap(),
            format!("universe-{idx}").as_bytes()
        );

        // Sibling session `sess-u{(idx+1)%8}` must not exist in branch `idx`.
        let other_idx = (idx + 1) % 8;
        let (_, sibling_close) = send_json::<(), CloseSessionResponse>(
            &app,
            Method::POST,
            &format!("/v1/edge/sandboxes/{cid}/sessions/sess-u{other_idx}/close"),
            None,
        )
        .await;
        assert!(!sibling_close.unwrap().closed);
    }

    // Parent's original `mcts-repl` session is still alive even after all 8 children closed theirs.
    let (_, parent_sess_check) = send_json::<(), CloseSessionResponse>(
        &app,
        Method::POST,
        &format!("/v1/edge/sandboxes/{pid}/sessions/mcts-repl/close"),
        None,
    )
    .await;
    assert!(
        parent_sess_check.unwrap().closed,
        "parent mcts-repl session must remain alive after children close theirs"
    );

    let (_, parent_file) = send_json::<_, FileReadResponse>(
        &app,
        Method::POST,
        &format!("/v1/edge/sandboxes/{pid}/files/read"),
        Some(&FileReadRequest {
            path: "/workspace/board_state.txt".into(),
            offset: None,
            max_bytes: None,
        }),
    )
    .await;
    assert_eq!(
        parent_file.unwrap().decode_bytes().unwrap(),
        b"root-position",
        "parent universe must remain untouched by child mutations"
    );

    // Second fork on the same parent automatically captures an incremental `Diff` snapshot.
    let (st2, fork2) = send_json::<_, ForkSandboxResponse>(
        &app,
        Method::POST,
        &format!("/v1/edge/sandboxes/{pid}/fork"),
        Some(&ForkSandboxRequest {
            count: 2,
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(st2, StatusCode::OK);
    let fork2 = fork2.unwrap();
    let snap2_meta = edge.get_snapshot(&fork2.snapshot_id).await.unwrap();
    assert_eq!(snap2_meta.snapshot_kind, SnapshotKind::Diff);
    assert_eq!(
        snap2_meta.parent_snapshot_id.as_deref(),
        Some(fork_out.snapshot_id.as_str())
    );
}

struct SlowHeavyIoRuntime {
    inner: MockSandboxRuntime,
    io_delay: Duration,
    active_io: AtomicUsize,
    peak_io: AtomicUsize,
}

impl SlowHeavyIoRuntime {
    fn new(io_delay: Duration) -> Self {
        Self {
            inner: MockSandboxRuntime::default(),
            io_delay,
            active_io: AtomicUsize::new(0),
            peak_io: AtomicUsize::new(0),
        }
    }

    fn enter_io(&self) {
        let cur = self.active_io.fetch_add(1, Ordering::SeqCst) + 1;
        let mut prev = self.peak_io.load(Ordering::SeqCst);
        while cur > prev {
            match self.peak_io.compare_exchange_weak(
                prev,
                cur,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => break,
                Err(actual) => prev = actual,
            }
        }
    }

    fn exit_io(&self) {
        self.active_io.fetch_sub(1, Ordering::SeqCst);
    }
}

#[async_trait]
impl SandboxRuntime for SlowHeavyIoRuntime {
    fn supported_backends(&self) -> Vec<BackendKind> {
        self.inner.supported_backends()
    }
    fn hardware_tags(&self) -> Vec<String> {
        self.inner.hardware_tags()
    }
    async fn spawn(
        &self,
        spec: &SandboxSpawnSpec,
        rootfs: &MountedRootfs,
    ) -> ApiResult<SpawnedSandbox> {
        self.inner.spawn(spec, rootfs).await
    }
    async fn connect_aether(
        &self,
        sandbox_id: &SandboxId,
        endpoint: &AetherEndpoint,
    ) -> ApiResult<BoxedAetherStream> {
        self.inner.connect_aether(sandbox_id, endpoint).await
    }
    async fn is_alive(&self, sandbox_id: &SandboxId) -> ApiResult<bool> {
        self.inner.is_alive(sandbox_id).await
    }
    async fn pause(&self, sandbox_id: &SandboxId) -> ApiResult<PauseMetrics> {
        self.enter_io();
        tokio::time::sleep(self.io_delay).await;
        let res = self.inner.pause(sandbox_id).await;
        self.exit_io();
        res
    }
    async fn resume(&self, sandbox_id: &SandboxId) -> ApiResult<ResumeMetrics> {
        self.inner.resume(sandbox_id).await
    }
    async fn update_network_rules(
        &self,
        sandbox_id: &SandboxId,
        rules: &BTreeMap<String, bool>,
        custom_allowlist: &[String],
    ) -> ApiResult<()> {
        self.inner
            .update_network_rules(sandbox_id, rules, custom_allowlist)
            .await
    }
    async fn stop(&self, sandbox_id: &SandboxId) -> ApiResult<()> {
        self.inner.stop(sandbox_id).await
    }
    async fn invoke_fncall(&self, req: &FnCallInvokeRequest) -> ApiResult<FnCallInvokeResponse> {
        self.inner.invoke_fncall(req).await
    }
    async fn create_snapshot(
        &self,
        sandbox_id: &SandboxId,
        req: &CreateSnapshotRequest,
    ) -> ApiResult<SnapshotInfo> {
        self.enter_io();
        tokio::time::sleep(self.io_delay).await;
        let res = self.inner.create_snapshot(sandbox_id, req).await;
        self.exit_io();
        res
    }
    async fn list_snapshots(&self) -> ApiResult<Vec<SnapshotInfo>> {
        self.inner.list_snapshots().await
    }
    async fn get_snapshot(&self, snapshot_id: &str) -> ApiResult<SnapshotInfo> {
        self.inner.get_snapshot(snapshot_id).await
    }
    async fn delete_snapshot(&self, snapshot_id: &str) -> ApiResult<()> {
        self.inner.delete_snapshot(snapshot_id).await
    }
}

#[tokio::test]
async fn heavy_io_semaphore_bounds_36_concurrent_pause_and_snapshot_calls() {
    let temp = tempfile::tempdir().unwrap();
    let mut cfg = test_config(&temp, "edge-sem-01");
    cfg.max_sandboxes = 64;
    cfg.memory_capacity_mb = 64 * 1024;
    cfg.max_concurrent_snapshots = 3;
    cfg.ttl_check_interval = Duration::ZERO;
    cfg.health_check_interval = Duration::ZERO;

    let runtime = Arc::new(SlowHeavyIoRuntime::new(Duration::from_millis(25)));
    let edge = EdgeDaemon::new(
        cfg,
        Arc::new(MockStorageProvider::default()),
        runtime.clone(),
    );
    let app = edge.router();

    let mut pause_ids = Vec::with_capacity(18);
    let mut snap_ids = Vec::with_capacity(18);
    for i in 0..36 {
        let (st, res) = send_json::<_, SandboxInfo>(
            &app,
            Method::POST,
            routes::EDGE_SANDBOXES,
            Some(&CreateSandboxRequest {
                backend: BackendKind::MicroVm,
                memory_limit_mb: 128,
                ..Default::default()
            }),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let id = res.unwrap().sandbox_id.to_string();
        if i < 18 {
            pause_ids.push(id);
        } else {
            snap_ids.push(id);
        }
    }

    // Fire all 36 heavy-I/O requests simultaneously (18 pauses + 18 snapshot captures).
    let pause_futs = pause_ids.iter().map(|id| {
        let app = app.clone();
        let uri = format!("/v1/edge/sandboxes/{id}/pause");
        async move {
            let (st, res) = send_json::<(), PauseResponse>(&app, Method::POST, &uri, None).await;
            assert_eq!(st, StatusCode::OK, "pause failed: {res:?}");
        }
    });
    let snap_futs = snap_ids.iter().enumerate().map(|(idx, id)| {
        let app = app.clone();
        let uri = format!("/v1/edge/sandboxes/{id}/snapshots");
        async move {
            let (st, res) = send_json::<_, CreateSnapshotResponse>(
                &app,
                Method::POST,
                &uri,
                Some(&CreateSnapshotRequest {
                    snapshot_id: Some(format!("snap-sem-{idx}")),
                    ..Default::default()
                }),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "snapshot failed: {res:?}");
        }
    });

    let (_, _) = tokio::join!(join_all(pause_futs), join_all(snap_futs));

    let runtime_peak = runtime.peak_io.load(Ordering::SeqCst);
    assert!(
        runtime_peak <= 3,
        "runtime concurrent heavy-I/O ({runtime_peak}) exceeded max_concurrent_snapshots (3)!"
    );
    assert!(
        runtime_peak >= 2,
        "expected concurrent saturation up to semaphore bound, got peak {runtime_peak}"
    );
    assert!(edge.snapshot_io_peak_in_flight() <= 3);
    assert_eq!(edge.snapshot_io_in_flight(), 0);

    let prom = edge.render_prometheus_metrics();
    assert!(
        prom.contains(r#"stratabox_edge_snapshot_io_max_concurrency{edge_id="edge-sem-01"} 3"#)
    );
    assert!(
        prom.contains(r#"stratabox_edge_snapshot_io_acquired_total{edge_id="edge-sem-01"} 36"#)
    );
    assert!(prom.contains(r#"stratabox_edge_snapshot_io_in_flight{edge_id="edge-sem-01"} 0"#));
}
