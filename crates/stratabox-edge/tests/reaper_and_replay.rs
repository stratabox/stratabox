//! TTL reaper, command-log idempotent replay, `pack_diff` heartbeat layer/group reporting,
//! and TCP listener singleflight/ephemeral-port integration tests.

mod common;
use axum::http::{Method, StatusCode};
use common::{send_json, test_config};
use std::sync::Arc;
use std::time::Duration;
use stratabox_edge::{EdgeConfig, EdgeDaemon};
use stratabox_proto::routes;
use stratabox_proto::{
    BackendKind, CreateSandboxRequest, EdgeHeartbeatSnapshot, ExecRequest, ExecResponse, LayerKind,
    MockSandboxRuntime, MockStorageProvider, PackDiffRequest, PackDiffResponse, SandboxInfo,
    SandboxRuntime, SandboxState,
};

#[tokio::test]
async fn ttl_reaper_stops_idle_sandbox_while_activity_resets_ttl() {
    let temp = tempfile::tempdir().unwrap();
    let mut cfg = test_config(&temp, "edge-ttl-01");
    cfg.ttl_check_interval = Duration::from_millis(30);
    // Keep health checks frequent to verify they do not reset `last_active_at_ms`.
    cfg.health_check_interval = Duration::from_millis(25);

    let storage = Arc::new(MockStorageProvider::default());
    let runtime = Arc::new(MockSandboxRuntime::default());
    let edge = EdgeDaemon::new(cfg, storage, runtime.clone());

    let idle_sbx = edge
        .create_sandbox(CreateSandboxRequest {
            ttl_running_stop: 1,
            ttl_max_lifetime: 60,
            ..Default::default()
        })
        .await
        .unwrap();

    let active_sbx = edge
        .create_sandbox(CreateSandboxRequest {
            ttl_running_stop: 1,
            ttl_max_lifetime: 60,
            ..Default::default()
        })
        .await
        .unwrap();

    for _ in 0..4 {
        tokio::time::sleep(Duration::from_millis(350)).await;
        let out = edge
            .exec(
                active_sbx.sandbox_id.as_str(),
                ExecRequest {
                    cmd: "echo keepalive".into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(out.stdout, "keepalive\n");
    }

    assert_eq!(
        edge.get_sandbox(idle_sbx.sandbox_id.as_str())
            .unwrap()
            .state,
        SandboxState::Stopped
    );
    assert!(!runtime.is_alive(&idle_sbx.sandbox_id).await.unwrap());

    assert_eq!(
        edge.get_sandbox(active_sbx.sandbox_id.as_str())
            .unwrap()
            .state,
        SandboxState::Running
    );
    assert_eq!(edge.heartbeat_snapshot().active_sandboxes, 1);

    let short_life = edge
        .create_sandbox(CreateSandboxRequest {
            ttl_running_stop: 0,
            ttl_max_lifetime: 1,
            ..Default::default()
        })
        .await
        .unwrap();
    edge.pause_sandbox(short_life.sandbox_id.as_str())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(1150)).await;
    assert_eq!(
        edge.get_sandbox(short_life.sandbox_id.as_str())
            .unwrap()
            .state,
        SandboxState::Stopped
    );

    edge.stop_sandbox(active_sbx.sandbox_id.as_str())
        .await
        .unwrap();
    assert_eq!(edge.heartbeat_snapshot().active_sandboxes, 0);
}

#[tokio::test]
async fn command_log_idempotent_replay_persists_across_pause_and_auto_resume() {
    let temp = tempfile::tempdir().unwrap();
    let cfg = test_config(&temp, "edge-replay-01");
    let storage = Arc::new(MockStorageProvider::default());
    let runtime = Arc::new(MockSandboxRuntime::default());
    let edge = EdgeDaemon::new(cfg, storage, runtime);
    let app = edge.router();

    let sbx = edge
        .create_sandbox(CreateSandboxRequest::default())
        .await
        .unwrap();
    let id = sbx.sandbox_id.as_str();

    let step1_req = ExecRequest {
        session_id: "rollout-sess".into(),
        cmd: "echo step-one-mutating".into(),
        rollout_id: Some("rollout-99".into()),
        step_seq: Some(1),
        idempotency_key: Some("k-001".into()),
        ..Default::default()
    };
    let (status, first) = send_json::<_, ExecResponse>(
        &app,
        Method::POST,
        &format!("/v1/edge/sandboxes/{id}/exec"),
        Some(&step1_req),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let first_out = first.unwrap();
    assert_eq!(first_out.stdout, "step-one-mutating\n");
    assert!(!first_out.replayed_from_log);

    // Pause sandbox, then replay step 1 with different `cmd` text under the same composite key.
    edge.pause_sandbox(id).await.unwrap();
    assert_eq!(edge.get_sandbox(id).unwrap().state, SandboxState::Paused);

    let mut replay_attempt = step1_req.clone();
    replay_attempt.cmd = "echo SHOULD_NOT_EXECUTE".into();

    let (status, replayed) = send_json::<_, ExecResponse>(
        &app,
        Method::POST,
        &format!("/v1/edge/sandboxes/{id}/exec"),
        Some(&replay_attempt),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let replayed_out = replayed.unwrap();
    assert!(replayed_out.replayed_from_log);
    assert_eq!(replayed_out.stdout, "step-one-mutating\n");
    assert_eq!(edge.get_sandbox(id).unwrap().state, SandboxState::Running);

    let step2_req = ExecRequest {
        session_id: "rollout-sess".into(),
        cmd: "echo step-two".into(),
        rollout_id: Some("rollout-99".into()),
        step_seq: Some(2),
        idempotency_key: Some("k-002".into()),
        ..Default::default()
    };
    let (_, step2_out) = send_json::<_, ExecResponse>(
        &app,
        Method::POST,
        &format!("/v1/edge/sandboxes/{id}/exec"),
        Some(&step2_req),
    )
    .await;
    let step2_out = step2_out.unwrap();
    assert!(!step2_out.replayed_from_log);
    assert_eq!(step2_out.stdout, "step-two\n");

    let log = edge.command_log(&sbx.sandbox_id).unwrap();
    assert_eq!(log.len(), 2);
    assert_eq!(log[0].step_seq, Some(1));
    assert_eq!(log[1].step_seq, Some(2));

    edge.stop_sandbox(id).await.unwrap();
}

#[tokio::test]
async fn pack_diff_updates_cached_layers_and_heartbeat_groups_sandboxes_accurately() {
    let temp = tempfile::tempdir().unwrap();
    let cfg = test_config(&temp, "edge-hb-01");
    let storage = Arc::new(MockStorageProvider::new(vec!["base/py312".into()]));
    let runtime = Arc::new(MockSandboxRuntime::default());
    let edge = EdgeDaemon::new(cfg, storage, runtime);
    let app = edge.router();

    let s1 = edge
        .create_sandbox(CreateSandboxRequest {
            backend: BackendKind::Container,
            memory_limit_mb: 1024,
            project_id: Some("proj-rl".into()),
            task_id: Some("swe-task-1".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    let s2 = edge
        .create_sandbox(CreateSandboxRequest {
            backend: BackendKind::Container,
            memory_limit_mb: 2048,
            project_id: Some("proj-rl".into()),
            task_id: Some("swe-task-1".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    let s3 = edge
        .create_sandbox(CreateSandboxRequest {
            backend: BackendKind::MicroVm,
            memory_limit_mb: 4096,
            project_id: Some("proj-sec".into()),
            task_id: None,
            ..Default::default()
        })
        .await
        .unwrap();

    let (status, packed_res) = send_json::<_, PackDiffResponse>(
        &app,
        Method::POST,
        &format!("/v1/edge/sandboxes/{}/pack_diff", s1.sandbox_id),
        Some(&PackDiffRequest {
            layer_kind: LayerKind::Workspace,
            layer_id: Some("ws/django-checkpoint:v1".into()),
            scrub_paths: vec!["/root/.secret".into()],
            scrub_builder_uid: Some(1001),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let packed = packed_res.unwrap();
    assert_eq!(packed.layer_id, "ws/django-checkpoint:v1");
    assert_eq!(packed.layer_kind, LayerKind::Workspace);

    let (status, hb_res) =
        send_json::<(), EdgeHeartbeatSnapshot>(&app, Method::GET, routes::EDGE_HEARTBEAT, None)
            .await;
    assert_eq!(status, StatusCode::OK);
    let hb = hb_res.unwrap();
    assert_eq!(hb.edge_id, "edge-hb-01");
    assert!(hb.healthy);
    assert_eq!(hb.active_sandboxes, 3);
    assert_eq!(hb.memory_used_mb, 1024 + 2048 + 4096);
    assert!(hb.cached_layers.contains(&"base/py312".to_string()));
    assert!(
        hb.cached_layers
            .contains(&"ws/django-checkpoint:v1".to_string()),
        "cached_layers missing packed layer: {:?}",
        hb.cached_layers
    );
    assert_eq!(
        hb.cached_layers
            .iter()
            .filter(|l| l.as_str() == "ws/django-checkpoint:v1")
            .count(),
        1
    );

    assert_eq!(hb.counts_by_group.len(), 2);
    let grp_a = hb
        .counts_by_group
        .iter()
        .find(|g| g.backend == BackendKind::Container)
        .unwrap();
    assert_eq!(grp_a.edge_id, "edge-hb-01");
    assert_eq!(grp_a.project_id, "proj-rl");
    assert_eq!(grp_a.task_id.as_deref(), Some("swe-task-1"));
    assert_eq!(grp_a.count, 2);

    let grp_b = hb
        .counts_by_group
        .iter()
        .find(|g| g.backend == BackendKind::MicroVm)
        .unwrap();
    assert_eq!(grp_b.edge_id, "edge-hb-01");
    assert_eq!(grp_b.project_id, "proj-sec");
    assert_eq!(grp_b.task_id, None);
    assert_eq!(grp_b.count, 1);

    edge.stop_sandbox(s1.sandbox_id.as_str()).await.unwrap();
    let hb_after = edge.heartbeat_snapshot();
    assert_eq!(hb_after.active_sandboxes, 2);
    assert_eq!(hb_after.memory_used_mb, 2048 + 4096);
    let grp_a_after = hb_after
        .counts_by_group
        .iter()
        .find(|g| g.backend == BackendKind::Container)
        .unwrap();
    assert_eq!(grp_a_after.count, 1);

    edge.stop_sandbox(s2.sandbox_id.as_str()).await.unwrap();
    edge.stop_sandbox(s3.sandbox_id.as_str()).await.unwrap();
    let hb_empty = edge.heartbeat_snapshot();
    assert_eq!(hb_empty.active_sandboxes, 0);
    assert_eq!(hb_empty.memory_used_mb, 0);
    assert!(hb_empty.counts_by_group.is_empty());
}

#[tokio::test]
async fn tcp_listener_serve_and_concurrent_singleflight_command_replay() {
    let temp = tempfile::tempdir().unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let mut cfg = test_config(&temp, "edge-tcp-01");
    cfg.listen_addr = addr;
    cfg.public_endpoint = format!("http://{addr}");

    let edge = EdgeDaemon::new(
        cfg,
        Arc::new(MockStorageProvider::default()),
        Arc::new(MockSandboxRuntime::default()),
    );
    let edge_runner = edge.clone();
    let server_task = tokio::spawn(async move {
        edge_runner.serve_with_listener(listener).await.unwrap();
    });

    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let base = format!("http://{addr}");

    let hz: serde_json::Value = client
        .get(format!("{base}/healthz"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(hz["status"], "ok");

    let created: SandboxInfo = client
        .post(format!("{base}{}", routes::EDGE_SANDBOXES))
        .json(&CreateSandboxRequest::default())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // 8 concurrent identical idempotent execs coalesce via per-key singleflight lock: 1 fresh, 7 replayed.
    let mut handles = Vec::new();
    for _ in 0..8 {
        let c = client.clone();
        let url = format!("{base}/v1/edge/sandboxes/{}/exec", created.sandbox_id);
        handles.push(tokio::spawn(async move {
            c.post(url)
                .json(&ExecRequest {
                    cmd: "echo singleflight".into(),
                    rollout_id: Some("r-sf".into()),
                    step_seq: Some(7),
                    idempotency_key: Some("idem-7".into()),
                    ..Default::default()
                })
                .send()
                .await
                .unwrap()
                .json::<ExecResponse>()
                .await
                .unwrap()
        }));
    }

    let mut fresh = 0usize;
    let mut replayed = 0usize;
    for h in handles {
        let r = h.await.unwrap();
        assert_eq!(r.stdout, "singleflight\n");
        if r.replayed_from_log {
            replayed += 1;
        } else {
            fresh += 1;
        }
    }
    assert_eq!(fresh, 1);
    assert_eq!(replayed, 7);
    assert_eq!(edge.command_log(&created.sandbox_id).unwrap().len(), 1);

    edge.stop_sandbox(created.sandbox_id.as_str())
        .await
        .unwrap();
    edge.shutdown();
    server_task.await.unwrap();
}

#[tokio::test]
async fn port_zero_listener_updates_default_public_endpoint_in_heartbeat() {
    let temp = tempfile::tempdir().unwrap();
    let mut cfg = EdgeConfig::new("edge-port0");
    cfg.listen_addr = "127.0.0.1:0".parse().unwrap();
    cfg.runtime_base_dir = temp.path().join("runtime");

    let listener = tokio::net::TcpListener::bind(cfg.listen_addr)
        .await
        .unwrap();
    let bound_addr = listener.local_addr().unwrap();
    assert_ne!(bound_addr.port(), 19001);

    let edge = EdgeDaemon::new(
        cfg,
        Arc::new(MockStorageProvider::default()),
        Arc::new(MockSandboxRuntime::default()),
    );
    let edge_srv = edge.clone();
    let srv = tokio::spawn(async move {
        edge_srv.serve_with_listener(listener).await.unwrap();
    });

    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let hb: EdgeHeartbeatSnapshot = client
        .get(format!("http://{bound_addr}{}", routes::EDGE_HEARTBEAT))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(hb.endpoint, format!("http://{bound_addr}"));

    edge.shutdown();
    srv.await.unwrap();
}
