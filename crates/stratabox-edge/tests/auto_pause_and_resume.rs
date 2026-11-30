//! Idle auto-pause, transparent auto-resume across non-exec routes, and pause/resume
//! response header and GiB-hour savings telemetry tests.

mod common;
use async_trait::async_trait;
use axum::http::{Method, StatusCode};
use common::{send_json, send_json_with_headers, test_config, InstrumentedRuntime};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;
use stratabox_edge::EdgeDaemon;
use stratabox_proto::{
    AetherEndpoint, ApiResult, BackendKind, BoxedAetherStream, CloseSessionResponse,
    CreateSandboxRequest, ExecRequest, ExecResponse, FileReadRequest, FileReadResponse,
    FileStatRequest, FileStatResponse, FileWriteRequest, FileWriteResponse, FnCallInvokeRequest,
    FnCallInvokeResponse, MockSandboxRuntime, MockStorageProvider, MountedRootfs, PauseMetrics,
    ResumeMetrics, SandboxId, SandboxRuntime, SandboxSpawnSpec, SandboxState, SpawnedSandbox,
    StreamPollRequest, StreamPollResponse, StreamStartRequest, StreamStartResponse,
    HEADER_AUTO_RESUMED, HEADER_AUTO_RESUME_MS,
};

#[tokio::test]
async fn paused_auto_resumes_for_stream_file_ops_and_session_close() {
    let temp = tempfile::tempdir().unwrap();
    let cfg = test_config(&temp, "edge-pause-all");
    let storage = Arc::new(MockStorageProvider::default());
    let runtime = Arc::new(InstrumentedRuntime::new(Duration::ZERO));
    let edge = EdgeDaemon::new(cfg, storage, runtime.clone());
    let app = edge.router();

    let sbx = edge
        .create_sandbox(CreateSandboxRequest {
            backend: BackendKind::MicroVm,
            ..Default::default()
        })
        .await
        .unwrap();
    let id = sbx.sandbox_id.as_str();

    edge.pause_sandbox(id).await.unwrap();
    let (st, _) = send_json::<_, FileWriteResponse>(
        &app,
        Method::POST,
        &format!("/v1/edge/sandboxes/{id}/files/write"),
        Some(&FileWriteRequest::from_bytes("/tmp/auto.txt", b"hello")),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(edge.get_sandbox(id).unwrap().state, SandboxState::Running);

    edge.pause_sandbox(id).await.unwrap();
    let (st, rd) = send_json::<_, FileReadResponse>(
        &app,
        Method::POST,
        &format!("/v1/edge/sandboxes/{id}/files/read"),
        Some(&FileReadRequest {
            path: "/tmp/auto.txt".into(),
            offset: None,
            max_bytes: None,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rd.unwrap().decode_bytes().unwrap(), b"hello");

    edge.pause_sandbox(id).await.unwrap();
    let (st, started) = send_json::<_, StreamStartResponse>(
        &app,
        Method::POST,
        &format!("/v1/edge/sandboxes/{id}/stream/start"),
        Some(&StreamStartRequest {
            session_id: "s1".into(),
            cmd: "sh".into(),
            cwd: None,
            env: BTreeMap::new(),
            user: None,
            pty: false,
            max_output_bytes: 4096,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let stream_id = started.unwrap().stream_id;

    edge.pause_sandbox(id).await.unwrap();
    let (st, polled) = send_json::<_, StreamPollResponse>(
        &app,
        Method::POST,
        &format!("/v1/edge/sandboxes/{id}/stream/poll"),
        Some(&StreamPollRequest {
            stream_id,
            after_seq: None,
            wait_ms: Some(10),
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(polled.unwrap().done);

    edge.exec(
        id,
        ExecRequest {
            session_id: "s1".into(),
            cmd: "echo hi".into(),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    edge.pause_sandbox(id).await.unwrap();
    let (st, closed) = send_json::<(), CloseSessionResponse>(
        &app,
        Method::POST,
        &format!("/v1/edge/sandboxes/{id}/sessions/s1/close"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(closed.unwrap().closed);
    assert_eq!(edge.get_sandbox(id).unwrap().state, SandboxState::Running);
    assert_eq!(edge.auto_resume_count(&sbx.sandbox_id), Some(5));

    edge.stop_sandbox(id).await.unwrap();
}

#[tokio::test]
async fn idle_auto_pause_triggers_when_idle_and_auto_resumes_on_next_exec() {
    let temp = tempfile::tempdir().unwrap();
    let mut cfg = test_config(&temp, "edge-autopause-01");
    cfg.ttl_check_interval = Duration::from_millis(30);
    cfg.health_check_interval = Duration::ZERO;

    let runtime = Arc::new(MockSandboxRuntime::default());
    let edge = EdgeDaemon::new(
        cfg,
        Arc::new(MockStorageProvider::default()),
        runtime.clone(),
    );

    let sbx = edge
        .create_sandbox(CreateSandboxRequest {
            idle_auto_pause_ms: Some(120),
            ttl_running_stop: 60,
            ttl_max_lifetime: 300,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(sbx.idle_auto_pause_ms, Some(120));
    let id = sbx.sandbox_id.as_str().to_string();

    tokio::time::sleep(Duration::from_millis(260)).await;
    assert_eq!(edge.get_sandbox(&id).unwrap().state, SandboxState::Paused);
    assert_eq!(runtime.is_paused(&sbx.sandbox_id), Some(true));

    let exec_resp = edge
        .exec(
            &id,
            ExecRequest {
                cmd: "echo resumed".into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(exec_resp.stdout, "resumed\n");
    assert_eq!(edge.get_sandbox(&id).unwrap().state, SandboxState::Running);
    assert_eq!(edge.auto_resume_count(&sbx.sandbox_id), Some(1));

    edge.stop_sandbox(&id).await.unwrap();
}

#[tokio::test]
async fn idle_auto_pause_never_pauses_while_exec_is_in_flight() {
    struct SlowExecRuntime {
        inner: MockSandboxRuntime,
        delay: Duration,
    }

    #[async_trait]
    impl SandboxRuntime for SlowExecRuntime {
        fn supported_backends(&self) -> Vec<BackendKind> {
            self.inner.supported_backends()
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
            if self.delay > Duration::ZERO {
                tokio::time::sleep(self.delay).await;
            }
            self.inner.connect_aether(sandbox_id, endpoint).await
        }
        async fn is_alive(&self, sandbox_id: &SandboxId) -> ApiResult<bool> {
            self.inner.is_alive(sandbox_id).await
        }
        async fn pause(&self, sandbox_id: &SandboxId) -> ApiResult<PauseMetrics> {
            self.inner.pause(sandbox_id).await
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
        async fn invoke_fncall(
            &self,
            req: &FnCallInvokeRequest,
        ) -> ApiResult<FnCallInvokeResponse> {
            self.inner.invoke_fncall(req).await
        }
    }

    let temp = tempfile::tempdir().unwrap();
    let mut cfg = test_config(&temp, "edge-inflight-01");
    cfg.ttl_check_interval = Duration::from_millis(20);
    cfg.health_check_interval = Duration::ZERO;

    let runtime = Arc::new(SlowExecRuntime {
        inner: MockSandboxRuntime::default(),
        delay: Duration::from_millis(220),
    });
    let edge = EdgeDaemon::new(
        cfg,
        Arc::new(MockStorageProvider::default()),
        runtime.clone(),
    );

    let sbx = edge
        .create_sandbox(CreateSandboxRequest {
            idle_auto_pause_ms: Some(80),
            ttl_running_stop: 60,
            ttl_max_lifetime: 300,
            ..Default::default()
        })
        .await
        .unwrap();
    let id = sbx.sandbox_id.as_str().to_string();

    edge.pause_sandbox(&id).await.unwrap();
    edge.resume_sandbox(&id).await.unwrap();

    let exec_resp = edge
        .exec(
            &id,
            ExecRequest {
                cmd: "echo long-op".into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(exec_resp.stdout, "long-op\n");
    assert_eq!(edge.get_sandbox(&id).unwrap().state, SandboxState::Running);
    assert_eq!(edge.auto_resume_count(&sbx.sandbox_id), Some(0));

    edge.stop_sandbox(&id).await.unwrap();
}

#[tokio::test]
async fn telemetry_auto_resume_headers_command_log_and_memory_savings_counters() {
    let temp = tempfile::tempdir().unwrap();
    let mut cfg = test_config(&temp, "edge-telemetry-01");
    cfg.ttl_check_interval = Duration::from_millis(25);
    cfg.health_check_interval = Duration::ZERO;

    let runtime = Arc::new(InstrumentedRuntime::new(Duration::from_millis(15)));
    let edge = EdgeDaemon::new(
        cfg,
        Arc::new(MockStorageProvider::default()),
        runtime.clone(),
    );
    let app = edge.router();

    let sbx = edge
        .create_sandbox(CreateSandboxRequest {
            idle_auto_pause_ms: Some(90),
            ttl_running_stop: 60,
            ttl_max_lifetime: 300,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(sbx.pause_count, 0);
    assert_eq!(sbx.auto_pause_count, 0);
    assert_eq!(sbx.resume_count, 0);
    assert_eq!(sbx.auto_resume_count, 0);
    assert_eq!(sbx.reclaimed_bytes, 0);
    assert_eq!(sbx.total_paused_ms, 0);
    let id = sbx.sandbox_id.as_str().to_string();

    // Normal running exec returns `auto_resumed = false`, `auto_resume_ms = 0`, and matching headers.
    let (status, headers, res) = send_json_with_headers::<_, ExecResponse>(
        &app,
        Method::POST,
        &format!("/v1/edge/sandboxes/{id}/exec"),
        Some(&ExecRequest {
            cmd: "echo warm".into(),
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let exec_warm = res.unwrap();
    assert!(!exec_warm.auto_resumed);
    assert_eq!(exec_warm.auto_resume_ms, 0);
    assert_eq!(
        headers
            .get(HEADER_AUTO_RESUMED)
            .and_then(|v| v.to_str().ok()),
        Some("false")
    );
    assert_eq!(
        headers
            .get(HEADER_AUTO_RESUME_MS)
            .and_then(|v| v.to_str().ok()),
        Some("0")
    );

    // Manual pause updates live `SandboxInfo` and `EdgeHeartbeatSnapshot` counters.
    let paused = edge.pause_sandbox(&id).await.unwrap();
    assert_eq!(paused.cgroup_reclaimed_bytes, 16 * 1024 * 1024);
    tokio::time::sleep(Duration::from_millis(25)).await;

    let info_paused = edge.get_sandbox(&id).unwrap();
    assert_eq!(info_paused.state, SandboxState::Paused);
    assert_eq!(info_paused.pause_count, 1);
    assert_eq!(info_paused.auto_pause_count, 0);
    assert_eq!(info_paused.resume_count, 0);
    assert_eq!(info_paused.auto_resume_count, 0);
    assert_eq!(info_paused.reclaimed_bytes, 16 * 1024 * 1024);
    assert!(info_paused.total_paused_ms >= 20);

    let hb_paused = edge.heartbeat_snapshot();
    assert_eq!(hb_paused.paused_sandboxes, 1);
    assert_eq!(hb_paused.auto_pause_count, 0);
    assert_eq!(hb_paused.auto_resume_count, 0);
    assert_eq!(hb_paused.reclaimed_bytes_total, 16 * 1024 * 1024);
    assert!(hb_paused.paused_gib_hours_saved > 0.0);

    // Auto-resume on idempotent exec populates body and headers while recording a clean log entry.
    let idem_req = ExecRequest {
        cmd: "echo step-one".into(),
        rollout_id: Some("r-1".into()),
        step_seq: Some(1),
        idempotency_key: Some("k-1".into()),
        ..Default::default()
    };
    let (status, headers, res) = send_json_with_headers::<_, ExecResponse>(
        &app,
        Method::POST,
        &format!("/v1/edge/sandboxes/{id}/exec"),
        Some(&idem_req),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let exec_resumed = res.unwrap();
    assert!(exec_resumed.auto_resumed);
    assert!(exec_resumed.auto_resume_ms >= 15);
    assert!(!exec_resumed.replayed_from_log);
    assert_eq!(
        headers
            .get(HEADER_AUTO_RESUMED)
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );
    let hdr_ms: u64 = headers
        .get(HEADER_AUTO_RESUME_MS)
        .and_then(|v| v.to_str().ok())
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(hdr_ms, exec_resumed.auto_resume_ms);

    // Replaying the same idempotency key while Running reports `auto_resumed = false`.
    let (status, headers, res) = send_json_with_headers::<_, ExecResponse>(
        &app,
        Method::POST,
        &format!("/v1/edge/sandboxes/{id}/exec"),
        Some(&idem_req),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let exec_replay = res.unwrap();
    assert!(exec_replay.replayed_from_log);
    assert!(!exec_replay.auto_resumed);
    assert_eq!(exec_replay.auto_resume_ms, 0);
    assert_eq!(
        headers
            .get(HEADER_AUTO_RESUMED)
            .and_then(|v| v.to_str().ok()),
        Some("false")
    );
    assert_eq!(
        headers
            .get(HEADER_AUTO_RESUME_MS)
            .and_then(|v| v.to_str().ok()),
        Some("0")
    );

    // Wait for automatic idle pause (`idle_auto_pause_ms = 90`).
    tokio::time::sleep(Duration::from_millis(200)).await;
    let info_auto_paused = edge.get_sandbox(&id).unwrap();
    assert_eq!(info_auto_paused.state, SandboxState::Paused);
    assert_eq!(info_auto_paused.pause_count, 2);
    assert_eq!(info_auto_paused.auto_pause_count, 1);
    assert_eq!(info_auto_paused.resume_count, 1);
    assert_eq!(info_auto_paused.auto_resume_count, 1);
    assert_eq!(info_auto_paused.reclaimed_bytes, 32 * 1024 * 1024);

    // Replaying an idempotency key while Paused triggers auto-resume on that request.
    let (status, headers, res) = send_json_with_headers::<_, ExecResponse>(
        &app,
        Method::POST,
        &format!("/v1/edge/sandboxes/{id}/exec"),
        Some(&idem_req),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let exec_replay_resumed = res.unwrap();
    assert!(exec_replay_resumed.replayed_from_log);
    assert!(exec_replay_resumed.auto_resumed);
    assert!(exec_replay_resumed.auto_resume_ms >= 15);
    assert_eq!(
        headers
            .get(HEADER_AUTO_RESUMED)
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );

    // Zero-wake frozen Container fast path: `files/stat` on a paused Container stays `Paused`
    // with `x-stratabox-auto-resumed: false` and `auto_resume_ms: 0`, whereas `http` proxy
    // auto-resumes transparently (`x-stratabox-auto-resumed: true`).
    edge.pause_sandbox(&id).await.unwrap();
    let (status, headers, stat_res) = send_json_with_headers::<_, FileStatResponse>(
        &app,
        Method::POST,
        &format!("/v1/edge/sandboxes/{id}/files/stat"),
        Some(&FileStatRequest {
            path: "/nonexistent".into(),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(!stat_res.unwrap().exists);
    assert_eq!(edge.get_sandbox(&id).unwrap().state, SandboxState::Paused);
    assert_eq!(
        headers
            .get(HEADER_AUTO_RESUMED)
            .and_then(|v| v.to_str().ok()),
        Some("false")
    );
    assert_eq!(
        headers
            .get(HEADER_AUTO_RESUME_MS)
            .and_then(|v| v.to_str().ok()),
        Some("0")
    );

    // Non-exec live route (`http` proxy) on the still-paused Container triggers auto-resume.
    let (status, headers, _) = send_json_with_headers::<_, stratabox_proto::HttpProxyResponse>(
        &app,
        Method::POST,
        &format!("/v1/edge/sandboxes/{id}/http"),
        Some(&stratabox_proto::HttpProxyRequest {
            method: "GET".into(),
            url: "http://127.0.0.1:8080/health".into(),
            headers: BTreeMap::new(),
            body_b64: None,
            timeout_ms: 1000,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers
            .get(HEADER_AUTO_RESUMED)
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );
    let stat_resume_ms: u64 = headers
        .get(HEADER_AUTO_RESUME_MS)
        .and_then(|v| v.to_str().ok())
        .unwrap()
        .parse()
        .unwrap();
    assert!(stat_resume_ms >= 15);

    edge.pause_sandbox(&id).await.unwrap();
    tokio::time::sleep(Duration::from_millis(25)).await;
    edge.stop_sandbox(&id).await.unwrap();

    let stopped_info = edge.get_sandbox(&id).unwrap();
    assert_eq!(stopped_info.state, SandboxState::Stopped);
    assert_eq!(stopped_info.pause_count, 4);
    assert_eq!(stopped_info.auto_pause_count, 1);
    assert_eq!(stopped_info.resume_count, 3);
    assert_eq!(stopped_info.auto_resume_count, 3);
    assert_eq!(stopped_info.reclaimed_bytes, 64 * 1024 * 1024);
    let paused_ms_after_stop = stopped_info.total_paused_ms;
    assert!(paused_ms_after_stop >= 40);

    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(
        edge.get_sandbox(&id).unwrap().total_paused_ms,
        paused_ms_after_stop,
        "stopped sandbox total_paused_ms must stop advancing"
    );

    let hb_after_stop = edge.heartbeat_snapshot();
    assert_eq!(hb_after_stop.paused_sandboxes, 0);
    assert_eq!(hb_after_stop.auto_pause_count, 1);
    assert_eq!(hb_after_stop.auto_resume_count, 3);
    assert_eq!(hb_after_stop.reclaimed_bytes_total, 64 * 1024 * 1024);
    assert!(hb_after_stop.paused_gib_hours_saved > 0.0);
}

#[tokio::test]
async fn frozen_fs_resolves_relative_paths_against_oci_workdir_and_preserves_init_user() {
    let temp = tempfile::tempdir().unwrap();
    let cfg = test_config(&temp, "edge-frozen-workdir");
    let storage = Arc::new(MockStorageProvider::default());
    let runtime = Arc::new(MockSandboxRuntime::default());
    let edge = EdgeDaemon::new(cfg, storage, runtime);
    let app = edge.router();

    let sbx = edge
        .create_sandbox(CreateSandboxRequest {
            backend: BackendKind::Container,
            init_user: "builder".into(),
            env: BTreeMap::from([("STRATABOX_OCI_WORKDIR".into(), "/workspace/app".into())]),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(sbx.init_user, "builder");
    let id = sbx.sandbox_id.as_str();

    let (st, _) = send_json::<_, FileWriteResponse>(
        &app,
        Method::POST,
        &format!("/v1/edge/sandboxes/{id}/files/write"),
        Some(&FileWriteRequest::from_bytes("/workspace/app/hello.txt", b"oci-wd-ok")),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    edge.pause_sandbox(id).await.unwrap();
    assert_eq!(edge.get_sandbox(id).unwrap().state, SandboxState::Paused);
    assert_eq!(edge.get_sandbox(id).unwrap().init_user, "builder");

    let (st, headers, rd) = send_json_with_headers::<_, FileReadResponse>(
        &app,
        Method::POST,
        &format!("/v1/edge/sandboxes/{id}/files/read"),
        Some(&FileReadRequest {
            path: "hello.txt".into(),
            offset: None,
            max_bytes: None,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        headers.get(HEADER_AUTO_RESUMED).and_then(|v| v.to_str().ok()),
        Some("false")
    );
    assert_eq!(rd.unwrap().decode_bytes().unwrap(), b"oci-wd-ok");
    assert_eq!(edge.get_sandbox(id).unwrap().state, SandboxState::Paused);
}
