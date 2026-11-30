//! Concurrent transparent auto-resume, unexpected Aether disconnect (`502 SANDBOX_FAILED`),
//! and `Running -> Paused -> Running` ABA health-check interleaving tests.

mod common;
use async_trait::async_trait;
use axum::http::{Method, StatusCode};
use common::{send_json, test_config, InstrumentedRuntime};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use stratabox_edge::EdgeDaemon;
use stratabox_proto::{
    AetherEndpoint, ApiError, ApiResult, BackendKind, BoxedAetherStream, CreateSandboxRequest,
    ErrorCode, ExecRequest, ExecResponse, FileStatRequest, FileStatResponse, FnCallInvokeRequest,
    FnCallInvokeResponse, HttpProxyRequest, HttpProxyResponse, MockSandboxRuntime,
    MockStorageProvider, MountedRootfs, PauseMetrics, PauseResponse, ResumeMetrics, ResumeResponse,
    SandboxId, SandboxRuntime, SandboxSpawnSpec, SandboxState, SpawnedSandbox,
};

#[tokio::test]
async fn paused_sandbox_transparently_auto_resumes_exactly_once_under_concurrency() {
    let temp = tempfile::tempdir().unwrap();
    let cfg = test_config(&temp, "edge-pause-01");
    let storage = Arc::new(MockStorageProvider::default());
    let runtime = Arc::new(InstrumentedRuntime::new(Duration::from_millis(25)));
    let edge = EdgeDaemon::new(cfg, storage, runtime.clone());
    let app = edge.router();

    let sbx = edge
        .create_sandbox(CreateSandboxRequest::default())
        .await
        .unwrap();
    let id = sbx.sandbox_id.as_str().to_string();

    let (status, paused) = send_json::<(), PauseResponse>(
        &app,
        Method::POST,
        &format!("/v1/edge/sandboxes/{id}/pause"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let paused = paused.unwrap();
    assert_eq!(paused.state, SandboxState::Paused);
    assert!(paused.reclaimed_bytes > 0);
    assert_eq!(runtime.inner.is_paused(&sbx.sandbox_id), Some(true));

    let empty_obj = serde_json::json!({});
    let (status, resumed) = send_json::<_, ResumeResponse>(
        &app,
        Method::POST,
        &format!("/v1/edge/sandboxes/{id}/resume"),
        Some(&empty_obj),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let resumed = resumed.unwrap();
    assert_eq!(resumed.state, SandboxState::Running);
    assert!(!resumed.auto_resumed);
    assert_eq!(runtime.resume_calls.load(Ordering::Acquire), 1);

    edge.pause_sandbox(&id).await.unwrap();
    assert_eq!(edge.get_sandbox(&id).unwrap().state, SandboxState::Paused);

    let mut tasks = Vec::new();
    for i in 0..16usize {
        let app_clone = app.clone();
        let id_clone = id.clone();
        tasks.push(tokio::spawn(async move {
            match i % 3 {
                0 => {
                    let (st, r) = send_json::<_, ExecResponse>(
                        &app_clone,
                        Method::POST,
                        &format!("/v1/edge/sandboxes/{id_clone}/exec"),
                        Some(&ExecRequest {
                            cmd: format!("echo task-{i}"),
                            ..Default::default()
                        }),
                    )
                    .await;
                    assert_eq!(st, StatusCode::OK);
                    assert_eq!(r.unwrap().stdout, format!("task-{i}\n"));
                }
                1 => {
                    let (st, r) = send_json::<_, FileStatResponse>(
                        &app_clone,
                        Method::POST,
                        &format!("/v1/edge/sandboxes/{id_clone}/files/stat"),
                        Some(&FileStatRequest {
                            path: "/nonexistent".into(),
                        }),
                    )
                    .await;
                    assert_eq!(st, StatusCode::OK);
                    assert!(!r.unwrap().exists);
                }
                _ => {
                    let (st, r) = send_json::<_, HttpProxyResponse>(
                        &app_clone,
                        Method::POST,
                        &format!("/v1/edge/sandboxes/{id_clone}/http"),
                        Some(&HttpProxyRequest {
                            method: "GET".into(),
                            url: "http://127.0.0.1:9000/ping".into(),
                            headers: BTreeMap::new(),
                            body_b64: None,
                            timeout_ms: 5000,
                        }),
                    )
                    .await;
                    assert_eq!(st, StatusCode::OK);
                    assert_eq!(r.unwrap().status, 200);
                }
            }
        }));
    }

    for t in tasks {
        t.await.unwrap();
    }

    // Total `runtime.resume` calls: 1 explicit + 1 auto-resume = 2.
    assert_eq!(runtime.resume_calls.load(Ordering::Acquire), 2);
    assert_eq!(edge.auto_resume_count(&sbx.sandbox_id), Some(1));
    assert_eq!(edge.get_sandbox(&id).unwrap().state, SandboxState::Running);

    edge.stop_sandbox(&id).await.unwrap();
}

#[tokio::test]
async fn unexpected_aether_disconnect_transitions_to_failed_502_via_rpc_and_health_monitor() {
    let temp = tempfile::tempdir().unwrap();
    let mut cfg = test_config(&temp, "edge-fail-01");
    cfg.health_check_interval = Duration::from_millis(30);

    let storage = Arc::new(MockStorageProvider::default());
    let runtime = Arc::new(MockSandboxRuntime::default());
    let edge = EdgeDaemon::new(cfg, storage, runtime.clone());
    let app = edge.router();

    // Case A: background health monitor detects abrupt crash while idle and marks sandbox Failed.
    let sbx_bg = edge
        .create_sandbox(CreateSandboxRequest::default())
        .await
        .unwrap();
    runtime.kill_abruptly(&sbx_bg.sandbox_id);

    tokio::time::sleep(Duration::from_millis(120)).await;
    let info_bg = edge.get_sandbox(sbx_bg.sandbox_id.as_str()).unwrap();
    assert_eq!(info_bg.state, SandboxState::Failed);

    let (status, err_res) = send_json::<_, ExecResponse>(
        &app,
        Method::POST,
        &format!("/v1/edge/sandboxes/{}/exec", sbx_bg.sandbox_id),
        Some(&ExecRequest {
            cmd: "echo after crash".into(),
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    let err = err_res.unwrap_err();
    assert_eq!(err.code, ErrorCode::SandboxFailed);
    assert_eq!(err.edge_id.as_deref(), Some("edge-fail-01"));

    // Case B: abrupt disconnect discovered synchronously mid-RPC before background monitor ticks.
    let temp2 = tempfile::tempdir().unwrap();
    let mut cfg_no_bg = test_config(&temp2, "edge-fail-02");
    cfg_no_bg.health_check_interval = Duration::ZERO;
    let runtime2 = Arc::new(MockSandboxRuntime::default());
    let edge2 = EdgeDaemon::new(
        cfg_no_bg,
        Arc::new(MockStorageProvider::default()),
        runtime2.clone(),
    );
    let app2 = edge2.router();

    let sbx_rpc = edge2
        .create_sandbox(CreateSandboxRequest::default())
        .await
        .unwrap();
    runtime2.kill_abruptly(&sbx_rpc.sandbox_id);

    let (status, rpc_err) = send_json::<_, ExecResponse>(
        &app2,
        Method::POST,
        &format!("/v1/edge/sandboxes/{}/exec", sbx_rpc.sandbox_id),
        Some(&ExecRequest {
            cmd: "echo boom".into(),
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert_eq!(rpc_err.unwrap_err().code, ErrorCode::SandboxFailed);
    assert_eq!(
        edge2
            .get_sandbox(sbx_rpc.sandbox_id.as_str())
            .unwrap()
            .state,
        SandboxState::Failed
    );
    assert_eq!(edge2.heartbeat_snapshot().active_sandboxes, 0);
}

/// Simulates snapshot-based VM `pause` (where `connect_aether` fails while paused, even though
/// `is_alive` returns `true`) with barriers on `is_alive` and `connect_aether` to exercise the
/// `Running -> Paused -> Running` ABA window against `check_health_once()`.
struct SlowSnapshotVmRuntime {
    inner: MockSandboxRuntime,
    pause_delay: Duration,
    pause_entered: tokio::sync::Notify,
    block_is_alive: AtomicBool,
    is_alive_entered: tokio::sync::Notify,
    release_is_alive: tokio::sync::Notify,
    fail_next_connect_once: AtomicBool,
}

impl SlowSnapshotVmRuntime {
    fn new(pause_delay: Duration) -> Self {
        Self {
            inner: MockSandboxRuntime::default(),
            pause_delay,
            pause_entered: tokio::sync::Notify::new(),
            block_is_alive: AtomicBool::new(false),
            is_alive_entered: tokio::sync::Notify::new(),
            release_is_alive: tokio::sync::Notify::new(),
            fail_next_connect_once: AtomicBool::new(false),
        }
    }
}

#[async_trait]
impl SandboxRuntime for SlowSnapshotVmRuntime {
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
        if self.inner.is_paused(sandbox_id) == Some(true) {
            return Err(ApiError::sandbox_failed(
                "snapshot-paused VM has no running VMM process",
            ));
        }
        if self.fail_next_connect_once.swap(false, Ordering::AcqRel) {
            return Err(ApiError::sandbox_failed(
                "stale pre-pause connection attempt failed",
            ));
        }
        self.inner.connect_aether(sandbox_id, endpoint).await
    }

    async fn is_alive(&self, sandbox_id: &SandboxId) -> ApiResult<bool> {
        if self.block_is_alive.load(Ordering::Acquire) {
            self.is_alive_entered.notify_waiters();
            self.release_is_alive.notified().await;
        }
        self.inner.is_alive(sandbox_id).await
    }

    async fn pause(&self, sandbox_id: &SandboxId) -> ApiResult<PauseMetrics> {
        self.pause_entered.notify_waiters();
        if !self.pause_delay.is_zero() {
            tokio::time::sleep(self.pause_delay).await;
        }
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

    async fn invoke_fncall(&self, req: &FnCallInvokeRequest) -> ApiResult<FnCallInvokeResponse> {
        self.inner.invoke_fncall(req).await
    }
}

#[tokio::test]
async fn slow_pause_racing_health_check_and_immediate_resume_never_marks_failed() {
    let temp = tempfile::tempdir().unwrap();
    let mut cfg = test_config(&temp, "edge-aba-01");
    cfg.health_check_interval = Duration::ZERO;
    cfg.ttl_check_interval = Duration::ZERO;

    let runtime = Arc::new(SlowSnapshotVmRuntime::new(Duration::from_millis(80)));
    let edge = EdgeDaemon::new(
        cfg,
        Arc::new(MockStorageProvider::default()),
        runtime.clone(),
    );

    let sbx = edge
        .create_sandbox(CreateSandboxRequest {
            backend: BackendKind::MicroVm,
            ..Default::default()
        })
        .await
        .unwrap();
    let id = sbx.sandbox_id.as_str().to_string();

    // Case A: `pause_sandbox()` holds `lifecycle_lock` during snapshot while `check_health_once()` runs.
    let pause_entered = runtime.pause_entered.notified();
    let edge_p = edge.clone();
    let id_p = id.clone();
    let pause_task = tokio::spawn(async move { edge_p.pause_sandbox(&id_p).await.unwrap() });

    pause_entered.await;
    assert_eq!(edge.check_health_once().await, 0);

    let paused_resp = pause_task.await.unwrap();
    assert_eq!(paused_resp.state, SandboxState::Paused);
    let resumed_resp = edge.resume_sandbox(&id).await.unwrap();
    assert_eq!(resumed_resp.state, SandboxState::Running);

    // Case B: `check_health_once()` samples `(Running, gen=G)` before `pause_sandbox()` starts,
    // suspends inside `is_alive()`, and resumes after `pause_sandbox()` + `resume_sandbox()` bump `gen`.
    runtime.block_is_alive.store(true, Ordering::Release);
    let alive_entered = runtime.is_alive_entered.notified();
    let edge_h = edge.clone();
    let health_task = tokio::spawn(async move { edge_h.check_health_once().await });

    alive_entered.await;
    runtime.block_is_alive.store(false, Ordering::Release);

    edge.pause_sandbox(&id).await.unwrap();
    edge.resume_sandbox(&id).await.unwrap();
    runtime
        .fail_next_connect_once
        .store(true, Ordering::Release);
    runtime.release_is_alive.notify_waiters();

    let failed_count = health_task.await.unwrap();
    assert_eq!(failed_count, 0);
    runtime
        .fail_next_connect_once
        .store(false, Ordering::Release);

    assert_eq!(edge.get_sandbox(&id).unwrap().state, SandboxState::Running);
    let out = edge
        .exec(
            &id,
            ExecRequest {
                cmd: "echo alive after aba".into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(out.stdout, "alive after aba\n");

    edge.stop_sandbox(&id).await.unwrap();
}
