#![allow(dead_code)]
//! Shared test fixtures and Axum JSON request helpers for `stratabox-edge` integration suites.

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, StatusCode};
use http_body_util::BodyExt;
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;
use stratabox_edge::EdgeConfig;
use stratabox_proto::{
    AetherEndpoint, ApiError, ApiResult, BackendKind, BoxedAetherStream, FnCallInvokeRequest,
    FnCallInvokeResponse, MockSandboxRuntime, MountedRootfs, PauseMetrics, ResumeMetrics,
    SandboxId, SandboxRuntime, SandboxSpawnSpec, SpawnedSandbox,
};
use tower::ServiceExt;

/// Custom wrapper runtime to verify rollback (`runtime.stop` + `storage.cleanup_rootfs` + slot release)
/// when initial Aether `Ping` fails after `spawn`, and to count `resume` invocations under concurrency.
pub struct InstrumentedRuntime {
    pub inner: MockSandboxRuntime,
    pub fail_initial_connect: AtomicBool,
    pub stop_calls: AtomicUsize,
    pub resume_calls: AtomicUsize,
    pub resume_delay: Duration,
}

impl InstrumentedRuntime {
    pub fn new(resume_delay: Duration) -> Self {
        Self {
            inner: MockSandboxRuntime::default(),
            fail_initial_connect: AtomicBool::new(false),
            stop_calls: AtomicUsize::new(0),
            resume_calls: AtomicUsize::new(0),
            resume_delay,
        }
    }
}

#[async_trait]
impl SandboxRuntime for InstrumentedRuntime {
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
        if self.fail_initial_connect.load(Ordering::Acquire) {
            return Err(ApiError::sandbox_failed(
                "simulated initial aether boot crash",
            ));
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
        if !self.resume_delay.is_zero() {
            tokio::time::sleep(self.resume_delay).await;
        }
        self.resume_calls.fetch_add(1, Ordering::AcqRel);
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
        self.stop_calls.fetch_add(1, Ordering::AcqRel);
        self.inner.stop(sandbox_id).await
    }

    async fn invoke_fncall(&self, req: &FnCallInvokeRequest) -> ApiResult<FnCallInvokeResponse> {
        self.inner.invoke_fncall(req).await
    }
}

pub fn test_config(temp: &tempfile::TempDir, edge_id: &str) -> EdgeConfig {
    EdgeConfig {
        edge_id: edge_id.to_string(),
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        public_endpoint: format!("http://127.0.0.1:19001/{edge_id}"),
        is_cloud: false,
        supported_backends: BackendKind::ALL.to_vec(),
        hardware_tags: vec!["cpu".into(), "kvm".into()],
        max_sandboxes: 8,
        memory_capacity_mb: 16 * 1024,
        cpu_cores_capacity: 16,
        ttl_check_interval: Duration::from_millis(40),
        health_check_interval: Duration::from_millis(40),
        runtime_base_dir: temp.path().join("runtime"),
        min_host_mem_available_mb: 0,
        min_host_disk_available_mb: 0,
        min_host_inode_free_pct: 0.0,
        max_host_cpu_utilization: 0.0,
        min_host_swap_free_pct: 0.0,
        ..EdgeConfig::default()
    }
}

pub async fn send_json<Req, Resp>(
    app: &axum::Router,
    method: Method,
    uri: &str,
    body: Option<&Req>,
) -> (StatusCode, Result<Resp, ApiError>)
where
    Req: Serialize,
    Resp: DeserializeOwned,
{
    let req = if let Some(payload) = body {
        let bytes = serde_json::to_vec(payload).unwrap();
        Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json")
            .body(Body::from(bytes))
            .unwrap()
    } else {
        Request::builder()
            .method(method)
            .uri(uri)
            .body(Body::empty())
            .unwrap()
    };

    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let raw = resp.into_body().collect().await.unwrap().to_bytes();
    if status.is_success() {
        let parsed = serde_json::from_slice::<Resp>(&raw).unwrap_or_else(|e| {
            panic!(
                "failed decoding success JSON from {}: {e}; raw={}",
                uri,
                String::from_utf8_lossy(&raw)
            )
        });
        (status, Ok(parsed))
    } else {
        let api_err = serde_json::from_slice::<ApiError>(&raw).unwrap_or_else(|e| {
            panic!(
                "failed decoding ApiError JSON from {} (status={status}): {e}; raw={}",
                uri,
                String::from_utf8_lossy(&raw)
            )
        });
        (status, Err(api_err))
    }
}

pub async fn send_json_with_headers<Req, Resp>(
    app: &axum::Router,
    method: Method,
    uri: &str,
    body: Option<&Req>,
) -> (StatusCode, HeaderMap, Result<Resp, ApiError>)
where
    Req: Serialize,
    Resp: DeserializeOwned,
{
    let req = if let Some(payload) = body {
        let bytes = serde_json::to_vec(payload).unwrap();
        Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json")
            .body(Body::from(bytes))
            .unwrap()
    } else {
        Request::builder()
            .method(method)
            .uri(uri)
            .body(Body::empty())
            .unwrap()
    };

    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let raw = resp.into_body().collect().await.unwrap().to_bytes();
    if status.is_success() {
        let parsed = serde_json::from_slice::<Resp>(&raw).unwrap_or_else(|e| {
            panic!(
                "failed decoding success JSON from {}: {e}; raw={}",
                uri,
                String::from_utf8_lossy(&raw)
            )
        });
        (status, headers, Ok(parsed))
    } else {
        let api_err = serde_json::from_slice::<ApiError>(&raw).unwrap_or_else(|e| {
            panic!(
                "failed decoding ApiError JSON from {} (status={status}): {e}; raw={}",
                uri,
                String::from_utf8_lossy(&raw)
            )
        });
        (status, headers, Err(api_err))
    }
}
