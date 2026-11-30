//! White-box unit tests and shared adversarial mocks for `EdgeDaemon` concurrency invariants.

mod eviction;
mod pause_cancel_and_timeout;
mod pause_races;
mod provisioning_races;

use crate::EdgeConfig;
use async_trait::async_trait;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use stratabox_proto::{
    AetherEndpoint, ApiError, ApiResult, BackendKind, BoxedAetherStream, FnCallInvokeRequest,
    FnCallInvokeResponse, MockSandboxRuntime, MountedRootfs, PauseMetrics, ResumeMetrics,
    SandboxId, SandboxRuntime, SandboxSpawnSpec, SpawnedSandbox,
};

pub(super) fn test_config(temp: &tempfile::TempDir, edge_id: &str) -> EdgeConfig {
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
        ..EdgeConfig::default()
    }
}

/// Deterministic `SandboxRuntime` test double for driving `auto_pause_if_idle` and `pause_sandbox`
/// interleavings against the `Running` fast path:
/// - Can block inside `runtime.pause()` waiting on `release_pause` (notifying `pause_entered`).
/// - Records a violation in `connect_during_pause_count` and returns `SandboxFailed` if any
///   `connect_aether()` arrives while `in_pause == true`.
/// - Can hold an in-flight `connect_aether()` on `release_connect` (notifying `connect_entered`)
///   to exercise bidirectional drain during manual `pause_sandbox()`.
pub(super) struct PauseRaceRuntime {
    pub(super) inner: MockSandboxRuntime,
    pub(super) in_pause: Arc<AtomicBool>,
    pub(super) block_pause: AtomicBool,
    pub(super) pause_delay_ms: AtomicU64,
    pub(super) pause_entered: tokio::sync::Notify,
    pub(super) release_pause: tokio::sync::Notify,
    pub(super) pause_error: parking_lot::Mutex<Option<ApiError>>,
    pub(super) block_next_connect: AtomicBool,
    pub(super) fail_next_connect_after_release: AtomicBool,
    pub(super) connect_entered: tokio::sync::Notify,
    pub(super) release_connect: tokio::sync::Notify,
    pub(super) pause_calls: AtomicUsize,
    pub(super) resume_calls: AtomicUsize,
    pub(super) connect_calls: AtomicUsize,
    pub(super) connect_during_pause_count: AtomicUsize,
}

impl PauseRaceRuntime {
    pub(super) fn new() -> Self {
        Self {
            inner: MockSandboxRuntime::default(),
            in_pause: Arc::new(AtomicBool::new(false)),
            block_pause: AtomicBool::new(false),
            pause_delay_ms: AtomicU64::new(0),
            pause_entered: tokio::sync::Notify::new(),
            release_pause: tokio::sync::Notify::new(),
            pause_error: parking_lot::Mutex::new(None),
            block_next_connect: AtomicBool::new(false),
            fail_next_connect_after_release: AtomicBool::new(false),
            connect_entered: tokio::sync::Notify::new(),
            release_connect: tokio::sync::Notify::new(),
            pause_calls: AtomicUsize::new(0),
            resume_calls: AtomicUsize::new(0),
            connect_calls: AtomicUsize::new(0),
            connect_during_pause_count: AtomicUsize::new(0),
        }
    }
}

struct InPauseResetGuard(Arc<AtomicBool>);

impl Drop for InPauseResetGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

#[async_trait]
impl SandboxRuntime for PauseRaceRuntime {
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
        self.connect_calls.fetch_add(1, Ordering::Relaxed);
        if self.in_pause.load(Ordering::Acquire) {
            self.connect_during_pause_count
                .fetch_add(1, Ordering::AcqRel);
            return Err(ApiError::sandbox_failed(
                "ECONNREFUSED: vsock.sock destroyed during runtime.pause()",
            ));
        }

        if self.block_next_connect.swap(false, Ordering::AcqRel) {
            self.connect_entered.notify_one();
            self.release_connect.notified().await;
            if self
                .fail_next_connect_after_release
                .swap(false, Ordering::AcqRel)
            {
                return Err(ApiError::sandbox_failed(
                    "injected in-flight RPC transport failure",
                ));
            }
            if self.in_pause.load(Ordering::Acquire) {
                self.connect_during_pause_count
                    .fetch_add(1, Ordering::AcqRel);
                return Err(ApiError::sandbox_failed(
                    "ECONNREFUSED: runtime.pause() started before in-flight RPC finished",
                ));
            }
        }

        self.inner.connect_aether(sandbox_id, endpoint).await
    }

    async fn is_alive(&self, sandbox_id: &SandboxId) -> ApiResult<bool> {
        if self.in_pause.load(Ordering::Acquire) {
            return Ok(false);
        }
        self.inner.is_alive(sandbox_id).await
    }

    async fn pause(&self, sandbox_id: &SandboxId) -> ApiResult<PauseMetrics> {
        self.pause_calls.fetch_add(1, Ordering::AcqRel);
        self.in_pause.store(true, Ordering::Release);
        let _reset = InPauseResetGuard(Arc::clone(&self.in_pause));

        if self.block_pause.load(Ordering::Acquire) {
            self.pause_entered.notify_one();
            self.release_pause.notified().await;
        }
        let delay = self.pause_delay_ms.load(Ordering::Acquire);
        if delay > 0 {
            tokio::time::sleep(Duration::from_millis(delay)).await;
        }
        if let Some(err) = self.pause_error.lock().take() {
            return Err(err);
        }
        self.inner.pause(sandbox_id).await
    }

    async fn resume(&self, sandbox_id: &SandboxId) -> ApiResult<ResumeMetrics> {
        self.resume_calls.fetch_add(1, Ordering::AcqRel);
        self.inner.resume(sandbox_id).await
    }

    async fn update_network_rules(
        &self,
        sandbox_id: &SandboxId,
        rules: &BTreeMap<String, bool>,
        allowlist: &[String],
    ) -> ApiResult<()> {
        self.inner
            .update_network_rules(sandbox_id, rules, allowlist)
            .await
    }

    async fn stop(&self, sandbox_id: &SandboxId) -> ApiResult<()> {
        self.inner.stop(sandbox_id).await
    }

    async fn invoke_fncall(&self, req: &FnCallInvokeRequest) -> ApiResult<FnCallInvokeResponse> {
        self.inner.invoke_fncall(req).await
    }
}
