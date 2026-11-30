//! Provisioning timeout rootfs cleanup and concurrent `stop_sandbox` vs `Creating` race tests.

use super::test_config;
use crate::EdgeDaemon;
use async_trait::async_trait;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use stratabox_proto::{
    AetherEndpoint, ApiResult, BackendKind, BoxedAetherStream, CreateSandboxRequest, ErrorCode,
    FnCallInvokeRequest, FnCallInvokeResponse, MockSandboxRuntime, MockStorageProvider,
    MountedRootfs, PauseMetrics, ResumeMetrics, RootfsSpec, SandboxId, SandboxRuntime,
    SandboxSpawnSpec, SpawnedSandbox, StorageProvider,
};

struct TrackingCleanupStorage {
    inner: MockStorageProvider,
    prepare_calls: AtomicUsize,
    cleanup_calls: AtomicUsize,
}

impl TrackingCleanupStorage {
    fn new() -> Self {
        Self {
            inner: MockStorageProvider::default(),
            prepare_calls: AtomicUsize::new(0),
            cleanup_calls: AtomicUsize::new(0),
        }
    }
}

#[async_trait]
impl StorageProvider for TrackingCleanupStorage {
    async fn prepare_rootfs(&self, spec: &RootfsSpec) -> ApiResult<MountedRootfs> {
        self.prepare_calls.fetch_add(1, Ordering::AcqRel);
        self.inner.prepare_rootfs(spec).await
    }

    async fn cleanup_rootfs(
        &self,
        sandbox_id: &SandboxId,
        rootfs: &MountedRootfs,
    ) -> ApiResult<()> {
        self.cleanup_calls.fetch_add(1, Ordering::AcqRel);
        self.inner.cleanup_rootfs(sandbox_id, rootfs).await
    }

    async fn pack_diff(
        &self,
        sandbox_id: &SandboxId,
        upper_dir: &std::path::Path,
        req: &stratabox_proto::PackDiffRequest,
    ) -> ApiResult<stratabox_proto::PackDiffResponse> {
        self.inner.pack_diff(sandbox_id, upper_dir, req).await
    }

    fn cached_layers(&self) -> Vec<String> {
        self.inner.cached_layers()
    }

    fn storage_stats(&self) -> stratabox_proto::StorageStats {
        self.inner.storage_stats()
    }
}

struct BlockingSpawnRuntime {
    inner: MockSandboxRuntime,
    spawn_entered: tokio::sync::Notify,
    release_spawn: tokio::sync::Notify,
}

impl BlockingSpawnRuntime {
    fn new() -> Self {
        Self {
            inner: MockSandboxRuntime::default(),
            spawn_entered: tokio::sync::Notify::new(),
            release_spawn: tokio::sync::Notify::new(),
        }
    }
}

#[async_trait]
impl SandboxRuntime for BlockingSpawnRuntime {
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
        self.spawn_entered.notify_waiters();
        self.release_spawn.notified().await;
        self.inner.spawn(spec, rootfs).await
    }

    async fn connect_aether(
        &self,
        sandbox_id: &SandboxId,
        endpoint: &AetherEndpoint,
    ) -> ApiResult<BoxedAetherStream> {
        self.inner.connect_aether(sandbox_id, endpoint).await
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
        allowlist: &[String],
    ) -> ApiResult<()> {
        self.inner
            .update_network_rules(sandbox_id, rules, allowlist)
            .await
    }

    async fn is_alive(&self, sandbox_id: &SandboxId) -> ApiResult<bool> {
        self.inner.is_alive(sandbox_id).await
    }

    async fn stop(&self, sandbox_id: &SandboxId) -> ApiResult<()> {
        self.inner.stop(sandbox_id).await
    }

    async fn invoke_fncall(&self, req: &FnCallInvokeRequest) -> ApiResult<FnCallInvokeResponse> {
        self.inner.invoke_fncall(req).await
    }
}

#[tokio::test]
async fn create_timeout_during_blocked_spawn_cleans_up_mounted_rootfs_and_releases_slot() {
    let temp = tempfile::tempdir().unwrap();
    let mut cfg = test_config(&temp, "edge-spawn-timeout");
    cfg.ttl_check_interval = Duration::ZERO;
    cfg.health_check_interval = Duration::ZERO;
    cfg.max_sandboxes = 1;

    let storage = Arc::new(TrackingCleanupStorage::new());
    let runtime = Arc::new(BlockingSpawnRuntime::new());
    let edge = EdgeDaemon::with_host_probe(
        cfg,
        storage.clone(),
        runtime,
        Arc::new(crate::MockHostResourceProbe::healthy()),
    );

    let err = edge
        .create_sandbox(CreateSandboxRequest {
            backend: BackendKind::Container,
            create_timeout_ms: Some(60),
            ..Default::default()
        })
        .await
        .expect_err("blocked spawn must hit create_timeout_ms");
    assert_eq!(err.code, ErrorCode::Timeout);
    assert_eq!(storage.prepare_calls.load(Ordering::Acquire), 1);
    assert_eq!(
        storage.cleanup_calls.load(Ordering::Acquire),
        1,
        "mounted rootfs must be cleaned up when timeout cancels runtime.spawn"
    );
    assert_eq!(edge.heartbeat_snapshot().active_sandboxes, 0);
    assert_eq!(edge.sandbox_record_count(), 0);
}

#[tokio::test]
async fn stop_sandbox_racing_creating_never_double_releases_admission_or_revives_zombie() {
    let temp = tempfile::tempdir().unwrap();
    let mut cfg = test_config(&temp, "edge-stop-creating");
    cfg.ttl_check_interval = Duration::ZERO;
    cfg.health_check_interval = Duration::ZERO;
    cfg.max_sandboxes = 4;

    let storage = Arc::new(TrackingCleanupStorage::new());
    let runtime = Arc::new(BlockingSpawnRuntime::new());
    let edge = EdgeDaemon::with_host_probe(
        cfg,
        storage.clone(),
        runtime.clone(),
        Arc::new(crate::MockHostResourceProbe::healthy()),
    );

    // Keep one live baseline sandbox (`active_sandboxes == 1`, `memory_used_mb == 512`) so any
    // double-release on the racing second sandbox would underflow into `baseline`'s counters.
    runtime.release_spawn.notify_one();
    let baseline = edge
        .create_sandbox(CreateSandboxRequest {
            backend: BackendKind::Container,
            memory_limit_mb: 512,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(edge.heartbeat_snapshot().active_sandboxes, 1);
    assert_eq!(edge.heartbeat_snapshot().memory_used_mb, 512);

    let edge_create = edge.clone();
    let create_task = tokio::spawn(async move {
        edge_create
            .create_sandbox(CreateSandboxRequest {
                backend: BackendKind::Container,
                memory_limit_mb: 1024,
                create_timeout_ms: Some(5_000),
                ..Default::default()
            })
            .await
    });

    tokio::time::timeout(Duration::from_secs(5), runtime.spawn_entered.notified())
        .await
        .unwrap();
    assert_eq!(edge.heartbeat_snapshot().active_sandboxes, 2);
    assert_eq!(edge.heartbeat_snapshot().memory_used_mb, 1536);

    let creating_id = edge
        .list_sandboxes(&stratabox_proto::ListSandboxesQuery::default())
        .sandboxes
        .into_iter()
        .find(|s| s.sandbox_id != baseline.sandbox_id)
        .unwrap()
        .sandbox_id;

    edge.stop_sandbox(creating_id.as_str()).await.unwrap();

    runtime.release_spawn.notify_one();
    let create_res = tokio::time::timeout(Duration::from_secs(5), create_task)
        .await
        .unwrap()
        .unwrap();
    assert!(
        create_res.is_err(),
        "stopped Creating sandbox must not transition to Running"
    );

    let hb = edge.heartbeat_snapshot();
    assert_eq!(
        hb.active_sandboxes, 1,
        "baseline sandbox slot must remain intact without double-release"
    );
    assert_eq!(
        hb.memory_used_mb, 512,
        "baseline sandbox memory reservation must remain intact without double-release"
    );

    edge.stop_sandbox(baseline.sandbox_id.as_str())
        .await
        .unwrap();
    assert_eq!(edge.heartbeat_snapshot().active_sandboxes, 0);
    assert_eq!(edge.heartbeat_snapshot().memory_used_mb, 0);
}
