//! In-memory mock `SandboxRuntime` speaking length-prefixed `AetherRpcRequest` frames over duplex pipes.

mod lifecycle;
mod snapshots;

use crate::error::{ApiError, ApiResult};
use crate::id::SandboxId;
use crate::models::{
    BackendKind, CreateSnapshotRequest, FnCallInvokeRequest, FnCallInvokeResponse,
    SnapshotChunkManifest, SnapshotInfo, SnapshotRestoreMode,
};
use crate::traits::{
    AetherEndpoint, BoxedAetherStream, MountedRootfs, PauseMetrics, RemoteChunkFetcher,
    ResumeMetrics, SandboxReattachSpec, SandboxRuntime, SandboxSpawnSpec, SpawnedSandbox,
    UffdTelemetry,
};
use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine as _;
use dashmap::DashMap;
use parking_lot::Mutex;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;

#[derive(Debug, Clone)]
pub(in crate::mocks) struct MockSandboxEntry {
    pub(in crate::mocks) alive: bool,
    pub(in crate::mocks) paused: bool,
    pub(in crate::mocks) pid: u32,
    pub(in crate::mocks) backend: BackendKind,
    pub(in crate::mocks) memory_limit_mb: u64,
    pub(in crate::mocks) cpu_cores_limit: u32,
    pub(in crate::mocks) merged_dir: PathBuf,
    pub(in crate::mocks) upper_dir: PathBuf,
    pub(in crate::mocks) lower_dirs: Vec<PathBuf>,
    pub(in crate::mocks) network_rules: BTreeMap<String, bool>,
    pub(in crate::mocks) custom_allowlist: Vec<String>,
    pub(in crate::mocks) last_snapshot_id: Option<String>,
    pub(in crate::mocks) sessions: Arc<DashMap<String, BTreeMap<String, String>>>,
}

#[derive(Debug, Clone)]
pub(super) struct MockSnapshotEntry {
    pub(super) info: SnapshotInfo,
    pub(super) files: BTreeMap<PathBuf, Vec<u8>>,
    pub(super) sessions: BTreeMap<String, BTreeMap<String, String>>,
}

/// In-memory mock `SandboxRuntime` speaking the binary length-prefixed `AetherRpcRequest`
/// protocol over `tokio::io::duplex` for unprivileged end-to-end unit tests.
pub struct MockSandboxRuntime {
    pub(super) sandboxes: Arc<DashMap<SandboxId, MockSandboxEntry>>,
    pub(super) snapshots: Arc<DashMap<String, MockSnapshotEntry>>,
    pub(super) clone_restore_modes: Arc<DashMap<SandboxId, SnapshotRestoreMode>>,
    pub(super) actual_restore_modes: Arc<DashMap<SandboxId, String>>,
    pub(super) exported_blobs: Arc<DashMap<(String, String), Vec<u8>>>,
    next_pid: AtomicU32,
    preserve_sandboxes_on_drop: AtomicBool,
    uffd_telemetry: Mutex<UffdTelemetry>,
    pub(super) supported: Vec<BackendKind>,
    pub(super) tags: Vec<String>,
}

impl Default for MockSandboxRuntime {
    fn default() -> Self {
        Self::new(BackendKind::ALL.to_vec(), vec!["cpu".into(), "kvm".into()])
    }
}

impl MockSandboxRuntime {
    pub fn new(supported: Vec<BackendKind>, tags: Vec<String>) -> Self {
        Self {
            sandboxes: Arc::new(DashMap::new()),
            snapshots: Arc::new(DashMap::new()),
            clone_restore_modes: Arc::new(DashMap::new()),
            actual_restore_modes: Arc::new(DashMap::new()),
            exported_blobs: Arc::new(DashMap::new()),
            next_pid: AtomicU32::new(10_000),
            preserve_sandboxes_on_drop: AtomicBool::new(false),
            uffd_telemetry: Mutex::new(UffdTelemetry::default()),
            supported,
            tags,
        }
    }

    pub(super) fn alloc_mock_pid(&self) -> u32 {
        self.next_pid.fetch_add(1, Ordering::Relaxed)
    }

    pub fn current_mock_pid(&self, sandbox_id: &SandboxId) -> Option<u32> {
        self.sandboxes.get(sandbox_id).map(|e| e.pid)
    }

    /// Simulate an unexpected sandbox/aether crash for testing `edge` `FAILED` transition.
    pub fn kill_abruptly(&self, sandbox_id: &SandboxId) {
        if let Some(mut entry) = self.sandboxes.get_mut(sandbox_id) {
            entry.alive = false;
        }
    }

    pub fn is_paused(&self, sandbox_id: &SandboxId) -> Option<bool> {
        self.sandboxes.get(sandbox_id).map(|e| e.paused)
    }

    pub fn network_rules(&self, sandbox_id: &SandboxId) -> Option<BTreeMap<String, bool>> {
        self.sandboxes
            .get(sandbox_id)
            .map(|e| e.network_rules.clone())
    }

    /// Inspect which `SnapshotRestoreMode` was supplied when `sandbox_id` was cloned from a snapshot.
    pub fn clone_restore_mode(&self, sandbox_id: &SandboxId) -> Option<SnapshotRestoreMode> {
        self.clone_restore_modes.get(sandbox_id).map(|m| *m)
    }

    /// Override the [`UffdTelemetry`] snapshot returned by [`SandboxRuntime::uffd_telemetry`].
    pub fn set_uffd_telemetry(&self, telemetry: UffdTelemetry) {
        *self.uffd_telemetry.lock() = telemetry;
    }
}

#[async_trait]
impl SandboxRuntime for MockSandboxRuntime {
    fn supported_backends(&self) -> Vec<BackendKind> {
        self.supported.clone()
    }

    fn hardware_tags(&self) -> Vec<String> {
        self.tags.clone()
    }

    async fn spawn(
        &self,
        spec: &SandboxSpawnSpec,
        rootfs: &MountedRootfs,
    ) -> ApiResult<SpawnedSandbox> {
        self.spawn_impl(spec, rootfs).await
    }

    async fn connect_aether(
        &self,
        sandbox_id: &SandboxId,
        endpoint: &AetherEndpoint,
    ) -> ApiResult<BoxedAetherStream> {
        self.connect_aether_impl(sandbox_id, endpoint).await
    }

    async fn is_alive(&self, sandbox_id: &SandboxId) -> ApiResult<bool> {
        Ok(self.sandboxes.get(sandbox_id).is_some_and(|e| e.alive))
    }

    async fn pause(&self, sandbox_id: &SandboxId) -> ApiResult<PauseMetrics> {
        self.pause_impl(sandbox_id).await
    }

    async fn resume(&self, sandbox_id: &SandboxId) -> ApiResult<ResumeMetrics> {
        self.resume_impl(sandbox_id).await
    }

    async fn update_network_rules(
        &self,
        sandbox_id: &SandboxId,
        rules: &BTreeMap<String, bool>,
        custom_allowlist: &[String],
    ) -> ApiResult<()> {
        self.update_network_rules_impl(sandbox_id, rules, custom_allowlist)
            .await
    }

    async fn stop(&self, sandbox_id: &SandboxId) -> ApiResult<()> {
        self.sandboxes.remove(sandbox_id);
        Ok(())
    }

    fn shutdown_blocking_cleanup(&self) {
        if !self.preserve_sandboxes_on_drop.load(Ordering::Acquire) {
            self.sandboxes.clear();
        }
    }

    async fn invoke_fncall(&self, req: &FnCallInvokeRequest) -> ApiResult<FnCallInvokeResponse> {
        self.invoke_fncall_impl(req).await
    }

    fn uffd_telemetry(&self) -> UffdTelemetry {
        *self.uffd_telemetry.lock()
    }

    async fn create_snapshot(
        &self,
        sandbox_id: &SandboxId,
        req: &CreateSnapshotRequest,
    ) -> ApiResult<SnapshotInfo> {
        self.create_snapshot_impl(sandbox_id, req).await
    }

    async fn list_snapshots(&self) -> ApiResult<Vec<SnapshotInfo>> {
        let mut out: Vec<SnapshotInfo> = self
            .snapshots
            .iter()
            .map(|e| e.value().info.clone())
            .collect();
        out.sort_by(|a, b| {
            b.created_at_ms
                .cmp(&a.created_at_ms)
                .then_with(|| a.snapshot_id.cmp(&b.snapshot_id))
        });
        Ok(out)
    }

    async fn get_snapshot(&self, snapshot_id: &str) -> ApiResult<SnapshotInfo> {
        self.snapshots
            .get(snapshot_id)
            .map(|e| e.value().info.clone())
            .ok_or_else(|| ApiError::not_found(format!("snapshot '{snapshot_id}' not found")))
    }

    async fn delete_snapshot(&self, snapshot_id: &str) -> ApiResult<()> {
        self.snapshots
            .remove(snapshot_id)
            .map(|_| ())
            .ok_or_else(|| ApiError::not_found(format!("snapshot '{snapshot_id}' not found")))
    }

    async fn clone_from_snapshot(
        &self,
        spec: &SandboxSpawnSpec,
        snapshot_id: &str,
        restore_mode: SnapshotRestoreMode,
    ) -> ApiResult<SpawnedSandbox> {
        self.clone_from_snapshot_impl(spec, snapshot_id, restore_mode)
            .await
    }

    async fn sandbox_restore_mode(&self, sandbox_id: &SandboxId) -> Option<String> {
        self.actual_restore_modes
            .get(sandbox_id)
            .map(|e| e.value().clone())
    }

    async fn sandbox_pid(&self, sandbox_id: &SandboxId) -> Option<u32> {
        self.sandbox_pid_impl(sandbox_id).await
    }

    async fn export_snapshot_chunk_manifest(
        &self,
        snapshot_id: &str,
    ) -> ApiResult<SnapshotChunkManifest> {
        self.export_snapshot_chunk_manifest_impl(snapshot_id).await
    }

    async fn read_snapshot_artifact_range(
        &self,
        snapshot_id: &str,
        artifact: &str,
        offset: u64,
        len: Option<u64>,
    ) -> ApiResult<(u64, Vec<u8>)> {
        let key = (snapshot_id.to_string(), artifact.to_string());
        if !self.exported_blobs.contains_key(&key) {
            let _ = self.export_snapshot_chunk_manifest_impl(snapshot_id).await?;
        }
        let blob = self.exported_blobs.get(&key).ok_or_else(|| {
            ApiError::not_found(format!(
                "artifact '{artifact}' for snapshot '{snapshot_id}' not found"
            ))
        })?;
        let total = blob.len() as u64;
        if offset > total {
            return Err(ApiError::invalid_argument(format!(
                "range offset {offset} exceeds artifact size {total}"
            )));
        }
        let start = offset as usize;
        let end = match len {
            Some(l) => offset.saturating_add(l).min(total) as usize,
            None => blob.len(),
        };
        Ok((total, blob[start..end].to_vec()))
    }

    async fn clone_from_remote_chunks_uffd(
        &self,
        spec: &SandboxSpawnSpec,
        manifest: &SnapshotChunkManifest,
        chunk_fetcher: Arc<dyn RemoteChunkFetcher>,
    ) -> ApiResult<SpawnedSandbox> {
        self.clone_from_remote_chunks_uffd_impl(spec, manifest, chunk_fetcher)
            .await
    }

    async fn materialize_remote_snapshot(
        &self,
        manifest: &SnapshotChunkManifest,
        chunk_fetcher: Arc<dyn RemoteChunkFetcher>,
    ) -> ApiResult<SnapshotInfo> {
        let mut full_blob = Vec::with_capacity(manifest.mem_blob_bytes as usize);
        for chunk in &manifest.chunks {
            let bytes = chunk_fetcher
                .fetch_range(
                    &manifest.info.snapshot_id,
                    "mem.blob",
                    chunk.blob_offset,
                    u64::from(chunk.len),
                )
                .await?;
            if bytes.len() != chunk.len as usize {
                return Err(ApiError::internal(format!(
                    "short chunk read while materializing '{}': expected {}, got {}",
                    manifest.info.snapshot_id,
                    chunk.len,
                    bytes.len()
                )));
            }
            full_blob.extend_from_slice(&bytes);
        }

        let (files, sessions) = decode_mock_upper_and_sessions(&manifest.upper_files_b64)?;
        if let Ok(vmstate) = B64_STD.decode(&manifest.vmstate_b64) {
            self.exported_blobs.insert(
                (manifest.info.snapshot_id.clone(), "vmstate.bin".into()),
                vmstate,
            );
        }
        self.exported_blobs.insert(
            (manifest.info.snapshot_id.clone(), "mem.blob".into()),
            full_blob,
        );
        self.snapshots.insert(
            manifest.info.snapshot_id.clone(),
            MockSnapshotEntry {
                info: manifest.info.clone(),
                files,
                sessions,
            },
        );
        Ok(manifest.info.clone())
    }

    fn set_preserve_sandboxes_on_drop(&self, preserve: bool) {
        self.preserve_sandboxes_on_drop
            .store(preserve, Ordering::Release);
    }

    fn preserve_sandboxes_on_drop(&self) -> bool {
        self.preserve_sandboxes_on_drop.load(Ordering::Acquire)
    }

    async fn reattach_sandbox(&self, spec: &SandboxReattachSpec) -> ApiResult<()> {
        self.reattach_sandbox_impl(spec).await
    }
}

#[allow(clippy::type_complexity)]
pub(super) fn decode_mock_upper_and_sessions(
    upper_files_b64: &BTreeMap<String, String>,
) -> ApiResult<(
    BTreeMap<PathBuf, Vec<u8>>,
    BTreeMap<String, BTreeMap<String, String>>,
)> {
    let mut files = BTreeMap::new();
    let mut sessions = BTreeMap::new();
    for (rel, b64) in upper_files_b64 {
        let raw = B64_STD
            .decode(b64)
            .map_err(|e| ApiError::internal(format!("invalid base64 in snapshot upper: {e}")))?;
        if rel == ".stratabox_mock_sessions.json" {
            if let Ok(parsed) = serde_json::from_slice(&raw) {
                sessions = parsed;
            }
            continue;
        }
        let mut clean = PathBuf::new();
        for comp in Path::new(rel).components() {
            if let std::path::Component::Normal(seg) = comp {
                clean.push(seg);
            }
        }
        if !clean.as_os_str().is_empty() {
            files.insert(clean, raw);
        }
    }
    Ok((files, sessions))
}
