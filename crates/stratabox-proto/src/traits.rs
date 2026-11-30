//! Clean async trait boundaries (`StorageProvider` & `SandboxRuntime`) and subsystem specs
//! decoupling `stratabox-edge`, `stratabox-storage`, and `stratabox-sandbox`.

use crate::error::{ApiError, ApiResult};
use crate::id::SandboxId;
use crate::models::{
    BackendKind, CreateSandboxRequest, CreateSnapshotRequest, FnCallInvokeRequest,
    FnCallInvokeResponse, ImportOciLayerRequest, LayerInfo, LayerKind, ModifiedFileEntry,
    OciRuntimeConfig, PackDiffRequest, PackDiffResponse, SandboxState, SnapshotChunkManifest,
    SnapshotInfo, SnapshotRestoreMode, UploadLayerRequest,
};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};

#[cfg(any(test, feature = "test-utils"))]
pub use crate::mocks::{MockSandboxRuntime, MockStorageProvider};

pub trait AsyncReadWrite: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncReadWrite for T {}

pub type BoxedAetherStream = Box<dyn AsyncReadWrite>;

/// Specification passed from `stratabox-edge` to `StorageProvider::prepare_rootfs`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RootfsSpec {
    pub sandbox_id: SandboxId,
    pub backend: BackendKind,
    pub base_layer: Option<String>,
    pub workspace_layers: Vec<String>,
    pub toolkit_layers: Vec<String>,
    pub scratch_quota_mb: Option<u64>,
    pub enable_docker_disk: bool,
}

/// Provisioned rootfs & block attachments returned by `StorageProvider::prepare_rootfs`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MountedRootfs {
    pub sandbox_id: SandboxId,
    /// Merged `overlayfs` mountpoint (Container rootfs).
    pub merged_dir: PathBuf,
    /// Node-local writable `upperdir` absorbing runtime writes and `pack_diff` snapshots.
    pub upper_dir: PathBuf,
    /// Node-local `overlayfs` `workdir`.
    pub work_dir: PathBuf,
    /// Ordered read-only lower directories (`toolkit_K..toolkit_1, workspace_N..1, base`).
    pub lower_dirs: Vec<PathBuf>,
    /// Read-only EROFS image files attachable via `virtio-pmem` (`-o dax`) in MicroVMs.
    pub pmem_layer_files: Vec<PathBuf>,
    /// Optional companion `--blobdev` files aligned index-by-index with `pmem_layer_files`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pmem_layer_blobs: Vec<Option<PathBuf>>,
    /// Optional writable CoW block/image device (`/dev/loopN` over `fuse.stratabox` / `ext4`) for VM upper storage.
    pub writable_block_dev: Option<PathBuf>,
    /// Optional dedicated raw `ext4` disk for `/var/lib/docker` inside MicroVMs.
    pub docker_block_dev: Option<PathBuf>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageStats {
    pub bytes_fetched_remote: u64,
    pub chunks_fetched: u64,
    pub cache_hits: u64,
    pub bytes_written_local: u64,
}

/// Composable layer storage, on-demand EROFS/FUSE mounting, and `pack_diff` provider.
#[async_trait]
pub trait StorageProvider: Send + Sync {
    /// Mount composable read-only layers + node-local writable scratch for `spec.sandbox_id`.
    async fn prepare_rootfs(&self, spec: &RootfsSpec) -> ApiResult<MountedRootfs>;

    /// Scrub residual build secrets/UIDs from `upper_dir` and package into an immutable layer.
    async fn pack_diff(
        &self,
        sandbox_id: &SandboxId,
        upper_dir: &Path,
        req: &PackDiffRequest,
    ) -> ApiResult<PackDiffResponse>;

    /// Unmount merged rootfs, detach any loop/CoW block devices, and remove scratch directories.
    async fn cleanup_rootfs(&self, sandbox_id: &SandboxId, rootfs: &MountedRootfs)
        -> ApiResult<()>;

    /// Synchronously unmount merged rootfs, detach loop devices, and remove scratch directories
    /// during non-async `Drop` teardown.
    fn cleanup_rootfs_blocking(
        &self,
        _sandbox_id: &SandboxId,
        _rootfs: &MountedRootfs,
    ) -> ApiResult<()> {
        Ok(())
    }

    /// Synchronously tear down all active mounts, FUSE servers, and loop devices on this provider.
    fn shutdown_blocking_cleanup(&self) {}

    /// Re-register a live sandbox's mounted rootfs after an `EdgeDaemon` hot upgrade or restart
    /// so active layer reference counts and subsequent teardown stay consistent.
    fn register_recovered_rootfs(&self, _rootfs: &MountedRootfs) {}

    /// Re-register a recovered sandbox rootfs together with its requested layer IDs so L2
    /// reference counts stay pinned until `cleanup_rootfs`.
    fn register_recovered_rootfs_with_layers(
        &self,
        rootfs: &MountedRootfs,
        _layer_ids: &[String],
    ) {
        self.register_recovered_rootfs(rootfs);
    }

    /// Configure whether `Drop` / `shutdown_blocking_cleanup` preserves active sandbox mounts
    /// across an `EdgeDaemon` hot upgrade.
    fn set_preserve_sandboxes_on_drop(&self, _preserve: bool) {}

    /// Query whether active sandbox mounts are configured to survive `Drop`.
    fn preserve_sandboxes_on_drop(&self) -> bool {
        false
    }

    /// List layer IDs currently cached/available on this node (reported in `EdgeHeartbeatSnapshot`).
    fn cached_layers(&self) -> Vec<String>;

    /// Returns `true` if `layer_id` exists in local cache or backing store.
    fn has_layer(&self, layer_id: &str) -> bool {
        self.cached_layers().iter().any(|l| l == layer_id)
    }

    /// List detailed metadata for all layers currently available on this node.
    fn list_layer_infos(&self) -> Vec<LayerInfo> {
        self.cached_layers()
            .into_iter()
            .map(|layer_id| LayerInfo {
                kind: infer_layer_kind(&layer_id),
                layer_id,
                size_bytes: 0,
                sha256: String::new(),
                edge_ids: Vec::new(),
                oci_config: None,
            })
            .collect()
    }

    /// Look up detailed metadata for a single layer by `layer_id`.
    fn get_layer_info(&self, layer_id: &str) -> Option<LayerInfo> {
        self.list_layer_infos()
            .into_iter()
            .find(|info| info.layer_id == layer_id)
    }

    /// Look up OCI image runtime metadata (`Env`, `WorkingDir`, `User`, `Entrypoint`, `Cmd`) for `layer_id`.
    fn get_layer_oci_config(&self, layer_id: &str) -> Option<OciRuntimeConfig> {
        self.get_layer_info(layer_id)
            .and_then(|info| info.oci_config)
    }

    /// Import an OCI image (`docker:<ref>`, local OCI layout dir, or `docker save` tarball)
    /// into an immutable EROFS layer.
    async fn import_oci_layer(&self, _req: &ImportOciLayerRequest) -> ApiResult<LayerInfo> {
        Err(ApiError::invalid_argument(
            "import_oci_layer is not supported by this StorageProvider",
        ))
    }

    /// Import a pre-staged tarball file (`rootfs_tar` or `oci_tar`) from host disk into an immutable layer.
    async fn import_layer_file(
        &self,
        _layer_id: &str,
        _kind: LayerKind,
        _path: &Path,
        _format: &str,
        _overwrite: bool,
    ) -> ApiResult<LayerInfo> {
        Err(ApiError::invalid_argument(
            "import_layer_file is not supported by this StorageProvider",
        ))
    }

    /// Upload and compile a tar/tar.gz archive into an immutable layer.
    async fn upload_layer_archive(&self, _req: &UploadLayerRequest) -> ApiResult<LayerInfo> {
        Err(ApiError::invalid_argument(
            "upload_layer_archive is not supported by this StorageProvider",
        ))
    }

    /// Delete a registered layer from catalog/local storage. Returns `true` if it existed.
    async fn delete_layer(&self, _layer_id: &str) -> ApiResult<bool> {
        Err(ApiError::invalid_argument(
            "delete_layer is not supported by this StorageProvider",
        ))
    }

    /// Walk the sandbox's writable upperdir and classify added/modified/deleted entries relative
    /// to read-only lower layers.
    fn list_modified_files(&self, _rootfs: &MountedRootfs) -> ApiResult<Vec<ModifiedFileEntry>> {
        Ok(Vec::new())
    }

    /// Cumulative I/O counters for storage telemetry.
    fn storage_stats(&self) -> StorageStats {
        StorageStats::default()
    }
}

pub(crate) fn infer_layer_kind(layer_id: &str) -> LayerKind {
    if layer_id.starts_with("base/") || layer_id.starts_with("base:") {
        LayerKind::Base
    } else if layer_id.starts_with("tk/") || layer_id.starts_with("toolkit/") {
        LayerKind::Toolkit
    } else {
        LayerKind::Workspace
    }
}

/// Host-side transport endpoint exposed by an in-sandbox `aether` daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AetherEndpoint {
    UnixSocket { path: PathBuf },
    Vsock { cid: u32, port: u32 },
    Tcp { addr: String },
    MockInMemory { key: String },
}

#[derive(Debug, Clone)]
pub struct SandboxSpawnSpec {
    pub sandbox_id: SandboxId,
    pub request: CreateSandboxRequest,
    /// Host-private runtime directory (never mounted inside untrusted sandbox rootfs).
    pub host_runtime_dir: PathBuf,
}

#[derive(Debug, Clone)]
pub struct SpawnedSandbox {
    pub sandbox_id: SandboxId,
    pub pid: Option<u32>,
    pub aether_endpoint: AetherEndpoint,
    pub cgroup_path: Option<PathBuf>,
    pub rootfs: Option<MountedRootfs>,
}

/// Persisted sandbox metadata passed to `SandboxRuntime::reattach_sandbox` to re-adopt a live or
/// paused sandbox across an `EdgeDaemon` hot upgrade or restart.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxReattachSpec {
    pub sandbox_id: SandboxId,
    pub request: CreateSandboxRequest,
    pub state: SandboxState,
    pub pid: Option<u32>,
    pub aether_endpoint: AetherEndpoint,
    pub cgroup_path: Option<PathBuf>,
    pub rootfs: Option<MountedRootfs>,
    pub host_runtime_dir: PathBuf,
    pub restore_mode: Option<String>,
    #[serde(default)]
    pub allocated_gpus: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PauseMetrics {
    /// Actual physical/cgroup memory reduction (`mem_before.saturating_sub(mem_after)`).
    pub reclaimed_bytes: u64,
    /// Explicit cgroup v2 `memory.current` (or VMM RSS) delta in bytes.
    #[serde(default)]
    pub cgroup_reclaimed_bytes: u64,
    /// Virtual address bytes scanned/advised via `process_madvise(MADV_PAGEOUT / MADV_COLD)`.
    #[serde(default)]
    pub advised_vma_bytes: u64,
    /// Optional VM snapshot kind (`"full"` or `"diff"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_kind: Option<String>,
    /// Logical snapshot memory size in bytes (for VM snapshots).
    #[serde(default)]
    pub snapshot_bytes: u64,
    /// Actual sparse dirty memory bytes captured in this snapshot (for VM snapshots).
    #[serde(default)]
    pub dirty_bytes: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResumeMetrics {
    pub prefetched_bytes: u64,
    pub duration_ms: u64,
    /// Optional VM memory restore mode (`"uffd"` or `"file"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restore_mode: Option<String>,
    /// Number of guest page faults lazily served via UFFD by the time resume completed.
    #[serde(default)]
    pub uffd_faults_served: u64,
}

/// Live and cumulative `FnCall` warm worker pool telemetry reported in `EdgeHeartbeatSnapshot`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FnCallPoolTelemetry {
    /// Total pre-warmed worker slots configured in this node's `FnCall` pool.
    pub warm_pool_slots: u64,
    /// Cumulative invocations served via a warm worker fast path (`warm_hit = true`).
    pub warm_hits: u64,
    /// Cumulative `FnCall` invocations handled by this runtime.
    pub total_invocations: u64,
    /// Cumulative compilation cache hits served by this node's `FnCall` compiler cache pool.
    #[serde(default)]
    pub compile_cache_hits: u64,
    /// Cumulative compilation cache misses recorded by this node's `FnCall` compiler cache pool.
    #[serde(default)]
    pub compile_cache_misses: u64,
}

/// Backend execution runtime (`Container`, `MicroVm`, `FullVm`, and warm `FnCall` pools).
#[async_trait]
pub trait SandboxRuntime: Send + Sync {
    /// Backends supported on this host node.
    fn supported_backends(&self) -> Vec<BackendKind>;

    /// Hardware capability tags (e.g., `["cpu", "kvm"]` or `["gpu", "mig"]`).
    fn hardware_tags(&self) -> Vec<String> {
        vec!["cpu".to_string()]
    }

    /// GPU / MIG slice UUIDs currently leased to `sandbox_id` (empty when `gpu_mode == GpuMode::None`).
    fn sandbox_allocated_gpus(&self, _sandbox_id: &SandboxId) -> Vec<String> {
        Vec::new()
    }

    /// Spawn a stateful sandbox (`Container`, `MicroVm`, or `FullVm`) with `aether` running inside.
    async fn spawn(
        &self,
        spec: &SandboxSpawnSpec,
        rootfs: &MountedRootfs,
    ) -> ApiResult<SpawnedSandbox>;

    /// Open a framed stream connection to the sandbox's `aether` daemon.
    async fn connect_aether(
        &self,
        _sandbox_id: &SandboxId,
        endpoint: &AetherEndpoint,
    ) -> ApiResult<BoxedAetherStream> {
        match endpoint {
            AetherEndpoint::UnixSocket { path } => {
                let s = tokio::net::UnixStream::connect(path).await.map_err(|e| {
                    ApiError::sandbox_failed(format!(
                        "failed connecting to aether UDS {}: {e}",
                        path.display()
                    ))
                })?;
                Ok(Box::new(s))
            }
            AetherEndpoint::Tcp { addr } => {
                let s = tokio::net::TcpStream::connect(addr).await.map_err(|e| {
                    ApiError::sandbox_failed(format!("failed connecting to aether TCP {addr}: {e}"))
                })?;
                Ok(Box::new(s))
            }
            AetherEndpoint::Vsock { cid, port } => Err(ApiError::internal(format!(
                "AF_VSOCK connect ({cid}:{port}) must be implemented by VM SandboxRuntime"
            ))),
            AetherEndpoint::MockInMemory { key } => Err(ApiError::internal(format!(
                "MockInMemory endpoint ({key}) only valid with MockSandboxRuntime"
            ))),
        }
    }

    /// Liveness probe for background `edge` health monitoring.
    async fn is_alive(&self, sandbox_id: &SandboxId) -> ApiResult<bool>;

    /// Freeze sandbox and reclaim resident pages (`cgroup.freeze` + `memory.reclaim` or VM snapshot).
    async fn pause(&self, sandbox_id: &SandboxId) -> ApiResult<PauseMetrics>;

    /// Prefetch evicted pages (`MADV_WILLNEED`) and unfreeze/restore sandbox.
    async fn resume(&self, sandbox_id: &SandboxId) -> ApiResult<ResumeMetrics>;

    /// Hot-update per-sandbox network policy (`network_rules` + `custom_allowlist`).
    async fn update_network_rules(
        &self,
        sandbox_id: &SandboxId,
        rules: &BTreeMap<String, bool>,
        custom_allowlist: &[String],
    ) -> ApiResult<()>;

    /// Deterministically terminate all sandbox processes (`cgroup.kill` / VM kill) and netns rules.
    async fn stop(&self, sandbox_id: &SandboxId) -> ApiResult<()>;

    /// Synchronously terminate all active sandboxes and worker pools during non-async `Drop`.
    fn shutdown_blocking_cleanup(&self) {}

    /// Execute a stateless invocation on the pre-warmed `FnCall` fast path (bypassing `aether`).
    async fn invoke_fncall(&self, req: &FnCallInvokeRequest) -> ApiResult<FnCallInvokeResponse>;

    /// Inspect live and cumulative `FnCall` warm worker pool telemetry on this host node.
    fn fncall_pool_telemetry(&self) -> FnCallPoolTelemetry {
        FnCallPoolTelemetry::default()
    }

    /// Capture a reusable VM snapshot template (`Full` or incremental `Diff`) from a live sandbox.
    async fn create_snapshot(
        &self,
        _sandbox_id: &SandboxId,
        _req: &CreateSnapshotRequest,
    ) -> ApiResult<SnapshotInfo> {
        Err(ApiError::invalid_argument(
            "snapshots not supported by this runtime",
        ))
    }

    /// List all snapshot templates currently stored on this host node.
    async fn list_snapshots(&self) -> ApiResult<Vec<SnapshotInfo>> {
        Ok(Vec::new())
    }

    /// Retrieve metadata for a single snapshot template by `snapshot_id`.
    async fn get_snapshot(&self, snapshot_id: &str) -> ApiResult<SnapshotInfo> {
        Err(ApiError::not_found(format!(
            "snapshot '{snapshot_id}' not found"
        )))
    }

    /// Delete a stored snapshot template by `snapshot_id`.
    async fn delete_snapshot(&self, snapshot_id: &str) -> ApiResult<()> {
        Err(ApiError::not_found(format!(
            "snapshot '{snapshot_id}' not found"
        )))
    }

    /// Clone a new sandbox directly from an existing snapshot template (`Auto`, `File`, or `Uffd`).
    async fn clone_from_snapshot(
        &self,
        _spec: &SandboxSpawnSpec,
        _snapshot_id: &str,
        _restore_mode: SnapshotRestoreMode,
    ) -> ApiResult<SpawnedSandbox> {
        Err(ApiError::invalid_argument(
            "snapshot cloning not supported by this runtime",
        ))
    }

    /// Query the effective memory restore mode (`"uffd"` or `"file"`) used for a cloned/restored sandbox.
    async fn sandbox_restore_mode(&self, _sandbox_id: &SandboxId) -> Option<String> {
        None
    }

    /// Query the current live host PID for `sandbox_id` (`None` if unknown, stopped, or when a
    /// `MicroVm` / `FullVm` is currently `Paused` with its hypervisor process exited).
    async fn sandbox_pid(&self, _sandbox_id: &SandboxId) -> Option<u32> {
        None
    }

    /// Export a locally stored snapshot into a portable 256 KiB [`SnapshotChunkManifest`].
    async fn export_snapshot_chunk_manifest(
        &self,
        snapshot_id: &str,
    ) -> ApiResult<SnapshotChunkManifest> {
        Err(ApiError::not_found(format!(
            "snapshot '{snapshot_id}' not found"
        )))
    }

    /// Read a byte range `[offset, offset + len)` from an exported snapshot artifact
    /// (`"mem.blob"`, `"vmstate.bin"`, `"rwdisk.blob"`, `"dockerdisk.blob"`), returning
    /// `(total_artifact_bytes, slice_bytes)`.
    async fn read_snapshot_artifact_range(
        &self,
        snapshot_id: &str,
        _artifact: &str,
        _offset: u64,
        _len: Option<u64>,
    ) -> ApiResult<(u64, Vec<u8>)> {
        Err(ApiError::not_found(format!(
            "snapshot '{snapshot_id}' artifact not found"
        )))
    }

    /// Cold-node 1st clone: immediately boot a cloned sandbox in `UFFD` mode, lazily fetching
    /// missing 256 KiB chunks via `chunk_fetcher` before local disk materialization finishes.
    async fn clone_from_remote_chunks_uffd(
        &self,
        _spec: &SandboxSpawnSpec,
        _manifest: &SnapshotChunkManifest,
        _chunk_fetcher: Arc<dyn RemoteChunkFetcher>,
    ) -> ApiResult<SpawnedSandbox> {
        Err(ApiError::invalid_argument(
            "remote UFFD snapshot cloning not supported by this runtime",
        ))
    }

    /// Atomically materialize a remote chunked snapshot into the local snapshot template cache
    /// so subsequent `Auto` clones use `File` (`MAP_PRIVATE` host Page Cache) mode.
    async fn materialize_remote_snapshot(
        &self,
        _manifest: &SnapshotChunkManifest,
        _chunk_fetcher: Arc<dyn RemoteChunkFetcher>,
    ) -> ApiResult<SnapshotInfo> {
        Err(ApiError::invalid_argument(
            "remote snapshot materialization not supported by this runtime",
        ))
    }

    /// Configure whether `Drop` / `shutdown_blocking_cleanup` preserves live stateful sandboxes
    /// (`Container`, `MicroVm`, `FullVm`) on the host for zero-downtime `EdgeDaemon` hot upgrades,
    /// while still tearing down stateless `FnCall` warm worker pools.
    fn set_preserve_sandboxes_on_drop(&self, _preserve: bool) {}

    /// Query whether stateful sandboxes are currently configured to survive `Drop`.
    fn preserve_sandboxes_on_drop(&self) -> bool {
        false
    }

    /// Re-adopt an already-running or paused stateful sandbox on the host during `EdgeDaemon`
    /// startup recovery (`recover_sandboxes`) without restarting or unfreezing it.
    async fn reattach_sandbox(&self, _spec: &SandboxReattachSpec) -> ApiResult<()> {
        Err(ApiError::invalid_argument(
            "sandbox re-attach is not supported by this runtime",
        ))
    }
}

/// Pluggable async byte-range reader over SharedDir, S3 HTTP `Range`, or Peer-Edge HTTP `Range`.
#[async_trait]
pub trait RemoteChunkFetcher: Send + Sync {
    async fn fetch_range(
        &self,
        snapshot_id: &str,
        artifact: &str,
        offset: u64,
        len: u64,
    ) -> ApiResult<Vec<u8>>;
}
