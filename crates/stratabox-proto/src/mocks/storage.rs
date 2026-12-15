//! Temporary-directory-backed mock `StorageProvider` for unprivileged unit tests.

use crate::error::{ApiError, ApiResult};
use crate::id::SandboxId;
use crate::models::{
    FileChangeKind, LayerInfo, ModifiedFileEntry, PackDiffRequest, PackDiffResponse,
    UploadLayerRequest,
};
use crate::traits::{
    infer_layer_kind, BlockIoTelemetry, MountedRootfs, RootfsSpec, StorageProvider,
};
use async_trait::async_trait;
use parking_lot::Mutex;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use uuid::Uuid;

/// Temporary-directory-backed mock `StorageProvider` for unit testing `stratabox-edge` without root.
pub struct MockStorageProvider {
    base_temp: tempfile::TempDir,
    layers: Mutex<Vec<LayerInfo>>,
    packed_count: AtomicU64,
    cleaned_up_ids: Mutex<Vec<SandboxId>>,
    recovered_rootfs_ids: Mutex<Vec<SandboxId>>,
    block_io_telemetry: Mutex<BlockIoTelemetry>,
}

impl MockStorageProvider {
    pub fn new(initial_layers: Vec<String>) -> Self {
        let infos = initial_layers
            .into_iter()
            .map(|layer_id| LayerInfo {
                kind: infer_layer_kind(&layer_id),
                sha256: mock_hex_digest(layer_id.as_bytes()),
                size_bytes: 4096,
                layer_id,
                edge_ids: Vec::new(),
                oci_config: None,
            })
            .collect();
        Self {
            base_temp: tempfile::tempdir().expect("create MockStorageProvider tempdir"),
            layers: Mutex::new(infos),
            packed_count: AtomicU64::new(0),
            cleaned_up_ids: Mutex::new(Vec::new()),
            recovered_rootfs_ids: Mutex::new(Vec::new()),
            block_io_telemetry: Mutex::new(BlockIoTelemetry::default()),
        }
    }

    pub fn cleaned_up_sandbox_ids(&self) -> Vec<SandboxId> {
        self.cleaned_up_ids.lock().clone()
    }

    pub fn recovered_rootfs_sandbox_ids(&self) -> Vec<SandboxId> {
        self.recovered_rootfs_ids.lock().clone()
    }

    /// Override the [`BlockIoTelemetry`] snapshot returned by [`StorageProvider::block_io_telemetry`].
    pub fn set_block_io_telemetry(&self, telemetry: BlockIoTelemetry) {
        *self.block_io_telemetry.lock() = telemetry;
    }
}

fn mock_hex_digest(bytes: &[u8]) -> String {
    // Deterministic 64-char hex digest (FNV-1a seeded across 4 lanes) for mock tests without sha2.
    let mut out = String::with_capacity(64);
    for lane in 0u64..4 {
        let mut h: u64 = 0xcbf29ce484222325u64 ^ lane.wrapping_mul(0x9e3779b97f4a7c15);
        for &b in bytes {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x100000001b3);
        }
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{h:016x}");
    }
    out
}

pub(super) fn scan_mock_upper_dir(
    upper_dir: &Path,
    lower_dirs: &[PathBuf],
) -> ApiResult<Vec<ModifiedFileEntry>> {
    if !upper_dir.exists() {
        return Ok(Vec::new());
    }
    let mut entries = Vec::new();
    let mut stack = vec![(upper_dir.to_path_buf(), PathBuf::new())];
    while let Some((cur_dir, rel_dir)) = stack.pop() {
        let rd = match std::fs::read_dir(&cur_dir) {
            Ok(rd) => rd,
            Err(_) => continue,
        };
        for item in rd.flatten() {
            let name_os = item.file_name();
            let name = name_os.to_string_lossy();
            let path = item.path();
            if name == ".wh..wh..opq" {
                let dir_path = if rel_dir.as_os_str().is_empty() {
                    "/".to_string()
                } else {
                    format!("/{}", rel_dir.to_string_lossy().replace('\\', "/"))
                };
                entries.push(ModifiedFileEntry {
                    path: dir_path,
                    change: FileChangeKind::OpaqueDir,
                    size_bytes: 0,
                });
                continue;
            }
            if let Some(target_name) = name.strip_prefix(".wh.") {
                if !target_name.is_empty() && !target_name.starts_with(".wh.") {
                    let rel = rel_dir.join(target_name);
                    entries.push(ModifiedFileEntry {
                        path: format!("/{}", rel.to_string_lossy().replace('\\', "/")),
                        change: FileChangeKind::Deleted,
                        size_bytes: 0,
                    });
                    continue;
                }
            }

            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            let rel = rel_dir.join(&name_os);
            let display = format!("/{}", rel.to_string_lossy().replace('\\', "/"));

            #[cfg(unix)]
            {
                use std::os::unix::fs::{FileTypeExt, MetadataExt};
                if meta.file_type().is_char_device() && meta.rdev() == 0 {
                    entries.push(ModifiedFileEntry {
                        path: display,
                        change: FileChangeKind::Deleted,
                        size_bytes: 0,
                    });
                    continue;
                }
            }

            if meta.file_type().is_dir() {
                stack.push((path, rel));
            } else if meta.file_type().is_file() || meta.file_type().is_symlink() {
                let in_lower = lower_dirs
                    .iter()
                    .any(|ld| std::fs::symlink_metadata(ld.join(&rel)).is_ok());
                entries.push(ModifiedFileEntry {
                    path: display,
                    change: if in_lower {
                        FileChangeKind::Modified
                    } else {
                        FileChangeKind::Added
                    },
                    size_bytes: meta.len(),
                });
            }
        }
    }
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(entries)
}

impl Default for MockStorageProvider {
    fn default() -> Self {
        Self::new(vec![
            "base/ubuntu:24.04".to_string(),
            "ws/demo:v1".to_string(),
            "tk/harness:v4.1".to_string(),
        ])
    }
}

#[async_trait]
impl StorageProvider for MockStorageProvider {
    async fn prepare_rootfs(&self, spec: &RootfsSpec) -> ApiResult<MountedRootfs> {
        let root = self.base_temp.path().join(spec.sandbox_id.as_str());
        let merged_dir = root.join("merged");
        let upper_dir = root.join("upper");
        let work_dir = root.join("work");
        tokio::fs::create_dir_all(&merged_dir)
            .await
            .map_err(|e| ApiError::internal(e.to_string()))?;
        tokio::fs::create_dir_all(&upper_dir)
            .await
            .map_err(|e| ApiError::internal(e.to_string()))?;
        tokio::fs::create_dir_all(&work_dir)
            .await
            .map_err(|e| ApiError::internal(e.to_string()))?;

        Ok(MountedRootfs {
            sandbox_id: spec.sandbox_id.clone(),
            merged_dir,
            upper_dir,
            work_dir,
            lower_dirs: Vec::new(),
            pmem_layer_files: Vec::new(),
            pmem_layer_blobs: Vec::new(),
            writable_block_dev: None,
            docker_block_dev: None,
        })
    }

    async fn pack_diff(
        &self,
        _sandbox_id: &SandboxId,
        upper_dir: &Path,
        req: &PackDiffRequest,
    ) -> ApiResult<PackDiffResponse> {
        let mut scrubbed = 0usize;
        for rel in &req.scrub_paths {
            let trimmed = rel.trim_start_matches('/');
            let candidate = upper_dir.join(trimmed);
            if tokio::fs::metadata(&candidate).await.is_ok() {
                let _ = tokio::fs::remove_file(&candidate).await;
                let _ = tokio::fs::remove_dir_all(&candidate).await;
                scrubbed += 1;
            }
        }
        let seq = self.packed_count.fetch_add(1, Ordering::Relaxed) + 1;
        let layer_id = req
            .layer_id
            .clone()
            .unwrap_or_else(|| format!("ws/packed-{seq}-{}", Uuid::new_v4().simple()));
        {
            let mut guard = self.layers.lock();
            guard.retain(|l| l.layer_id != layer_id);
            guard.push(LayerInfo {
                layer_id: layer_id.clone(),
                kind: req.layer_kind,
                size_bytes: 4096,
                sha256: mock_hex_digest(layer_id.as_bytes()),
                edge_ids: Vec::new(),
                oci_config: None,
            });
        }
        Ok(PackDiffResponse {
            layer_id,
            layer_kind: req.layer_kind,
            size_bytes: 4096,
            scrubbed_entries: scrubbed,
        })
    }

    async fn cleanup_rootfs(
        &self,
        sandbox_id: &SandboxId,
        _rootfs: &MountedRootfs,
    ) -> ApiResult<()> {
        self.cleaned_up_ids.lock().push(sandbox_id.clone());
        let root = self.base_temp.path().join(sandbox_id.as_str());
        let _ = tokio::fs::remove_dir_all(root).await;
        Ok(())
    }

    fn cleanup_rootfs_blocking(
        &self,
        sandbox_id: &SandboxId,
        _rootfs: &MountedRootfs,
    ) -> ApiResult<()> {
        self.cleaned_up_ids.lock().push(sandbox_id.clone());
        let root = self.base_temp.path().join(sandbox_id.as_str());
        let _ = std::fs::remove_dir_all(root);
        Ok(())
    }

    fn register_recovered_rootfs(&self, rootfs: &MountedRootfs) {
        self.recovered_rootfs_ids
            .lock()
            .push(rootfs.sandbox_id.clone());
    }

    fn cached_layers(&self) -> Vec<String> {
        self.layers
            .lock()
            .iter()
            .map(|l| l.layer_id.clone())
            .collect()
    }

    fn list_layer_infos(&self) -> Vec<LayerInfo> {
        self.layers.lock().clone()
    }

    fn get_layer_info(&self, layer_id: &str) -> Option<LayerInfo> {
        self.layers
            .lock()
            .iter()
            .find(|l| l.layer_id == layer_id)
            .cloned()
    }

    async fn upload_layer_archive(&self, req: &UploadLayerRequest) -> ApiResult<LayerInfo> {
        let layer_id = req.layer_id.trim();
        if layer_id.is_empty() {
            return Err(ApiError::invalid_argument("layer_id must not be empty"));
        }
        let bytes = req
            .decode_archive()
            .map_err(|e| ApiError::invalid_argument(format!("invalid archive_b64: {e}")))?;

        let mut guard = self.layers.lock();
        if !req.overwrite && guard.iter().any(|l| l.layer_id == layer_id) {
            return Err(ApiError::already_exists(format!(
                "layer '{layer_id}' already exists"
            )));
        }
        guard.retain(|l| l.layer_id != layer_id);
        let info = LayerInfo {
            layer_id: layer_id.to_string(),
            kind: req.kind,
            size_bytes: bytes.len() as u64,
            sha256: mock_hex_digest(&bytes),
            edge_ids: Vec::new(),
            oci_config: None,
        };
        guard.push(info.clone());
        Ok(info)
    }

    async fn delete_layer(&self, layer_id: &str) -> ApiResult<bool> {
        let mut guard = self.layers.lock();
        let before = guard.len();
        guard.retain(|l| l.layer_id != layer_id);
        Ok(guard.len() < before)
    }

    fn list_modified_files(&self, rootfs: &MountedRootfs) -> ApiResult<Vec<ModifiedFileEntry>> {
        scan_mock_upper_dir(&rootfs.upper_dir, &rootfs.lower_dirs)
    }

    fn block_io_telemetry(&self) -> BlockIoTelemetry {
        self.block_io_telemetry.lock().clone()
    }
}
