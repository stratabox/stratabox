//! Snapshot catalog, metadata sidecars, and top-level `LinuxSandboxRuntime` snapshot dispatch.

mod container_fork;
mod export;
mod rootfs_cow;
mod vm_clone;

pub(in crate::runtime) use self::export::materialize_remote_into_store;

use crate::firecracker::{
    clone_firecracker_from_snapshot_with_telemetry, manifest_to_snapshot_info,
};
use crate::runtime::{LinuxSandboxRuntime, ManagedSandbox};
use crate::uffd::{validate_snapshot_id, SnapshotTemplateManifest, SnapshotTemplateStore};
use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use stratabox_proto::error::{ApiError, ApiResult, ErrorCode};
use stratabox_proto::id::SandboxId;
use stratabox_proto::models::{
    BackendKind, CreateSnapshotRequest, SnapshotChunkManifest, SnapshotInfo, SnapshotRestoreMode,
};
use stratabox_proto::traits::{RemoteChunkFetcher, SandboxSpawnSpec, SpawnedSandbox};
use tokio::sync::Notify;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(in crate::runtime) struct ContainerSnapshotSidecar {
    pub(in crate::runtime) upper_template_dir: PathBuf,
    #[serde(default)]
    pub(in crate::runtime) lower_dirs: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::runtime) criu_images_dir: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::runtime) init_user: Option<String>,
    #[serde(default)]
    pub(in crate::runtime) env: BTreeMap<String, String>,
}

pub(super) fn save_container_sidecar(
    tpl_dir: &Path,
    sidecar: &ContainerSnapshotSidecar,
) -> ApiResult<()> {
    let bytes =
        serde_json::to_vec_pretty(sidecar).map_err(|e| ApiError::internal(e.to_string()))?;
    fs::write(tpl_dir.join("container_meta.json"), bytes)
        .map_err(|e| ApiError::internal(e.to_string()))
}

pub(super) fn load_container_sidecar(tpl_dir: &Path) -> ApiResult<ContainerSnapshotSidecar> {
    let path = tpl_dir.join("container_meta.json");
    if path.is_file() {
        let bytes = fs::read(&path).map_err(|e| ApiError::internal(e.to_string()))?;
        serde_json::from_slice(&bytes).map_err(|e| ApiError::internal(e.to_string()))
    } else {
        Ok(ContainerSnapshotSidecar {
            upper_template_dir: tpl_dir.join("upper_template"),
            lower_dirs: Vec::new(),
            criu_images_dir: None,
            init_user: None,
            env: BTreeMap::new(),
        })
    }
}

pub(super) fn resolve_new_snapshot_id(
    store: &SnapshotTemplateStore,
    custom: Option<&str>,
) -> ApiResult<String> {
    match custom {
        Some(c) => {
            let trimmed = c.trim();
            validate_snapshot_id(trimmed)?;
            if store.manifest_path(trimmed)?.exists() {
                return Err(ApiError::already_exists(format!(
                    "snapshot '{trimmed}' already exists"
                )));
            }
            Ok(trimmed.to_string())
        }
        None => Ok(format!("snap-{}", &Uuid::new_v4().simple().to_string()[..12])),
    }
}

pub(super) fn collect_upper_files_b64(root: &Path, out: &mut BTreeMap<String, String>) {
    if !root.exists() {
        return;
    }
    let mut stack = vec![(root.to_path_buf(), PathBuf::new())];
    while let Some((cur, rel)) = stack.pop() {
        let Ok(rd) = fs::read_dir(&cur) else {
            continue;
        };
        for item in rd.flatten() {
            let path = item.path();
            let next_rel = rel.join(item.file_name());
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.is_dir() {
                stack.push((path, next_rel));
            } else if meta.is_file() {
                if let Ok(bytes) = fs::read(&path) {
                    let key = next_rel.to_string_lossy().replace('\\', "/");
                    out.insert(key, B64_STD.encode(&bytes));
                }
            }
        }
    }
}

pub(super) fn write_upper_files_b64(
    upper_files_b64: &BTreeMap<String, String>,
    dst_root: &Path,
) -> ApiResult<()> {
    fs::create_dir_all(dst_root).map_err(|e| ApiError::internal(e.to_string()))?;
    for (rel, b64) in upper_files_b64 {
        if rel == ".stratabox_mock_sessions.json" {
            continue;
        }
        let bytes = B64_STD
            .decode(b64)
            .map_err(|e| ApiError::internal(format!("invalid base64 in upper_files_b64: {e}")))?;
        let mut clean = PathBuf::new();
        for comp in Path::new(rel).components() {
            if let std::path::Component::Normal(seg) = comp {
                clean.push(seg);
            }
        }
        if clean.as_os_str().is_empty() {
            continue;
        }
        let target = dst_root.join(clean);
        if let Some(p) = target.parent() {
            fs::create_dir_all(p).map_err(|e| ApiError::internal(e.to_string()))?;
        }
        fs::write(&target, bytes).map_err(|e| ApiError::internal(e.to_string()))?;
    }
    Ok(())
}

impl LinuxSandboxRuntime {
    pub(in crate::runtime) async fn create_snapshot_impl(
        &self,
        sandbox_id: &SandboxId,
        req: &CreateSnapshotRequest,
    ) -> ApiResult<SnapshotInfo> {
        let entry = self
            .sandboxes
            .get(sandbox_id)
            .map(|e| e.value().clone())
            .ok_or_else(|| ApiError::not_found(format!("sandbox {sandbox_id} not found")))?;

        let store_dir = self.snapshot_store_dir.clone();
        let store = tokio::task::spawn_blocking(move || SnapshotTemplateStore::new(store_dir))
            .await
            .map_err(|e| ApiError::internal(e.to_string()))??;

        let mut info = match entry {
            ManagedSandbox::Firecracker(fc) => {
                let snap_info = fc
                    .create_snapshot_template(
                        &self.config.edge_id,
                        &self.config.firecracker_binary_path,
                        &store,
                        req,
                    )
                    .await?;
                Self::refresh_fc_runtime_meta(&fc);
                snap_info
            }
            ManagedSandbox::Container(mc) => {
                let mut s = self.create_container_snapshot(&mc, &store, req).await?;
                if let Some(pid) = mc.spec.request.project_id.as_ref().filter(|s| !s.is_empty()) {
                    s.project_id = Some(pid.clone());
                }
                s
            }
            ManagedSandbox::ReattachedContainer(rc) => {
                let mut s = self
                    .create_reattached_container_snapshot(&rc, &store, req)
                    .await?;
                if let Some(pid) = rc.spec.request.project_id.as_ref().filter(|s| !s.is_empty()) {
                    s.project_id = Some(pid.clone());
                }
                s
            }
            ManagedSandbox::QemuVm(mv) => self.create_fullvm_snapshot(&mv, &store, req).await?,
            ManagedSandbox::ReattachedVm(_) => {
                return Err(ApiError::invalid_argument(
                    "snapshot creation on reattached VM is unsupported",
                ));
            }
        };

        if let Some(ref pid) = info.project_id {
            let store_c = store.clone();
            let snap_id_c = info.snapshot_id.clone();
            let pid_c = pid.clone();
            let _ = tokio::task::spawn_blocking(move || -> ApiResult<()> {
                let mut m = store_c.get_manifest(&snap_id_c)?;
                if m.project_id.is_none() {
                    m.project_id = Some(pid_c);
                    store_c.save_manifest(&m)?;
                }
                Ok(())
            })
            .await;
        }
        let _ = &mut info;

        self.export_and_publish_snapshot_if_configured(&info.snapshot_id)
            .await?;

        Ok(info)
    }

    pub(in crate::runtime) async fn list_snapshots_impl(&self) -> ApiResult<Vec<SnapshotInfo>> {
        let store_dir = self.snapshot_store_dir.clone();
        let edge_id = self.config.edge_id.clone();
        tokio::task::spawn_blocking(move || -> ApiResult<Vec<SnapshotInfo>> {
            if !store_dir.exists() {
                return Ok(Vec::new());
            }
            let store = SnapshotTemplateStore::new(store_dir)?;
            let manifests = store.list_manifests()?;
            Ok(manifests
                .iter()
                .map(|m| manifest_to_snapshot_info(m, &edge_id))
                .collect())
        })
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?
    }

    pub(in crate::runtime) async fn get_snapshot_impl(
        &self,
        snapshot_id: &str,
    ) -> ApiResult<SnapshotInfo> {
        validate_snapshot_id(snapshot_id)?;
        let store_dir = self.snapshot_store_dir.clone();
        let edge_id = self.config.edge_id.clone();
        let snap_id = snapshot_id.to_string();
        tokio::task::spawn_blocking(move || -> ApiResult<SnapshotInfo> {
            if !store_dir.exists() {
                return Err(ApiError::not_found(format!(
                    "snapshot '{snap_id}' not found"
                )));
            }
            let store = SnapshotTemplateStore::new(store_dir)?;
            let manifest = store.get_manifest(&snap_id)?;
            Ok(manifest_to_snapshot_info(&manifest, &edge_id))
        })
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?
    }

    pub(in crate::runtime) async fn delete_snapshot_impl(&self, snapshot_id: &str) -> ApiResult<()> {
        validate_snapshot_id(snapshot_id)?;
        let store_dir = self.snapshot_store_dir.clone();
        let snap_id = snapshot_id.to_string();
        tokio::task::spawn_blocking(move || -> ApiResult<()> {
            if !store_dir.exists() {
                return Err(ApiError::not_found(format!(
                    "snapshot '{snap_id}' not found"
                )));
            }
            let store = SnapshotTemplateStore::new(store_dir)?;
            store.delete_template(&snap_id)
        })
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?
    }

    pub(in crate::runtime) async fn clone_from_snapshot_impl(
        &self,
        spec: &SandboxSpawnSpec,
        snapshot_id: &str,
        restore_mode: SnapshotRestoreMode,
    ) -> ApiResult<SpawnedSandbox> {
        validate_snapshot_id(snapshot_id)?;
        let store_dir = self.snapshot_store_dir.clone();
        let snap_id = snapshot_id.to_string();
        let local_lookup =
            tokio::task::spawn_blocking(move || -> ApiResult<SnapshotTemplateManifest> {
                if !store_dir.exists() {
                    return Err(ApiError::not_found(format!(
                        "snapshot '{snap_id}' not found"
                    )));
                }
                let store = SnapshotTemplateStore::new(store_dir)?;
                store.get_manifest(&snap_id)
            })
            .await
            .map_err(|e| ApiError::internal(e.to_string()))?;

        let manifest = match local_lookup {
            Ok(m) => m,
            Err(err) if err.code == ErrorCode::NotFound => {
                // Cold-node two-stage restore if a remote snapshot backend (`SharedDir` / `S3`) is configured.
                let Some(remote) = self.remote_snapshot_store() else {
                    return Err(err);
                };
                let remote_manifest = remote.fetch_manifest(snapshot_id).await?;
                let fetcher: Arc<dyn RemoteChunkFetcher> = remote;

                if matches!(
                    restore_mode,
                    SnapshotRestoreMode::Auto | SnapshotRestoreMode::Uffd
                ) {
                    let spawned = self
                        .clone_from_remote_manifest_uffd_inner(
                            spec,
                            &remote_manifest,
                            Arc::clone(&fetcher),
                        )
                        .await?;
                    self.spawn_singleflight_materialization(remote_manifest, fetcher);
                    return Ok(spawned);
                }

                // Explicit `SnapshotRestoreMode::File` on a cold node: materialize first, then File-load.
                self.spawn_singleflight_materialization(remote_manifest, fetcher);
                self.wait_background_materialization(snapshot_id).await;
                let store = SnapshotTemplateStore::new(&self.snapshot_store_dir)?;
                store.get_manifest(snapshot_id)?
            }
            Err(other) => return Err(other),
        };

        let mode_label = match restore_mode {
            SnapshotRestoreMode::Uffd => "uffd",
            SnapshotRestoreMode::File | SnapshotRestoreMode::Auto => "file",
        };

        match manifest.backend {
            BackendKind::MicroVm => {
                let (spawned, fc_inst) = clone_firecracker_from_snapshot_with_telemetry(
                    spec,
                    &manifest,
                    restore_mode,
                    &self.cgroup_mgr,
                    &self.config.service_registry,
                    &self.config.firecracker_binary_path,
                    self.config.vm_boot_timeout_ms,
                    &self.config.firecracker_jailer,
                    &self.config.firecracker_snapshots,
                    Some(Arc::clone(&self.uffd_telemetry)),
                )
                .await?;
                Self::refresh_fc_runtime_meta(&fc_inst);
                self.sandboxes.insert(
                    spec.sandbox_id.clone(),
                    ManagedSandbox::Firecracker(Arc::new(fc_inst)),
                );
                Ok(spawned)
            }
            BackendKind::Container => {
                self.clone_container_from_manifest(spec, &manifest, mode_label)
                    .await
            }
            BackendKind::FullVm => {
                self.clone_fullvm_from_manifest(spec, &manifest, mode_label)
                    .await
            }
            BackendKind::FnCall => Err(ApiError::invalid_argument(
                "FnCall does not support stateful snapshots",
            )),
        }
    }

    /// Spawn a singleflight background task that streams all 256 KiB chunks of `manifest` into
    /// local `SnapshotTemplateStore` so 2nd..Nth clones switch to `File` (`MAP_PRIVATE`) mode.
    pub(in crate::runtime) fn spawn_singleflight_materialization(
        &self,
        manifest: SnapshotChunkManifest,
        fetcher: Arc<dyn RemoteChunkFetcher>,
    ) {
        let snap_id = manifest.info.snapshot_id.clone();
        let mut started_here = false;
        let notify = self
            .materializing_snapshots
            .entry(snap_id.clone())
            .or_insert_with(|| {
                started_here = true;
                Arc::new(Notify::new())
            })
            .clone();

        if !started_here {
            return;
        }

        let store_dir = self.snapshot_store_dir.clone();
        let inflight_map = Arc::clone(&self.materializing_snapshots);
        tokio::spawn(async move {
            struct CleanupGuard {
                snap_id: String,
                map: Arc<dashmap::DashMap<String, Arc<Notify>>>,
                notify: Arc<Notify>,
            }
            impl Drop for CleanupGuard {
                fn drop(&mut self) {
                    self.map.remove(&self.snap_id);
                    self.notify.notify_waiters();
                }
            }
            let _guard = CleanupGuard {
                snap_id: snap_id.clone(),
                map: inflight_map,
                notify,
            };

            if let Err(err) =
                materialize_remote_into_store(&store_dir, &manifest, fetcher).await
            {
                tracing::warn!(
                    snapshot_id = %snap_id,
                    error = %err,
                    "background local snapshot materialization failed"
                );
            }
        });
    }

    pub(in crate::runtime) async fn read_local_artifact_range_inner(
        &self,
        snapshot_id: &str,
        artifact: &str,
        offset: u64,
        len: Option<u64>,
    ) -> ApiResult<(u64, Vec<u8>)> {
        if artifact.contains('/') || artifact.contains("..") || artifact.starts_with('.') {
            return Err(ApiError::invalid_argument(format!(
                "invalid snapshot artifact name '{artifact}'"
            )));
        }
        let (export_dir, _) = self.ensure_exported_chunk_manifest(snapshot_id).await?;
        let path = export_dir.join(artifact);
        tokio::task::spawn_blocking(move || -> ApiResult<(u64, Vec<u8>)> {
            let f = File::open(&path).map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    ApiError::not_found(format!("artifact '{}' not found", path.display()))
                } else {
                    ApiError::internal(e.to_string())
                }
            })?;
            let total = f
                .metadata()
                .map_err(|e| ApiError::internal(e.to_string()))?
                .len();
            if offset > total {
                return Err(ApiError::invalid_argument(format!(
                    "range offset {offset} exceeds artifact size {total}"
                )));
            }
            let want = match len {
                Some(l) => l.min(total - offset) as usize,
                None => (total - offset) as usize,
            };
            let mut buf = vec![0u8; want];
            let mut done = 0usize;
            while done < want {
                let n = f
                    .read_at(&mut buf[done..], offset + done as u64)
                    .map_err(|e| ApiError::internal(e.to_string()))?;
                if n == 0 {
                    buf.truncate(done);
                    break;
                }
                done += n;
            }
            Ok((total, buf))
        })
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?
    }
}
