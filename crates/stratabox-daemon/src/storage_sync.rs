//! `Shared3fsStorageProvider` — Cluster-wide layer catalog synchronization wrapper around
//! [`LinuxStorageProvider`].
//!
//! Publishes immutable `.erofs` artifacts and metadata sidecars built via `pack_diff` or
//! `import_*` into a shared 3FS directory (`shared_3fs_dir`) and lazily discovers peer-built
//! layers on demand during `prepare_rootfs`.

mod catalog;
#[cfg(test)]
mod tests;

use crate::layer_cli::{import_oci_into_provider, OciImportOptions};
use async_trait::async_trait;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::id::SandboxId;
use stratabox_proto::models::{
    ImportOciLayerRequest, LayerInfo, LayerKind, ModifiedFileEntry, OciRuntimeConfig,
    PackDiffRequest, PackDiffResponse, UploadLayerRequest,
};
use stratabox_proto::traits::{MountedRootfs, RootfsSpec, StorageProvider, StorageStats};
use stratabox_storage::{LayerBacking, LinuxStorageProvider};

/// Decorates a node-local [`LinuxStorageProvider`] with a shared 3FS directory so layers built via
/// `pack_diff` or `import_*` on one `Edge` node are immediately mountable on peer `Edge` nodes.
#[derive(Clone)]
pub struct Shared3fsStorageProvider {
    local: LinuxStorageProvider,
    shared_3fs_dir: Option<PathBuf>,
}

impl Shared3fsStorageProvider {
    pub fn new(
        local: LinuxStorageProvider,
        shared_3fs_dir: Option<PathBuf>,
    ) -> anyhow::Result<Self> {
        if let Some(dir) = &shared_3fs_dir {
            fs::create_dir_all(dir)?;
        }
        Ok(Self {
            local,
            shared_3fs_dir,
        })
    }

    pub fn local(&self) -> &LinuxStorageProvider {
        &self.local
    }

    pub fn shared_3fs_dir(&self) -> Option<&Path> {
        self.shared_3fs_dir.as_deref()
    }

    /// Choose a persistent output directory for compiled OCI `.erofs` images and `*.oci-manifest.json`
    /// sidecars. When `local.images_dir()` lives outside `local.root_dir()` (such as an ephemeral
    /// fallback scratch dir allocated when `root_dir()` is on `tmpfs`), write artifacts under
    /// `<root_dir>/layers` so cold daemon restarts on the same `root_dir` preserve them.
    fn persistent_oci_output_dir(&self) -> PathBuf {
        let images_dir = self.local.images_dir();
        let root_dir = self.local.root_dir();
        if images_dir.starts_with(root_dir) {
            images_dir.to_path_buf()
        } else {
            root_dir.join("layers")
        }
    }
}

#[async_trait]
impl StorageProvider for Shared3fsStorageProvider {
    async fn prepare_rootfs(&self, spec: &RootfsSpec) -> ApiResult<MountedRootfs> {
        if self.shared_3fs_dir.is_some() {
            let this = self.clone();
            let base_layer = spec.base_layer.clone();
            let workspace_layers = spec.workspace_layers.clone();
            let toolkit_layers = spec.toolkit_layers.clone();
            tokio::task::spawn_blocking(move || -> ApiResult<()> {
                if let Some(base) = &base_layer {
                    let _ = this.ensure_synced_from_3fs(base)?;
                }
                for ws in &workspace_layers {
                    let _ = this.ensure_synced_from_3fs(ws)?;
                }
                for tk in &toolkit_layers {
                    let _ = this.ensure_synced_from_3fs(tk)?;
                }
                Ok(())
            })
            .await
            .map_err(|e| ApiError::internal(format!("3FS sync join error: {e}")))??;
        }
        self.local.prepare_rootfs(spec).await
    }

    async fn pack_diff(
        &self,
        sandbox_id: &SandboxId,
        upper_dir: &Path,
        req: &PackDiffRequest,
    ) -> ApiResult<PackDiffResponse> {
        let resp = self.local.pack_diff(sandbox_id, upper_dir, req).await?;
        let this = self.clone();
        let lid = resp.layer_id.clone();
        tokio::task::spawn_blocking(move || this.publish_local_layer(&lid))
            .await
            .map_err(|e| ApiError::internal(format!("3FS publish join error: {e}")))??;
        Ok(resp)
    }

    async fn cleanup_rootfs(
        &self,
        sandbox_id: &SandboxId,
        rootfs: &MountedRootfs,
    ) -> ApiResult<()> {
        self.local.cleanup_rootfs(sandbox_id, rootfs).await
    }

    fn cleanup_rootfs_blocking(
        &self,
        sandbox_id: &SandboxId,
        rootfs: &MountedRootfs,
    ) -> ApiResult<()> {
        self.local.cleanup_rootfs_blocking(sandbox_id, rootfs)
    }

    fn shutdown_blocking_cleanup(&self) {
        self.local.shutdown_blocking_cleanup();
    }

    fn set_preserve_sandboxes_on_drop(&self, preserve: bool) {
        self.local.set_preserve_sandboxes_on_drop(preserve);
    }

    fn preserve_sandboxes_on_drop(&self) -> bool {
        self.local.preserve_sandboxes_on_drop()
    }

    fn register_recovered_rootfs(&self, rootfs: &MountedRootfs) {
        self.local.register_recovered_rootfs(rootfs);
    }

    fn register_recovered_rootfs_with_layers(&self, rootfs: &MountedRootfs, layer_ids: &[String]) {
        self.local
            .register_recovered_rootfs_with_layers(rootfs, layer_ids);
    }

    fn cached_layers(&self) -> Vec<String> {
        let mut all: BTreeSet<String> = self.local.cached_layers().into_iter().collect();
        for id in self.list_shared_3fs_layer_ids() {
            all.insert(id);
        }
        all.into_iter().collect()
    }

    fn has_layer(&self, layer_id: &str) -> bool {
        self.local.has_layer(layer_id) || self.ensure_synced_from_3fs(layer_id).unwrap_or(false)
    }

    fn list_layer_infos(&self) -> Vec<LayerInfo> {
        let mut by_id: BTreeMap<String, LayerInfo> = BTreeMap::new();
        for info in self.local.list_layer_infos() {
            by_id.insert(info.layer_id.clone(), info);
        }
        for (meta, shared_dir) in self.list_shared_3fs_metas() {
            if !by_id.contains_key(&meta.layer_id) {
                let info = Self::meta_to_layer_info(meta, &shared_dir);
                by_id.insert(info.layer_id.clone(), info);
            }
        }
        by_id.into_values().collect()
    }

    fn get_layer_info(&self, layer_id: &str) -> Option<LayerInfo> {
        if let Some(mut info) = self.local.get_layer_info(layer_id) {
            if info.oci_config.is_none() {
                if let Some(cfg) = self.read_shared_oci_config(layer_id) {
                    self.local.set_layer_oci_config(layer_id, cfg.clone());
                    info.oci_config = Some(cfg);
                }
            }
            return Some(info);
        }
        if self.ensure_synced_from_3fs(layer_id).ok().unwrap_or(false) {
            return self.local.get_layer_info(layer_id);
        }
        None
    }

    fn get_layer_oci_config(&self, layer_id: &str) -> Option<OciRuntimeConfig> {
        if let Some(cfg) = self.local.get_layer_oci_config(layer_id) {
            return Some(cfg);
        }
        if self.ensure_synced_from_3fs(layer_id).ok().unwrap_or(false) {
            if let Some(cfg) = self.local.get_layer_oci_config(layer_id) {
                return Some(cfg);
            }
        }
        if let Some(cfg) = self.read_shared_oci_config(layer_id) {
            self.local.set_layer_oci_config(layer_id, cfg.clone());
            return Some(cfg);
        }
        None
    }

    async fn import_oci_layer(&self, req: &ImportOciLayerRequest) -> ApiResult<LayerInfo> {
        let req_owned = req.clone();
        let trimmed_id = req_owned.layer_id.trim().to_string();
        if trimmed_id.is_empty() || trimmed_id.contains('\0') {
            return Err(ApiError::invalid_argument(
                "layer_id must be non-empty and contain no NUL bytes",
            ));
        }
        let source = req_owned.source.trim().to_string();
        if source.is_empty() {
            return Err(ApiError::invalid_argument("source must not be empty"));
        }
        if !req_owned.overwrite && self.has_layer(&trimmed_id) {
            return Err(ApiError::already_exists(format!(
                "layer '{trimmed_id}' already exists"
            )));
        }

        let this = self.clone();
        tokio::task::spawn_blocking(move || {
            let mut opts =
                OciImportOptions::new(source, this.persistent_oci_output_dir(), trimmed_id.clone());
            opts.kind = LayerKind::Base;
            opts.image_ref = req_owned.image_ref;
            opts.multi_device = req_owned.multi_device;
            opts.pull_if_missing = req_owned.pull_if_missing;

            let imported = import_oci_into_provider(&this.local, &opts).map_err(|e| {
                ApiError::internal(format!("import_oci_layer '{trimmed_id}' failed: {e:#}"))
            })?;
            this.publish_local_layer(&trimmed_id)?;

            Ok(LayerInfo {
                layer_id: imported.record.layer_id,
                kind: imported.record.kind,
                size_bytes: imported.record.size_bytes,
                sha256: imported.record.sha256,
                edge_ids: Vec::new(),
                oci_config: imported.record.oci_config.or(Some(imported.oci_config)),
            })
        })
        .await
        .map_err(|e| ApiError::internal(format!("import_oci_layer join error: {e}")))?
    }

    async fn import_layer_file(
        &self,
        layer_id: &str,
        kind: LayerKind,
        path: &Path,
        format: &str,
        overwrite: bool,
    ) -> ApiResult<LayerInfo> {
        let trimmed_id = layer_id.trim().to_string();
        let path_owned = path.to_path_buf();
        let fmt_raw = format.to_string();
        if trimmed_id.is_empty() || trimmed_id.contains('\0') {
            return Err(ApiError::invalid_argument(
                "layer_id must be non-empty and contain no NUL bytes",
            ));
        }
        if !overwrite && self.has_layer(&trimmed_id) {
            return Err(ApiError::already_exists(format!(
                "layer '{trimmed_id}' already exists"
            )));
        }

        let fmt = fmt_raw.trim().to_ascii_lowercase();
        match fmt.as_str() {
            "oci_tar" => {
                let this = self.clone();
                tokio::task::spawn_blocking(move || {
                    if !path_owned.is_file() {
                        return Err(ApiError::not_found(format!(
                            "OCI tarball does not exist: {}",
                            path_owned.display()
                        )));
                    }
                    let mut opts = OciImportOptions::new(
                        path_owned.to_string_lossy().to_string(),
                        this.persistent_oci_output_dir(),
                        trimmed_id.clone(),
                    );
                    opts.kind = kind;
                    opts.pull_if_missing = false;

                    let imported = import_oci_into_provider(&this.local, &opts).map_err(|e| {
                        ApiError::invalid_argument(format!(
                            "import_layer_file (oci_tar) '{trimmed_id}' failed: {e:#}"
                        ))
                    })?;
                    this.publish_local_layer(&trimmed_id)?;

                    Ok(LayerInfo {
                        layer_id: imported.record.layer_id,
                        kind: imported.record.kind,
                        size_bytes: imported.record.size_bytes,
                        sha256: imported.record.sha256,
                        edge_ids: Vec::new(),
                        oci_config: imported.record.oci_config.or(Some(imported.oci_config)),
                    })
                })
                .await
                .map_err(|e| ApiError::internal(format!("import_layer_file join error: {e}")))?
            }
            "rootfs_tar" | "" => {
                let info = self
                    .local
                    .import_layer_file(&trimmed_id, kind, &path_owned, "rootfs_tar", overwrite)
                    .await?;
                let this = self.clone();
                let lid = info.layer_id.clone();
                tokio::task::spawn_blocking(move || this.publish_local_layer(&lid))
                    .await
                    .map_err(|e| {
                        ApiError::internal(format!("3FS import_layer_file publish error: {e}"))
                    })??;
                Ok(info)
            }
            _ => Err(ApiError::invalid_argument(format!(
                "unsupported layer upload format '{fmt_raw}'; expected 'rootfs_tar' or 'oci_tar'"
            ))),
        }
    }

    async fn upload_layer_archive(&self, req: &UploadLayerRequest) -> ApiResult<LayerInfo> {
        let trimmed_id = req.layer_id.trim();
        if !req.overwrite && !trimmed_id.is_empty() && self.has_layer(trimmed_id) {
            return Err(ApiError::already_exists(format!(
                "layer '{trimmed_id}' already exists"
            )));
        }
        let info = self.local.upload_layer_archive(req).await?;
        let this = self.clone();
        let lid = info.layer_id.clone();
        tokio::task::spawn_blocking(move || this.publish_local_layer(&lid))
            .await
            .map_err(|e| ApiError::internal(format!("3FS upload publish join error: {e}")))??;
        Ok(info)
    }

    async fn delete_layer(&self, layer_id: &str) -> ApiResult<bool> {
        let private_children: Vec<String> = self
            .local
            .get_layer(layer_id)
            .map(|rec| match rec.backing {
                LayerBacking::CompositeStack { bottom_to_top_ids } => {
                    let part_prefix = format!("{layer_id}/part-");
                    bottom_to_top_ids
                        .into_iter()
                        .filter(|id| id.starts_with(&part_prefix))
                        .collect()
                }
                _ => Vec::new(),
            })
            .unwrap_or_default();

        let local_deleted = self.local.delete_layer(layer_id).await?;
        for child_id in private_children {
            let _ = self.local.delete_layer(&child_id).await;
        }
        let this = self.clone();
        let lid = layer_id.to_string();
        let shared_deleted =
            tokio::task::spawn_blocking(move || this.remove_shared_3fs_layer_files(&lid))
                .await
                .map_err(|e| ApiError::internal(format!("3FS delete join error: {e}")))??;
        Ok(local_deleted || shared_deleted)
    }

    fn list_modified_files(&self, rootfs: &MountedRootfs) -> ApiResult<Vec<ModifiedFileEntry>> {
        self.local.list_modified_files(rootfs)
    }

    fn storage_stats(&self) -> StorageStats {
        self.local.storage_stats()
    }
}
