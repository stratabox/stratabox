//! `StorageProvider` async trait implementation for [`super::LinuxStorageProvider`].

use super::LinuxStorageProvider;
use crate::oci::normalize_oci_layer_id;
use crate::overlaybd::lsm_tree::has_overlaybd_layer_in_core;
use async_trait::async_trait;
use std::path::Path;
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::id::SandboxId;
use stratabox_proto::models::{
    ImportOciLayerRequest, LayerInfo, LayerKind, ModifiedFileEntry, OciRuntimeConfig,
    PackDiffRequest, PackDiffResponse, UploadLayerRequest,
};
use stratabox_proto::traits::{
    BlockIoTelemetry, MountedRootfs, RootfsSpec, StorageProvider, StorageStats,
};

#[async_trait]
impl StorageProvider for LinuxStorageProvider {
    async fn prepare_rootfs(&self, spec: &RootfsSpec) -> ApiResult<MountedRootfs> {
        let this = self.clone();
        let spec_owned = spec.clone();
        tokio::task::spawn_blocking(move || this.prepare_rootfs_blocking(&spec_owned))
            .await
            .map_err(|e| ApiError::internal(format!("prepare_rootfs join error: {e}")))?
    }

    async fn pack_diff(
        &self,
        sandbox_id: &SandboxId,
        upper_dir: &Path,
        req: &PackDiffRequest,
    ) -> ApiResult<PackDiffResponse> {
        let this = self.clone();
        let id_owned = sandbox_id.clone();
        let upper_owned = upper_dir.to_path_buf();
        let req_owned = req.clone();
        tokio::task::spawn_blocking(move || {
            this.pack_diff_blocking(&id_owned, &upper_owned, &req_owned)
        })
        .await
        .map_err(|e| ApiError::internal(format!("pack_diff join error: {e}")))?
    }

    async fn cleanup_rootfs(
        &self,
        sandbox_id: &SandboxId,
        rootfs: &MountedRootfs,
    ) -> ApiResult<()> {
        let this = self.clone();
        let id_owned = sandbox_id.clone();
        let rootfs_owned = rootfs.clone();
        tokio::task::spawn_blocking(move || this.cleanup_rootfs_blocking(&id_owned, &rootfs_owned))
            .await
            .map_err(|e| ApiError::internal(format!("cleanup_rootfs join error: {e}")))?
    }

    fn cleanup_rootfs_blocking(
        &self,
        sandbox_id: &SandboxId,
        rootfs: &MountedRootfs,
    ) -> ApiResult<()> {
        LinuxStorageProvider::cleanup_rootfs_blocking(self, sandbox_id, rootfs)
    }

    fn shutdown_blocking_cleanup(&self) {
        LinuxStorageProvider::shutdown_blocking_cleanup(self);
    }

    fn register_recovered_rootfs(&self, rootfs: &MountedRootfs) {
        self.register_recovered_rootfs_blocking(rootfs, &[]);
    }

    fn register_recovered_rootfs_with_layers(
        &self,
        rootfs: &MountedRootfs,
        layer_ids: &[String],
    ) {
        self.register_recovered_rootfs_blocking(rootfs, layer_ids);
    }

    fn set_preserve_sandboxes_on_drop(&self, preserve: bool) {
        self.inner
            .preserve_sandboxes_on_drop
            .store(preserve, std::sync::atomic::Ordering::SeqCst);
        if preserve {
            let _ = self.quiesce_for_hot_upgrade();
        }
    }

    fn preserve_sandboxes_on_drop(&self) -> bool {
        self.inner
            .preserve_sandboxes_on_drop
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    fn cached_layers(&self) -> Vec<String> {
        let mut ids: Vec<String> = self.inner.catalog.iter().map(|r| r.key().clone()).collect();
        ids.sort();
        ids
    }

    fn has_layer(&self, layer_id: &str) -> bool {
        let (canonical_id, _) = normalize_oci_layer_id(layer_id);
        if self.inner.catalog.contains_key(layer_id)
            || self.inner.catalog.contains_key(canonical_id)
            || self.inner.vm_block_catalog.contains_key(layer_id)
            || self.inner.overlaybd_catalog.contains_key(layer_id)
        {
            return true;
        }
        if has_overlaybd_layer_in_core(self.inner.effective_block_store().core(), layer_id) {
            return true;
        }
        self.inner.backing_store.as_ref().is_some_and(|bs| {
            bs.has_layer(layer_id)
                || (canonical_id != layer_id && bs.has_layer(canonical_id))
                || bs.has_block_snapshot(layer_id)
                || bs.has_raw_blob(layer_id)
        })
    }

    fn list_layer_infos(&self) -> Vec<LayerInfo> {
        let mut out: Vec<LayerInfo> = self
            .inner
            .catalog
            .iter()
            .map(|r| {
                let rec = r.value();
                LayerInfo {
                    layer_id: rec.layer_id.clone(),
                    kind: rec.kind,
                    size_bytes: rec.size_bytes,
                    sha256: rec.sha256.clone(),
                    edge_ids: Vec::new(),
                    oci_config: rec.oci_config.clone(),
                }
            })
            .collect();
        out.sort_by(|a, b| a.layer_id.cmp(&b.layer_id));
        out
    }

    fn get_layer_info(&self, layer_id: &str) -> Option<LayerInfo> {
        if let Some(r) = self.inner.catalog.get(layer_id) {
            let rec = r.value();
            return Some(LayerInfo {
                layer_id: rec.layer_id.clone(),
                kind: rec.kind,
                size_bytes: rec.size_bytes,
                sha256: rec.sha256.clone(),
                edge_ids: Vec::new(),
                oci_config: rec.oci_config.clone(),
            });
        }
        let (canonical_id, _) = normalize_oci_layer_id(layer_id);
        if let Some(bs) = &self.inner.backing_store {
            if bs.has_layer(layer_id) {
                if let Ok(rec) = self.register_on_demand_remote_layer_arc(layer_id) {
                    return Some(LayerInfo {
                        layer_id: rec.layer_id.clone(),
                        kind: rec.kind,
                        size_bytes: rec.size_bytes,
                        sha256: rec.sha256.clone(),
                        edge_ids: Vec::new(),
                        oci_config: rec.oci_config.clone(),
                    });
                }
            } else if canonical_id != layer_id && bs.has_layer(canonical_id) {
                if let Ok(canon_rec) = self.register_on_demand_remote_layer_arc(canonical_id) {
                    let rec = self.alias_catalog_layer(layer_id, &canon_rec);
                    return Some(LayerInfo {
                        layer_id: rec.layer_id.clone(),
                        kind: rec.kind,
                        size_bytes: rec.size_bytes,
                        sha256: rec.sha256.clone(),
                        edge_ids: Vec::new(),
                        oci_config: rec.oci_config.clone(),
                    });
                }
            }
        }
        if has_overlaybd_layer_in_core(self.inner.effective_block_store().core(), layer_id)
            && self
                .register_overlaybd_layer(layer_id, LayerKind::Workspace)
                .is_ok()
        {
            if let Some(r) = self.inner.catalog.get(layer_id) {
                let rec = r.value();
                return Some(LayerInfo {
                    layer_id: rec.layer_id.clone(),
                    kind: rec.kind,
                    size_bytes: rec.size_bytes,
                    sha256: rec.sha256.clone(),
                    edge_ids: Vec::new(),
                    oci_config: rec.oci_config.clone(),
                });
            }
        }
        None
    }

    fn get_layer_oci_config(&self, layer_id: &str) -> Option<OciRuntimeConfig> {
        if let Some(cfg) = self
            .inner
            .catalog
            .get(layer_id)
            .and_then(|r| r.value().oci_config.clone())
        {
            return Some(cfg);
        }
        self.get_layer_info(layer_id)
            .and_then(|info| info.oci_config)
    }

    async fn import_oci_layer(&self, req: &ImportOciLayerRequest) -> ApiResult<LayerInfo> {
        let this = self.clone();
        let req_owned = req.clone();
        tokio::task::spawn_blocking(move || this.import_oci_layer_blocking(&req_owned))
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
        let fmt = format.trim().to_ascii_lowercase();
        let this = self.clone();
        let lid = layer_id.to_string();
        let path_owned = path.to_path_buf();

        match fmt.as_str() {
            "" | "rootfs_tar" => tokio::task::spawn_blocking(move || {
                this.import_rootfs_tar_file_blocking(&lid, kind, &path_owned, overwrite)
            })
            .await
            .map_err(|e| ApiError::internal(format!("import_layer_file join error: {e}")))?,
            "oci_tar" => tokio::task::spawn_blocking(move || {
                this.import_oci_tar_file_blocking(&lid, kind, &path_owned, overwrite)
            })
            .await
            .map_err(|e| ApiError::internal(format!("import_layer_file (oci_tar) join error: {e}")))?,
            _ => Err(ApiError::invalid_argument(format!(
                "LinuxStorageProvider::import_layer_file supports format 'rootfs_tar' or 'oci_tar', got '{format}'"
            ))),
        }
    }

    async fn upload_layer_archive(&self, req: &UploadLayerRequest) -> ApiResult<LayerInfo> {
        let this = self.clone();
        let req_owned = req.clone();
        tokio::task::spawn_blocking(move || this.upload_layer_archive_blocking(&req_owned))
            .await
            .map_err(|e| ApiError::internal(format!("upload_layer_archive join error: {e}")))?
    }

    async fn delete_layer(&self, layer_id: &str) -> ApiResult<bool> {
        let this = self.clone();
        let id_owned = layer_id.to_string();
        tokio::task::spawn_blocking(move || this.delete_layer_blocking(&id_owned))
            .await
            .map_err(|e| ApiError::internal(format!("delete_layer join error: {e}")))?
    }

    fn list_modified_files(&self, rootfs: &MountedRootfs) -> ApiResult<Vec<ModifiedFileEntry>> {
        self.list_modified_files_sync(rootfs)
    }

    fn storage_stats(&self) -> StorageStats {
        self.inner.metrics.snapshot_proto()
    }

    fn block_io_telemetry(&self) -> BlockIoTelemetry {
        LinuxStorageProvider::block_io_telemetry(self)
    }
}
