//! OverlayBD-style 256 KiB CoW VM block disk catalog, incremental snapshots, and VM provisioning.

use super::{LayerBacking, LayerRecord, LinuxStorageProvider, ProviderInner, VmBlockLayerRecord};
use crate::cow_block::{
    format_ext4_image, BlockSnapshotManifest, CowBaseSource, CowBlockDevice, CowBlockEngine,
};
use crate::fs_util::with_keyed_lock;
use crate::fuse_dev::FuseServer;
use sha2::Digest;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::id::SandboxId;
use stratabox_proto::models::LayerKind;
use stratabox_proto::traits::RootfsSpec;
use uuid::Uuid;

impl ProviderInner {
    pub(super) fn ensure_provider_fuse(&self) -> ApiResult<Arc<FuseServer>> {
        self.ensure_mounts_root_isolated()?;
        let mut guard = self.provider_fuse.lock();
        if let Some(existing) = guard.as_ref() {
            return Ok(Arc::clone(existing));
        }
        // `mounts_root` is already isolated with `MS_PRIVATE | MS_REC`, so `isolate_private_bind = false`.
        let srv = FuseServer::mount(self.mounts_root.join("fuse_cow"), false)?;
        *guard = Some(Arc::clone(&srv));
        Ok(srv)
    }

    pub(super) fn ensure_vm_ext4_template(&self, size_mb: u64) -> ApiResult<(PathBuf, u64)> {
        let clamped_mb = size_mb.max(32);
        let template_path = self
            .images_dir
            .join(format!("vm_upper_template_{clamped_mb}m.ext4"));
        let expected_bytes = clamped_mb * 1024 * 1024;
        if template_path.exists() {
            return Ok((template_path, expected_bytes));
        }

        with_keyed_lock(&self.vm_template_locks, clamped_mb, || {
            if template_path.exists() {
                return Ok((template_path, expected_bytes));
            }

            let tmp_path = self.images_dir.join(format!(
                ".vm_upper_template_{clamped_mb}m.ext4.tmp.{}",
                Uuid::new_v4().simple()
            ));
            let built_bytes = format_ext4_image(&tmp_path, clamped_mb, None)?;
            fs::rename(&tmp_path, &template_path).map_err(|e| {
                let _ = fs::remove_file(&tmp_path);
                ApiError::internal(format!(
                    "rename VM template {} -> {}: {e}",
                    tmp_path.display(),
                    template_path.display()
                ))
            })?;
            Ok((template_path, built_bytes))
        })
    }
}

impl LinuxStorageProvider {
    /// Look up a registered VM CoW block disk or incremental block snapshot by `layer_id`.
    pub fn get_vm_block_layer(&self, layer_id: &str) -> Option<VmBlockLayerRecord> {
        self.inner
            .vm_block_catalog
            .get(layer_id)
            .map(|r| (**r.value()).clone())
    }

    /// Inspect the live [`CowBlockDevice`] attached to an active `MicroVm` / `FullVm` sandbox.
    pub fn active_cow_block_device(&self, sandbox_id: &SandboxId) -> Option<Arc<CowBlockDevice>> {
        self.inner
            .active_sandbox_mounts
            .get(sandbox_id)
            .and_then(|r| r.cow_block_dev.clone())
    }

    /// Register a 256 KiB chunked raw `ext4` disk blob from `ChunkedBackingStore` as a VM CoW layer
    /// (loading only `blob_manifest.json` metadata without fetching remote data chunks).
    pub fn register_vm_disk_blob(
        &self,
        layer_id: impl Into<String>,
        kind: LayerKind,
        blob_id: impl Into<String>,
    ) -> ApiResult<VmBlockLayerRecord> {
        let layer_id = layer_id.into();
        let blob_id = blob_id.into();
        let bs = self.inner.effective_block_store();
        let manifest = bs.core().load_blob_manifest(&blob_id)?;

        let vm_rec = VmBlockLayerRecord {
            layer_id: layer_id.clone(),
            kind,
            base_blob_id: Some(blob_id.clone()),
            snapshot_id: None,
            total_bytes: manifest.total_bytes,
        };
        self.insert_vm_block_record(vm_rec.clone(), &blob_id);
        Ok(vm_rec)
    }

    /// Split a raw `ext4` disk image into 256 KiB chunks in the backing store and register it as a
    /// lazy CoW VM disk layer.
    pub fn import_vm_disk_image(
        &self,
        layer_id: impl Into<String>,
        kind: LayerKind,
        disk_image_path: &Path,
    ) -> ApiResult<VmBlockLayerRecord> {
        let layer_id = layer_id.into();
        let blob_id = format!("vm_disk:{layer_id}");
        let bs = self.inner.effective_block_store();
        let manifest = bs.publish_vm_base_disk(&blob_id, disk_image_path)?;

        let vm_rec = VmBlockLayerRecord {
            layer_id: layer_id.clone(),
            kind,
            base_blob_id: Some(blob_id.clone()),
            snapshot_id: None,
            total_bytes: manifest.total_bytes,
        };
        self.insert_vm_block_record(vm_rec.clone(), &blob_id);
        Ok(vm_rec)
    }

    /// Format a populated `ext4` disk image directly from `source_dir` (`mkfs.ext4 -d`), split into
    /// 256 KiB chunks in the backing store, and register it as a lazy CoW VM disk layer.
    pub fn import_vm_disk_from_dir(
        &self,
        layer_id: impl Into<String>,
        kind: LayerKind,
        source_dir: &Path,
        size_mb: u64,
    ) -> ApiResult<VmBlockLayerRecord> {
        let layer_id = layer_id.into();
        let blob_id = format!("vm_disk:{layer_id}");
        let bs = self.inner.effective_block_store();
        let manifest = bs.publish_vm_base_dir(&blob_id, source_dir, size_mb)?;

        let vm_rec = VmBlockLayerRecord {
            layer_id: layer_id.clone(),
            kind,
            base_blob_id: Some(blob_id.clone()),
            snapshot_id: None,
            total_bytes: manifest.total_bytes,
        };
        self.insert_vm_block_record(vm_rec.clone(), &blob_id);
        Ok(vm_rec)
    }

    /// Register an incremental `BlockSnapshotManifest` from `ChunkedBackingStore` as a VM CoW layer
    /// without fetching remote data chunks during registration.
    pub fn register_vm_block_snapshot(
        &self,
        layer_id: impl Into<String>,
        kind: LayerKind,
        snapshot_id: impl Into<String>,
    ) -> ApiResult<VmBlockLayerRecord> {
        let layer_id = layer_id.into();
        let snapshot_id = snapshot_id.into();
        let bs = self.inner.effective_block_store();
        let snap = bs.get_block_snapshot(&snapshot_id)?;

        let vm_rec = VmBlockLayerRecord {
            layer_id: layer_id.clone(),
            kind,
            base_blob_id: snap.base_blob_id.clone(),
            snapshot_id: Some(snapshot_id.clone()),
            total_bytes: snap.total_disk_bytes,
        };
        self.insert_vm_block_record(vm_rec.clone(), &snap.delta_blob_id);
        Ok(vm_rec)
    }

    /// Export dirty 256 KiB CoW chunks of `sandbox_id`'s writable VM block device into an
    /// incremental [`BlockSnapshotManifest`] without repacking EROFS, and register
    /// `snapshot_layer_id` in the catalog so subsequent VMs can boot from it.
    pub fn snapshot_vm_block_blocking(
        &self,
        sandbox_id: &SandboxId,
        snapshot_layer_id: impl Into<String>,
        kind: LayerKind,
    ) -> ApiResult<BlockSnapshotManifest> {
        let snapshot_layer_id = snapshot_layer_id.into();
        let cow = self.active_cow_block_device(sandbox_id).ok_or_else(|| {
            ApiError::not_found(format!(
                "sandbox {} has no active CoW writable block device",
                sandbox_id.as_str()
            ))
        })?;

        let bs = self.inner.effective_block_store();
        let manifest = cow.export_incremental_snapshot_to_core(bs.core(), &snapshot_layer_id)?;

        let delta_bytes: u64 = manifest
            .dirty_chunks
            .iter()
            .map(|c| u64::from(c.length))
            .sum();
        self.inner.metrics.record_pack_diff(delta_bytes);

        let vm_rec = VmBlockLayerRecord {
            layer_id: snapshot_layer_id.clone(),
            kind,
            base_blob_id: manifest.base_blob_id.clone(),
            snapshot_id: Some(snapshot_layer_id),
            total_bytes: manifest.total_disk_bytes,
        };
        self.insert_vm_block_record(vm_rec, &manifest.delta_blob_id);
        Ok(manifest)
    }

    /// Async wrapper around [`Self::snapshot_vm_block_blocking`].
    pub async fn snapshot_vm_block(
        &self,
        sandbox_id: &SandboxId,
        snapshot_layer_id: impl Into<String>,
        kind: LayerKind,
    ) -> ApiResult<BlockSnapshotManifest> {
        let this = self.clone();
        let sbx_owned = sandbox_id.clone();
        let snap_owned = snapshot_layer_id.into();
        tokio::task::spawn_blocking(move || {
            this.snapshot_vm_block_blocking(&sbx_owned, snap_owned, kind)
        })
        .await
        .map_err(|e| ApiError::internal(format!("snapshot_vm_block join error: {e}")))?
    }

    pub(super) fn insert_vm_block_record(&self, vm_rec: VmBlockLayerRecord, hash_seed: &str) {
        let mut h = sha2::Sha256::new();
        h.update(vm_rec.layer_id.as_bytes());
        h.update(hash_seed.as_bytes());
        h.update(vm_rec.total_bytes.to_le_bytes());
        let sha256 = hex::encode(h.finalize());

        // Mirror into `catalog` with `fallback_empty_lower` so `has_layer`, `cached_layers`, and
        // mixed EROFS + CoW block `RootfsSpec` composition resolve through one catalog.
        if !self.inner.catalog.contains_key(&vm_rec.layer_id) {
            let placeholder = LayerRecord {
                layer_id: vm_rec.layer_id.clone(),
                kind: vm_rec.kind,
                backing: LayerBacking::Directory {
                    dir_path: self.inner.fallback_empty_lower.clone(),
                },
                size_bytes: vm_rec.total_bytes,
                sha256,
                oci_config: None,
            };
            self.inner
                .catalog
                .insert(vm_rec.layer_id.clone(), Arc::new(placeholder));
        }

        self.inner
            .vm_block_catalog
            .insert(vm_rec.layer_id.clone(), Arc::new(vm_rec));
    }

    pub(super) fn provision_vm_cow_block_device(
        &self,
        spec: &RootfsSpec,
        ordered_layer_ids: &[String],
        sandbox_root: &Path,
    ) -> ApiResult<Arc<CowBlockDevice>> {
        let quota_bytes = spec
            .scratch_quota_mb
            .map(|mb| mb.max(32).saturating_mul(1024 * 1024));

        // Highest-priority `VmBlockLayerRecord` wins (e.g. incremental snapshot in `workspace_layers`
        // overrides base disk in `base_layer`).
        for lid in ordered_layer_ids {
            if let Some(vm_rec) = self.inner.vm_block_catalog.get(lid) {
                let bs = self.inner.effective_block_store();
                let cow = bs.open_cow_block_device(
                    vm_rec.base_blob_id.as_deref(),
                    vm_rec.snapshot_id.as_deref(),
                    quota_bytes,
                    sandbox_root,
                )?;
                return Ok(Arc::new(cow));
            }
        }

        // Default VM scratch path: CoW `/dev/loopN` device backed by cached node-local `ext4` template.
        let disk_mb = spec
            .scratch_quota_mb
            .unwrap_or(self.inner.config.vm_writable_disk_mb)
            .max(32);
        let (template_path, template_bytes) = self.inner.ensure_vm_ext4_template(disk_mb)?;
        let template_file = File::open(&template_path).map_err(|e| {
            ApiError::internal(format!("open VM template {}: {e}", template_path.display()))
        })?;
        let overlay_path = sandbox_root.join("cow_upper_dirty.bin");
        let engine = CowBlockEngine::new(
            CowBaseSource::LocalTemplate {
                template_file,
                template_bytes,
                template_path,
            },
            template_bytes,
            overlay_path,
            Arc::clone(&self.inner.metrics),
        )?;
        let fuse_srv = self.inner.ensure_provider_fuse()?;
        let cow = CowBlockDevice::attach(
            fuse_srv,
            engine,
            Some(Arc::clone(self.inner.effective_block_store().core())),
        )?;
        Ok(Arc::new(cow))
    }
}
