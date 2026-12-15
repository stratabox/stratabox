//! OverlayBD (`ZFile` + `LsmBlockIndex` + WAL `ActiveRwLayer`) catalog operations, incremental
//! layer commits, active volume inspection, and hot-upgrade quiescence on [`LinuxStorageProvider`].

mod provision;

pub(super) use provision::ProvisionedVmBlock;
pub(crate) use provision::SandboxOverlayBdTarget;

use super::{
    LayerBacking, LayerRecord, LinuxStorageProvider, OverlayBdCatalogRecord, ProviderInner,
};
use crate::block_metrics::BlockIoMetrics;
use crate::cow_block::format_ext4_image;
use crate::fs_util::{remove_any_entry, with_keyed_lock};
use crate::overlaybd::lsm_tree::{
    has_overlaybd_layer_in_core, import_raw_disk_to_overlaybd_core,
    prefetch_overlaybd_layer_from_core,
};
use crate::overlaybd::{OverlayBdLayerMeta, OverlayBdVolume};
use crate::ublk_dev::ManagedBlockDevice;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use stratabox_proto::crypto::sha256_hex;
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::id::SandboxId;
use stratabox_proto::models::{LayerKind, OverlayBdSandboxSidecar};
use stratabox_proto::traits::BlockIoTelemetry;
use uuid::Uuid;

impl ProviderInner {
    pub(super) fn ensure_vm_ext4_overlaybd_template(
        &self,
        size_mb: u64,
    ) -> ApiResult<(String, u64)> {
        let clamped_mb = size_mb.max(32);
        let tpl_id = format!("__vm_ext4_obd_template_{clamped_mb}m");
        let expected_bytes = clamped_mb * 1024 * 1024;
        let local_core = self.local_block_store.core();
        if has_overlaybd_layer_in_core(local_core, &tpl_id) {
            return Ok((tpl_id, expected_bytes));
        }

        with_keyed_lock(&self.vm_obd_template_locks, clamped_mb, || {
            if has_overlaybd_layer_in_core(local_core, &tpl_id) {
                return Ok((tpl_id, expected_bytes));
            }
            let (tpl_path, tpl_bytes) = self.ensure_vm_ext4_template(clamped_mb)?;
            import_raw_disk_to_overlaybd_core(local_core, &tpl_id, &tpl_path, true)?;
            Ok((tpl_id, tpl_bytes))
        })
    }
}

impl LinuxStorageProvider {
    /// Access the lock-free [`BlockIoMetrics`] collector tracking `ManagedBlockDevice` operations
    /// and active `ublk` / `loop_fuse` device gauges.
    pub fn block_io_metrics(&self) -> &Arc<BlockIoMetrics> {
        &self.inner.block_io_metrics
    }

    /// Snapshot live `ublk` / `loop_fuse` device gauges, active `OverlayBdVolume` count and dirty
    /// byte volume, cumulative block I/O counters, and read/write duration histograms.
    pub fn block_io_telemetry(&self) -> BlockIoTelemetry {
        let mut active_overlaybd_volumes = 0u64;
        let mut overlaybd_dirty_bytes = 0u64;
        for entry in self.inner.active_sandbox_mounts.iter() {
            if let Some(vol) = &entry.value().overlaybd_vol {
                active_overlaybd_volumes = active_overlaybd_volumes.saturating_add(1);
                // `OverlayBdVolume::dirty_byte_ranges` yields merged `(byte_offset, byte_len)` spans.
                let vol_dirty = vol
                    .dirty_byte_ranges()
                    .into_iter()
                    .fold(0u64, |acc, (_, len)| acc.saturating_add(len));
                overlaybd_dirty_bytes = overlaybd_dirty_bytes.saturating_add(vol_dirty);
            }
        }
        self.inner
            .block_io_metrics
            .snapshot(active_overlaybd_volumes, overlaybd_dirty_bytes)
    }

    /// Look up a registered OverlayBD (`ZFile` + `LsmBlockIndex`) layer manifest by `layer_id`.
    pub fn get_overlaybd_layer(&self, layer_id: &str) -> Option<OverlayBdLayerMeta> {
        self.inner
            .overlaybd_catalog
            .get(layer_id)
            .map(|r| r.value().meta.clone())
    }

    /// Inspect the live [`ManagedBlockDevice`] (`ublk` or `LoopFuse`) attached to a VM sandbox.
    pub fn active_managed_block_device(
        &self,
        sandbox_id: &SandboxId,
    ) -> Option<Arc<ManagedBlockDevice>> {
        self.inner
            .active_sandbox_mounts
            .get(sandbox_id)
            .and_then(|r| r.managed_block_dev.clone())
    }

    /// Inspect the live [`OverlayBdVolume`] backing an active VM sandbox's writable block device.
    pub fn active_overlaybd_volume(&self, sandbox_id: &SandboxId) -> Option<Arc<OverlayBdVolume>> {
        self.inner
            .active_sandbox_mounts
            .get(sandbox_id)
            .and_then(|r| r.overlaybd_vol.clone())
    }

    /// Inspect the current [`OverlayBdSandboxSidecar`] metadata for an active VM sandbox.
    pub fn active_overlaybd_sidecar(
        &self,
        sandbox_id: &SandboxId,
    ) -> Option<OverlayBdSandboxSidecar> {
        self.inner
            .active_sandbox_mounts
            .get(sandbox_id)
            .and_then(|r| {
                r.overlaybd_target
                    .as_ref()
                    .and_then(|t| t.current_sidecar())
            })
    }

    /// Flush kernel block-device buffers for `sandbox_id` and rewrite `<sandbox_root>/overlaybd_volume.json`.
    pub fn refresh_overlaybd_sidecar(
        &self,
        sandbox_id: &SandboxId,
    ) -> ApiResult<Option<OverlayBdSandboxSidecar>> {
        let (dev, target) = match self.inner.active_sandbox_mounts.get(sandbox_id) {
            Some(r) => (r.managed_block_dev.clone(), r.overlaybd_target.clone()),
            None => return Ok(None),
        };
        if let Some(d) = dev {
            d.sync()?;
        }
        match target {
            Some(t) => t.force_refresh_sidecar(),
            None => Ok(None),
        }
    }

    /// Quiesce all active VM [`ManagedBlockDevice`] handles and preserve mounts across `Drop`
    /// for zero-downtime daemon hot upgrades.
    pub fn quiesce_for_hot_upgrade(&self) -> ApiResult<()> {
        self.inner
            .preserve_sandboxes_on_drop
            .store(true, Ordering::SeqCst);
        struct QuiesceHandlePair {
            dev: Option<Arc<ManagedBlockDevice>>,
            target: Option<Arc<SandboxOverlayBdTarget>>,
        }

        let entries: Vec<QuiesceHandlePair> = self
            .inner
            .active_sandbox_mounts
            .iter()
            .map(|r| QuiesceHandlePair {
                dev: r.value().managed_block_dev.clone(),
                target: r.value().overlaybd_target.clone(),
            })
            .collect();
        let mut first_err: Option<ApiError> = None;
        for pair in entries {
            if let Some(dev) = &pair.dev {
                if let Err(e) = dev.quiesce_for_hot_upgrade() {
                    first_err.get_or_insert(e);
                }
            }
            if let Some(target) = &pair.target {
                if let Err(e) = target.force_refresh_sidecar() {
                    first_err.get_or_insert(e);
                }
            }
        }
        if let Some(e) = first_err {
            return Err(e);
        }
        Ok(())
    }

    /// Register an existing OverlayBD (`ZFile` + `LsmBlockIndex`) layer from `ChunkedBackingStore`,
    /// prefetching only compact `layer_meta.json` and `zfile_toc.bin` (`0` remote data chunk reads).
    pub fn register_overlaybd_layer(
        &self,
        layer_id: impl Into<String>,
        kind: LayerKind,
    ) -> ApiResult<OverlayBdLayerMeta> {
        let layer_id = layer_id.into();
        let bs = self.inner.effective_block_store();
        let (meta, _) = prefetch_overlaybd_layer_from_core(bs.core(), &layer_id)?;
        self.insert_overlaybd_record(&layer_id, kind, meta.clone());
        Ok(meta)
    }

    /// Convert a raw 4 KiB-aligned disk image into a sparse `ZFile` + [`LsmBlockIndex`] OverlayBD
    /// layer in `ChunkedBackingStore` and register it in the catalog.
    pub fn import_overlaybd_disk_image(
        &self,
        layer_id: impl Into<String>,
        kind: LayerKind,
        disk_image_path: &Path,
    ) -> ApiResult<OverlayBdLayerMeta> {
        let layer_id = layer_id.into();
        let bs = self.inner.effective_block_store();
        let meta = import_raw_disk_to_overlaybd_core(bs.core(), &layer_id, disk_image_path, false)?;
        self.insert_overlaybd_record(&layer_id, kind, meta.clone());
        Ok(meta)
    }

    /// Format an `ext4` image populated from `source_dir` (`mkfs.ext4 -d`), convert it into a
    /// sparse `ZFile` + [`LsmBlockIndex`] OverlayBD layer, and register it in the catalog.
    pub fn import_overlaybd_from_dir(
        &self,
        layer_id: impl Into<String>,
        kind: LayerKind,
        source_dir: &Path,
        size_mb: u64,
    ) -> ApiResult<OverlayBdLayerMeta> {
        let layer_id = layer_id.into();
        let tmp_img = self
            .inner
            .staging_dir
            .join(format!(".obd-import-{}.ext4", Uuid::new_v4().simple()));
        let res = (|| -> ApiResult<OverlayBdLayerMeta> {
            format_ext4_image(&tmp_img, size_mb.max(32), Some(source_dir))?;
            self.import_overlaybd_disk_image(&layer_id, kind, &tmp_img)
        })();
        let _ = remove_any_entry(&tmp_img);
        res
    }

    /// Flush dirty kernel block buffers and commit `sandbox_id`'s [`ActiveRwLayer`] dirty extents
    /// and discard tombstones into a new `O(dirty_blocks)` OverlayBD (`ZFile` + `LsmBlockIndex`)
    /// layer in `ChunkedBackingStore`, seeding L2 cache and registering `snapshot_layer_id`.
    pub fn snapshot_vm_overlaybd_blocking(
        &self,
        sandbox_id: &SandboxId,
        snapshot_layer_id: impl Into<String>,
        kind: LayerKind,
    ) -> ApiResult<OverlayBdLayerMeta> {
        let snapshot_layer_id = snapshot_layer_id.into();
        let (managed_opt, vol, target_opt) = {
            let entry = self
                .inner
                .active_sandbox_mounts
                .get(sandbox_id)
                .ok_or_else(|| {
                    ApiError::not_found(format!(
                        "sandbox {} has no active storage mount",
                        sandbox_id.as_str()
                    ))
                })?;
            let vol = entry.overlaybd_vol.clone().ok_or_else(|| {
                ApiError::not_found(format!(
                    "sandbox {} has no active OverlayBD writable volume",
                    sandbox_id.as_str()
                ))
            })?;
            (
                entry.managed_block_dev.clone(),
                vol,
                entry.overlaybd_target.clone(),
            )
        };

        if let Some(dev) = managed_opt {
            dev.sync()?;
        }
        if let Some(target) = target_opt {
            let _ = target.force_refresh_sidecar();
        }

        let bs = self.inner.effective_block_store();
        let meta = vol.commit_incremental_layer(bs.core(), &snapshot_layer_id)?;
        self.insert_overlaybd_record(&snapshot_layer_id, kind, meta.clone());
        Ok(meta)
    }

    /// Async wrapper around [`Self::snapshot_vm_overlaybd_blocking`].
    pub async fn snapshot_vm_overlaybd(
        &self,
        sandbox_id: &SandboxId,
        snapshot_layer_id: impl Into<String>,
        kind: LayerKind,
    ) -> ApiResult<OverlayBdLayerMeta> {
        let this = self.clone();
        let sbx_owned = sandbox_id.clone();
        let snap_owned = snapshot_layer_id.into();
        tokio::task::spawn_blocking(move || {
            this.snapshot_vm_overlaybd_blocking(&sbx_owned, snap_owned, kind)
        })
        .await
        .map_err(|e| ApiError::internal(format!("snapshot_vm_overlaybd join error: {e}")))?
    }

    pub(super) fn insert_overlaybd_record(
        &self,
        layer_id: &str,
        kind: LayerKind,
        meta: OverlayBdLayerMeta,
    ) {
        let evictor = self.inner.effective_block_store().evictor();
        evictor.register_layer_blob(layer_id, &meta.zfile_blob_id);

        let seed = format!(
            "{}:{}:{}:{}",
            layer_id, meta.zfile_blob_id, meta.zfile_sha256, meta.virtual_size_bytes
        );
        let sha256 = sha256_hex(seed.as_bytes());

        let replace_placeholder = self.inner.catalog.get(layer_id).is_none_or(|existing| {
            matches!(
                &existing.backing,
                LayerBacking::Directory { dir_path } if dir_path == &self.inner.fallback_empty_lower
            )
        });
        if replace_placeholder {
            let placeholder = LayerRecord {
                layer_id: layer_id.to_string(),
                kind,
                backing: LayerBacking::Directory {
                    dir_path: self.inner.fallback_empty_lower.clone(),
                },
                size_bytes: meta.virtual_size_bytes,
                sha256,
                oci_config: None,
            };
            self.inner
                .catalog
                .insert(layer_id.to_string(), Arc::new(placeholder));
        }

        self.inner.overlaybd_catalog.insert(
            layer_id.to_string(),
            Arc::new(OverlayBdCatalogRecord {
                layer_id: layer_id.to_string(),
                kind,
                meta,
            }),
        );
    }
}
