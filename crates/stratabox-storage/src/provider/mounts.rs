//! Shared EROFS layer mounting, refcounted L2 chunk pinning, automatic OCI-to-EROFS remote cache
//! conversion, and dynamic `overlayfs` sandbox rootfs composition/teardown.

mod oci_cache;
mod resolve;

use super::overlaybd_vm::ProvisionedVmBlock;
use super::{
    ActiveLayerMount, ActiveSandboxMount, LayerBacking, LayerRecord, LinuxStorageProvider,
    ProviderInner, ScratchBackend,
};
use crate::backing::LayerPinGuard;
use crate::cow_block::format_ext4_image;
use crate::erofs::{mount_erofs_file_backed, mount_overlayfs, mount_tmpfs_scratch, unmount_clean};
use crate::fs_util::{remove_any_entry, safe_layer_slug, with_keyed_lock};
use crate::quota::{provision_scratch_quota, ActiveScratchQuota};
use crate::ublk_dev::detach_ublk_device_by_path;
use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::id::SandboxId;
use stratabox_proto::models::BackendKind;
use stratabox_proto::traits::{MountedRootfs, RootfsSpec};

impl LinuxStorageProvider {
    /// Return the shared read-only host mountpoint for `layer_id` (mounting it if needed).
    pub fn ensure_layer_mounted_blocking(&self, layer_id: &str) -> ApiResult<PathBuf> {
        let m = self.resolve_and_mount_single_layer(layer_id)?;
        Ok(m.mount_dir)
    }

    pub(super) fn resolve_and_mount_single_layer(
        &self,
        layer_id: &str,
    ) -> ApiResult<ActiveLayerMount> {
        let rec = self.resolve_layer_record(layer_id)?;
        self.mount_layer_record(&rec)
    }

    pub(super) fn mount_layer_record(&self, rec: &LayerRecord) -> ApiResult<ActiveLayerMount> {
        let mount_key = format!(
            "{}-{}",
            safe_layer_slug(&rec.layer_id),
            &rec.sha256[..rec.sha256.len().min(12)]
        );

        if let Some(existing) = self.inner.active_layer_mounts.get(&mount_key) {
            self.inner.metrics.record_l2_cache_hit(1);
            return Ok(existing.value().clone());
        }

        with_keyed_lock(&self.inner.layer_mount_locks, mount_key.clone(), || {
            if let Some(existing) = self.inner.active_layer_mounts.get(&mount_key) {
                self.inner.metrics.record_l2_cache_hit(1);
                return Ok(existing.value().clone());
            }

            let active = match &rec.backing {
                LayerBacking::Directory { dir_path } => ActiveLayerMount {
                    mount_dir: dir_path.clone(),
                    pmem_file: None,
                    blob_file: None,
                    is_kernel_mount: false,
                },
                LayerBacking::ErofsSingle { image_path } => {
                    self.inner.ensure_mounts_root_isolated()?;
                    let mount_dir = self.inner.mounts_root.join("layers").join(&mount_key);
                    mount_erofs_file_backed(image_path, None, &mount_dir)?;
                    self.inner.metrics.record_layer_mounted();
                    ActiveLayerMount {
                        mount_dir,
                        pmem_file: Some(image_path.clone()),
                        blob_file: None,
                        is_kernel_mount: true,
                    }
                }
                LayerBacking::ErofsMultiDev {
                    meta_path,
                    blob_path,
                    ..
                } => {
                    self.inner.ensure_mounts_root_isolated()?;
                    let mount_dir = self.inner.mounts_root.join("layers").join(&mount_key);
                    mount_erofs_file_backed(meta_path, Some(blob_path), &mount_dir)?;
                    self.inner.metrics.record_layer_mounted();
                    ActiveLayerMount {
                        mount_dir,
                        pmem_file: Some(meta_path.clone()),
                        blob_file: Some(blob_path.clone()),
                        is_kernel_mount: true,
                    }
                }
                LayerBacking::CompositeStack { .. } => {
                    return Err(ApiError::internal(
                        "CompositeStack must be expanded before mount_layer_record",
                    ));
                }
            };

            self.inner
                .active_layer_mounts
                .insert(mount_key, active.clone());
            Ok(active)
        })
    }

    pub(super) fn prepare_rootfs_blocking(&self, spec: &RootfsSpec) -> ApiResult<MountedRootfs> {
        self.inner.ensure_mounts_root_isolated()?;

        // RAII pin guards accumulated on the stack: if ANY step below fails, `layer_pins` drops
        // automatically on early `Err` return so refcounts never leak.
        let mut layer_pins: Vec<LayerPinGuard> = Vec::new();
        let mut pinned_layers: HashSet<String> = HashSet::new();
        let mut pinned_blobs: HashSet<String> = HashSet::new();

        // 1. Assemble immutable read-only layers in strict priority order:
        //    `toolkit_K > ... > toolkit_1 > workspace_N > ... > workspace_1 > base_top > ... > base_bottom`
        let mut ordered_records: Vec<Arc<LayerRecord>> = Vec::new();
        let mut priority_layer_ids: Vec<String> = Vec::new();

        for tk_id in spec.toolkit_layers.iter().rev() {
            priority_layer_ids.push(tk_id.clone());
            // Pre-pin requested ID before expansion so cold prefetches are protected immediately.
            if pinned_layers.insert(tk_id.clone()) {
                layer_pins.push(
                    self.inner
                        .effective_block_store()
                        .evictor()
                        .pin_layer(tk_id),
                );
            }
            let recs = self.expand_layer_top_to_bottom(tk_id)?;
            self.pin_resolved_layer_records(
                tk_id,
                &recs,
                &mut layer_pins,
                &mut pinned_layers,
                &mut pinned_blobs,
            );
            ordered_records.extend(recs);
        }
        for ws_id in spec.workspace_layers.iter().rev() {
            priority_layer_ids.push(ws_id.clone());
            if pinned_layers.insert(ws_id.clone()) {
                layer_pins.push(
                    self.inner
                        .effective_block_store()
                        .evictor()
                        .pin_layer(ws_id),
                );
            }
            let recs = self.expand_layer_top_to_bottom(ws_id)?;
            self.pin_resolved_layer_records(
                ws_id,
                &recs,
                &mut layer_pins,
                &mut pinned_layers,
                &mut pinned_blobs,
            );
            ordered_records.extend(recs);
        }
        if let Some(base_id) = &spec.base_layer {
            priority_layer_ids.push(base_id.clone());
            if pinned_layers.insert(base_id.clone()) {
                layer_pins.push(
                    self.inner
                        .effective_block_store()
                        .evictor()
                        .pin_layer(base_id),
                );
            }
            let recs = self.expand_layer_top_to_bottom(base_id)?;
            self.pin_resolved_layer_records(
                base_id,
                &recs,
                &mut layer_pins,
                &mut pinned_layers,
                &mut pinned_blobs,
            );
            ordered_records.extend(recs);
        }

        let mut lower_dirs: Vec<PathBuf> = Vec::with_capacity(ordered_records.len().max(1));
        let mut pmem_layer_files: Vec<PathBuf> = Vec::new();
        let mut pmem_layer_blobs: Vec<Option<PathBuf>> = Vec::new();
        let mut seen_mount_dirs: HashSet<PathBuf> = HashSet::new();

        for rec in &ordered_records {
            // Pure VM block disk/snapshot entries use `fallback_empty_lower` as placeholder; skip
            // adding `fallback_empty_lower` prematurely if real EROFS layers follow below it.
            if (self.inner.vm_block_catalog.contains_key(&rec.layer_id)
                || self.inner.overlaybd_catalog.contains_key(&rec.layer_id))
                && matches!(
                    &rec.backing,
                    LayerBacking::Directory { dir_path } if dir_path == &self.inner.fallback_empty_lower
                )
            {
                continue;
            }
            let mounted = self.mount_layer_record(rec)?;
            if seen_mount_dirs.insert(mounted.mount_dir.clone()) {
                lower_dirs.push(mounted.mount_dir);
                if let Some(pmem) = mounted.pmem_file {
                    pmem_layer_files.push(pmem);
                    pmem_layer_blobs.push(mounted.blob_file);
                }
            }
        }

        if lower_dirs.is_empty() {
            lower_dirs.push(self.inner.fallback_empty_lower.clone());
        }

        // 2. Tear down any pre-existing mount state for `spec.sandbox_id` before recreating
        //    `sandbox_root` so re-provisioning an existing sandbox ID does not fail with `EBUSY`
        //    or leak `overlayfs`, `/dev/loopN`, `tmpfs`, `projid` quota leases, or layer pins.
        if let Some((_, existing_sbx)) = self.inner.active_sandbox_mounts.remove(&spec.sandbox_id) {
            let _ = ProviderInner::teardown_active_sandbox_mount(existing_sbx);
        }

        let sbx_slug = safe_layer_slug(spec.sandbox_id.as_str());
        let sandbox_root = self.inner.mounts_root.join("sandboxes").join(&sbx_slug);
        remove_any_entry(&sandbox_root)?;
        fs::create_dir_all(&sandbox_root).map_err(|e| {
            ApiError::internal(format!(
                "failed creating sandbox storage dir {}: {e}",
                sandbox_root.display()
            ))
        })?;

        let (upper_dir, work_dir, scratch_tmpfs_dir, scratch_quota) =
            match self.inner.config.scratch_backend {
                ScratchBackend::LocalExt4 => {
                    let scratch_dir = sandbox_root.join("scratch");
                    let effective_quota_mb =
                        if matches!(spec.backend, BackendKind::MicroVm | BackendKind::FullVm) {
                            None
                        } else {
                            spec.scratch_quota_mb
                                .filter(|&mb| mb > 0)
                                .or(self.inner.config.default_scratch_quota_mb)
                                .filter(|&mb| mb > 0)
                        };

                    let quota = if let Some(quota_mb) = effective_quota_mb {
                        match provision_scratch_quota(
                            &sandbox_root,
                            &scratch_dir,
                            quota_mb,
                            self.inner.config.quota_enforcement_mode,
                            &self.inner.projid_pool,
                        ) {
                            Ok(active_q) => Some(active_q),
                            Err(e) => {
                                let _ = remove_any_entry(&sandbox_root);
                                return Err(e);
                            }
                        }
                    } else {
                        if let Err(e) = fs::create_dir_all(&scratch_dir) {
                            let _ = remove_any_entry(&sandbox_root);
                            return Err(ApiError::internal(format!(
                                "failed creating scratch dir {}: {e}",
                                scratch_dir.display()
                            )));
                        }
                        None
                    };

                    let u = scratch_dir.join("upper");
                    let w = scratch_dir.join("work");
                    (u, w, None, quota)
                }
                ScratchBackend::Tmpfs { default_size_mb } => {
                    let tmpfs_dir = sandbox_root.join("scratch_tmpfs");
                    let size_mb = spec.scratch_quota_mb.unwrap_or(default_size_mb);
                    if let Err(e) = mount_tmpfs_scratch(&tmpfs_dir, size_mb) {
                        let _ = remove_any_entry(&sandbox_root);
                        return Err(e);
                    }
                    let u = tmpfs_dir.join("upper");
                    let w = tmpfs_dir.join("work");
                    (u, w, Some(tmpfs_dir), None)
                }
            };

        let merged_dir = sandbox_root.join("merged");

        let rollback_scratch = |unmount_merged: bool,
                                vm_blk: Option<&ProvisionedVmBlock>,
                                tmpfs_dir: Option<&PathBuf>,
                                quota: Option<ActiveScratchQuota>| {
            if unmount_merged {
                let _ = unmount_clean(&merged_dir);
            }
            if let Some(b) = vm_blk {
                b.detach();
            }
            if let Some(td) = tmpfs_dir {
                let _ = unmount_clean(td);
            }
            if let Some(q) = &quota {
                let _ = q.unmount_before_rm();
            }
            let _ = remove_any_entry(&sandbox_root);
            if let Some(q) = quota {
                q.release_after_rm();
            }
        };

        if let Err(e) = mount_overlayfs(&lower_dirs, &upper_dir, &work_dir, &merged_dir) {
            rollback_scratch(false, None, scratch_tmpfs_dir.as_ref(), scratch_quota);
            return Err(e);
        }

        // 3. Provision OverlayBD (`ZFile + LSM + ActiveRwLayer`) + `ManagedBlockDevice` (`ublk` / `LoopFuse`)
        //    or legacy `CowBlockDevice`, plus optional docker disk for VMs.
        let vm_block = if matches!(spec.backend, BackendKind::MicroVm | BackendKind::FullVm) {
            match self.provision_vm_block_attachment(
                spec,
                &priority_layer_ids,
                &sandbox_root,
                &mut layer_pins,
                &mut pinned_layers,
                &mut pinned_blobs,
            ) {
                Ok(blk) => Some(blk),
                Err(e) => {
                    rollback_scratch(true, None, scratch_tmpfs_dir.as_ref(), scratch_quota);
                    return Err(e);
                }
            }
        } else {
            None
        };

        let writable_block_dev = vm_block.as_ref().map(ProvisionedVmBlock::device_path);

        let docker_block_dev = if spec.enable_docker_disk {
            let docker_path = sandbox_root.join("docker_var_lib.ext4");
            if let Err(e) =
                format_ext4_image(&docker_path, self.inner.config.docker_disk_mb.max(64), None)
            {
                rollback_scratch(
                    true,
                    vm_block.as_ref(),
                    scratch_tmpfs_dir.as_ref(),
                    scratch_quota,
                );
                return Err(e);
            }
            Some(docker_path)
        } else {
            None
        };

        let (managed_block_dev, overlaybd_vol, overlaybd_target, cow_block_dev) = match vm_block {
            Some(ProvisionedVmBlock::OverlayBd {
                managed,
                volume,
                target,
            }) => (Some(managed), Some(volume), Some(target), None),
            Some(ProvisionedVmBlock::LegacyCow(cow)) => (None, None, None, Some(cow)),
            None => (None, None, None, None),
        };

        self.inner.active_sandbox_mounts.insert(
            spec.sandbox_id.clone(),
            ActiveSandboxMount {
                sandbox_root,
                merged_dir: merged_dir.clone(),
                lower_dirs: lower_dirs.clone(),
                scratch_tmpfs_dir,
                scratch_quota,
                managed_block_dev,
                overlaybd_vol,
                overlaybd_target,
                cow_block_dev,
                recovered_loop_dev: None,
                layer_pins,
            },
        );

        Ok(MountedRootfs {
            sandbox_id: spec.sandbox_id.clone(),
            merged_dir,
            upper_dir,
            work_dir,
            lower_dirs,
            pmem_layer_files,
            pmem_layer_blobs,
            writable_block_dev,
            docker_block_dev,
        })
    }

    pub(super) fn cleanup_rootfs_blocking(
        &self,
        sandbox_id: &SandboxId,
        rootfs: &MountedRootfs,
    ) -> ApiResult<()> {
        if let Some((_, active)) = self.inner.active_sandbox_mounts.remove(sandbox_id) {
            ProviderInner::teardown_active_sandbox_mount(active)?;
        } else {
            unmount_clean(&rootfs.merged_dir)?;
            if let Some(dev) = &rootfs.writable_block_dev {
                if dev.starts_with("/dev/loop") {
                    let _ = crate::cow_block::detach_loop_device(dev);
                } else if dev.to_string_lossy().starts_with("/dev/ublkb") {
                    let _ = detach_ublk_device_by_path(dev);
                }
            }
            if let Some(scratch_parent) = rootfs.upper_dir.parent() {
                let parent_name = scratch_parent
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("");
                if parent_name == "scratch" || parent_name == "scratch_tmpfs" {
                    let _ = unmount_clean(scratch_parent);
                    let _ = remove_any_entry(scratch_parent);
                    if let Some(sbx_root) = scratch_parent.parent() {
                        let _ = remove_any_entry(&sbx_root.join("scratch.ext4"));
                    }
                }
            }
            let _ = remove_any_entry(&rootfs.upper_dir);
            let _ = remove_any_entry(&rootfs.work_dir);
            let _ = remove_any_entry(&rootfs.merged_dir);
        }
        Ok(())
    }

    pub(super) fn register_recovered_rootfs_blocking(
        &self,
        rootfs: &MountedRootfs,
        layer_ids: &[String],
    ) {
        let mut layer_pins: Vec<LayerPinGuard> = Vec::new();
        let mut pinned_layers: HashSet<String> = HashSet::new();
        let mut pinned_blobs: HashSet<String> = HashSet::new();
        let evictor = self.inner.effective_block_store().evictor();

        for lid in layer_ids {
            if pinned_layers.insert(lid.clone()) {
                layer_pins.push(evictor.pin_layer(lid));
            }
            if let Ok(recs) = self.expand_layer_top_to_bottom(lid) {
                self.pin_resolved_layer_records(
                    lid,
                    &recs,
                    &mut layer_pins,
                    &mut pinned_layers,
                    &mut pinned_blobs,
                );
            }
        }

        let sandbox_root = rootfs
            .merged_dir
            .parent()
            .map(std::path::Path::to_path_buf)
            .unwrap_or_else(|| rootfs.merged_dir.clone());
        let scratch_tmpfs_dir = rootfs.upper_dir.parent().and_then(|p| {
            (p.file_name().and_then(|n| n.to_str()) == Some("scratch_tmpfs"))
                .then(|| p.to_path_buf())
        });

        let rec_state = self.recover_sandbox_overlaybd_state(&sandbox_root, rootfs);

        self.inner.active_sandbox_mounts.insert(
            rootfs.sandbox_id.clone(),
            ActiveSandboxMount {
                sandbox_root,
                merged_dir: rootfs.merged_dir.clone(),
                lower_dirs: rootfs.lower_dirs.clone(),
                scratch_tmpfs_dir,
                scratch_quota: None,
                managed_block_dev: rec_state.managed_block_dev,
                overlaybd_vol: rec_state.overlaybd_vol,
                overlaybd_target: rec_state.overlaybd_target,
                cow_block_dev: None,
                recovered_loop_dev: rec_state.recovered_loop_dev,
                layer_pins,
            },
        );
    }
}
