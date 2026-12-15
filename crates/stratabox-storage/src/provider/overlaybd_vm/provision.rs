//! VM CoW block-device provisioning (`ManagedBlockDevice` + `OverlayBdVolume`), live
//! `OverlayBdSandboxSidecar` persistence, and `ublk` / WAL recovery across hot upgrades.

use crate::backing::LayerPinGuard;
use crate::cow_block::CowBlockDevice;
use crate::overlaybd::{ActiveRwLayer, BlockTargetOps, OverlayBdStack, OverlayBdVolume};
use crate::provider::LinuxStorageProvider;
use crate::ublk_dev::{
    probe_ublk_available, BlockBackendMode, ManagedBlockDevice, UblkBlockTarget,
};
use parking_lot::Mutex;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::models::{OverlayBdSandboxSidecar, OVERLAYBD_SIDECAR_FILENAME};
use stratabox_proto::traits::{MountedRootfs, RootfsSpec};
use uuid::Uuid;

struct SidecarSyncState {
    sidecar_path: PathBuf,
    sidecar: OverlayBdSandboxSidecar,
}

/// [`BlockTargetOps`] (`UblkBlockTarget`) adapter wrapping an [`OverlayBdVolume`] and keeping
/// `<sandbox_root>/overlaybd_volume.json` synchronized with `ActiveRwLayer` dirty byte intervals.
pub(crate) struct SandboxOverlayBdTarget {
    volume: Arc<OverlayBdVolume>,
    sidecar_state: Mutex<Option<SidecarSyncState>>,
}

impl SandboxOverlayBdTarget {
    pub(super) fn new(volume: Arc<OverlayBdVolume>) -> Self {
        Self {
            volume,
            sidecar_state: Mutex::new(None),
        }
    }

    pub(super) fn init_sidecar(
        &self,
        sidecar_path: PathBuf,
        mut sidecar: OverlayBdSandboxSidecar,
    ) -> ApiResult<()> {
        sidecar.dirty_ranges = self.volume.dirty_byte_ranges();
        persist_sidecar_atomic(&sidecar_path, &sidecar)?;
        *self.sidecar_state.lock() = Some(SidecarSyncState {
            sidecar_path,
            sidecar,
        });
        Ok(())
    }

    pub(in crate::provider) fn current_sidecar(&self) -> Option<OverlayBdSandboxSidecar> {
        let mut guard = self.sidecar_state.lock();
        let st = guard.as_mut()?;
        st.sidecar.dirty_ranges = self.volume.dirty_byte_ranges();
        Some(st.sidecar.clone())
    }

    pub(in crate::provider) fn force_refresh_sidecar(
        &self,
    ) -> ApiResult<Option<OverlayBdSandboxSidecar>> {
        let cur_ranges = self.volume.dirty_byte_ranges();
        let mut guard = self.sidecar_state.lock();
        let Some(st) = guard.as_mut() else {
            return Ok(None);
        };
        st.sidecar.dirty_ranges = cur_ranges;
        persist_sidecar_atomic(&st.sidecar_path, &st.sidecar)?;
        Ok(Some(st.sidecar.clone()))
    }

    fn sync_sidecar_if_changed(&self) {
        let cur_ranges = self.volume.dirty_byte_ranges();
        let mut guard = self.sidecar_state.lock();
        let Some(st) = guard.as_mut() else {
            return;
        };
        if st.sidecar.dirty_ranges != cur_ranges {
            st.sidecar.dirty_ranges = cur_ranges;
            let _ = persist_sidecar_atomic(&st.sidecar_path, &st.sidecar);
        }
    }
}

impl BlockTargetOps for SandboxOverlayBdTarget {
    fn size_bytes(&self) -> u64 {
        self.volume.size_bytes()
    }

    fn is_writable(&self) -> bool {
        self.volume.is_writable()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, i32> {
        self.volume.read_at(offset, buf)
    }

    fn write_at(&self, offset: u64, data: &[u8]) -> Result<usize, i32> {
        let n = self.volume.write_at(offset, data)?;
        self.sync_sidecar_if_changed();
        Ok(n)
    }

    fn flush(&self) -> Result<(), i32> {
        self.volume.flush()?;
        self.sync_sidecar_if_changed();
        Ok(())
    }

    fn discard(&self, offset: u64, len: u64) -> Result<(), i32> {
        self.volume.discard(offset, len)?;
        self.sync_sidecar_if_changed();
        Ok(())
    }
}

pub(in crate::provider) struct RecoveredOverlayBdState {
    pub(in crate::provider) managed_block_dev: Option<Arc<ManagedBlockDevice>>,
    pub(in crate::provider) overlaybd_vol: Option<Arc<OverlayBdVolume>>,
    pub(in crate::provider) overlaybd_target: Option<Arc<SandboxOverlayBdTarget>>,
    pub(in crate::provider) recovered_loop_dev: Option<PathBuf>,
}

impl RecoveredOverlayBdState {
    fn fallback(rootfs: &MountedRootfs) -> Self {
        Self {
            managed_block_dev: None,
            overlaybd_vol: None,
            overlaybd_target: None,
            recovered_loop_dev: rootfs.writable_block_dev.clone(),
        }
    }
}

pub(in crate::provider) enum ProvisionedVmBlock {
    OverlayBd {
        managed: Arc<ManagedBlockDevice>,
        volume: Arc<OverlayBdVolume>,
        target: Arc<SandboxOverlayBdTarget>,
    },
    LegacyCow(Arc<CowBlockDevice>),
}

impl ProvisionedVmBlock {
    pub(in crate::provider) fn device_path(&self) -> PathBuf {
        match self {
            Self::OverlayBd { managed, .. } => managed.device_path().to_path_buf(),
            Self::LegacyCow(cow) => cow.device_path().to_path_buf(),
        }
    }

    pub(in crate::provider) fn detach(&self) {
        match self {
            Self::OverlayBd { managed, .. } => {
                let _ = managed.detach();
            }
            Self::LegacyCow(cow) => {
                let _ = cow.detach();
            }
        }
    }
}

impl LinuxStorageProvider {
    #[allow(clippy::too_many_arguments)]
    pub(in crate::provider) fn provision_vm_block_attachment(
        &self,
        spec: &RootfsSpec,
        priority_layer_ids: &[String],
        sandbox_root: &Path,
        layer_pins: &mut Vec<LayerPinGuard>,
        pinned_layers: &mut HashSet<String>,
        pinned_blobs: &mut HashSet<String>,
    ) -> ApiResult<ProvisionedVmBlock> {
        let mut overlaybd_bottom_to_top: Vec<String> = Vec::new();
        for lid in priority_layer_ids.iter().rev() {
            if self.inner.overlaybd_catalog.contains_key(lid)
                && !overlaybd_bottom_to_top.iter().any(|x| x == lid)
            {
                overlaybd_bottom_to_top.push(lid.clone());
            }
        }

        if overlaybd_bottom_to_top.is_empty()
            && priority_layer_ids
                .iter()
                .any(|lid| self.inner.vm_block_catalog.contains_key(lid))
        {
            let cow = self.provision_vm_cow_block_device(spec, priority_layer_ids, sandbox_root)?;
            return Ok(ProvisionedVmBlock::LegacyCow(cow));
        }

        let max_dirty_bytes = spec
            .scratch_quota_mb
            .filter(|&mb| mb > 0)
            .or(self
                .inner
                .config
                .default_scratch_quota_mb
                .filter(|&mb| mb > 0))
            .map(|mb| mb.saturating_mul(1024 * 1024));

        let (stack, top_layer_id, has_remote_backing) = if !overlaybd_bottom_to_top.is_empty() {
            let bs = self.inner.effective_block_store();
            let evictor = bs.evictor();
            let stack = OverlayBdStack::open_from_core(bs.core(), &overlaybd_bottom_to_top)?;
            for anc_lid in stack.layer_ids_bottom_to_top() {
                if pinned_layers.insert(anc_lid.clone()) {
                    layer_pins.push(evictor.pin_layer(&anc_lid));
                }
            }
            for zblob in stack.zfile_blob_ids() {
                if pinned_blobs.insert(zblob.clone()) {
                    layer_pins.push(evictor.pin_blob(&zblob));
                }
            }
            let top = overlaybd_bottom_to_top.last().cloned();
            (stack, top, true)
        } else {
            let disk_mb = spec
                .scratch_quota_mb
                .unwrap_or(self.inner.config.vm_writable_disk_mb)
                .max(32);
            let (tpl_id, _) = self.inner.ensure_vm_ext4_overlaybd_template(disk_mb)?;
            let stack =
                OverlayBdStack::open_from_core(self.inner.local_block_store.core(), &[tpl_id])?;
            (stack, None, false)
        };

        let virtual_size_bytes = stack.virtual_size_bytes();
        let rw_dir = sandbox_root.join("overlaybd_rw");
        let active_rw = ActiveRwLayer::open_or_create(
            &rw_dir,
            virtual_size_bytes,
            max_dirty_bytes,
            Arc::clone(&self.inner.metrics),
        )?;
        let volume = Arc::new(OverlayBdVolume::writable(stack, active_rw)?);
        let target = Arc::new(SandboxOverlayBdTarget::new(Arc::clone(&volume)));

        let mode = self.inner.config.vm_block_backend;
        let fallback_fuse = if matches!(mode, BlockBackendMode::LoopFuseOnly)
            || (matches!(mode, BlockBackendMode::Auto) && !probe_ublk_available())
        {
            Some(self.inner.ensure_provider_fuse()?)
        } else {
            None
        };

        let managed = Arc::new(ManagedBlockDevice::attach_with_metrics(
            mode,
            Arc::clone(&target) as Arc<dyn UblkBlockTarget>,
            fallback_fuse,
            Arc::clone(&self.inner.block_io_metrics),
        )?);

        let sidecar_path = sandbox_root.join(OVERLAYBD_SIDECAR_FILENAME);
        let sidecar = OverlayBdSandboxSidecar {
            device_path: managed.device_path().to_string_lossy().to_string(),
            backend_kind: managed.backend_kind().to_string(),
            ublk_dev_id: managed.ublk_dev_id(),
            virtual_size_bytes,
            layer_id: top_layer_id,
            dirty_overlay_dir: Some(rw_dir.to_string_lossy().to_string()),
            has_remote_backing,
            dirty_ranges: Vec::new(),
        };
        if let Err(e) = target.init_sidecar(sidecar_path, sidecar) {
            let _ = managed.detach();
            return Err(e);
        }

        Ok(ProvisionedVmBlock::OverlayBd {
            managed,
            volume,
            target,
        })
    }

    pub(in crate::provider) fn recover_sandbox_overlaybd_state(
        &self,
        sandbox_root: &Path,
        rootfs: &MountedRootfs,
    ) -> RecoveredOverlayBdState {
        let sidecar_path = sandbox_root.join(OVERLAYBD_SIDECAR_FILENAME);
        let Ok(bytes) = fs::read(&sidecar_path) else {
            return RecoveredOverlayBdState::fallback(rootfs);
        };
        let Ok(sidecar) = serde_json::from_slice::<OverlayBdSandboxSidecar>(&bytes) else {
            return RecoveredOverlayBdState::fallback(rootfs);
        };
        if sidecar.virtual_size_bytes == 0 {
            return RecoveredOverlayBdState::fallback(rootfs);
        }

        let stack = if let Some(ref lid) = sidecar.layer_id {
            OverlayBdStack::open_from_core(
                self.inner.effective_block_store().core(),
                std::slice::from_ref(lid),
            )
            .or_else(|_| {
                OverlayBdStack::open_from_core(
                    self.inner.local_block_store.core(),
                    std::slice::from_ref(lid),
                )
            })
            .or_else(|_| OverlayBdStack::empty(sidecar.virtual_size_bytes))
        } else if !sidecar.has_remote_backing {
            let disk_mb = (sidecar.virtual_size_bytes / (1024 * 1024)).max(32);
            self.inner
                .ensure_vm_ext4_overlaybd_template(disk_mb)
                .and_then(|(tpl_id, _)| {
                    OverlayBdStack::open_from_core(self.inner.local_block_store.core(), &[tpl_id])
                })
                .or_else(|_| OverlayBdStack::empty(sidecar.virtual_size_bytes))
        } else {
            OverlayBdStack::empty(sidecar.virtual_size_bytes)
        };
        let Ok(stack) = stack else {
            return RecoveredOverlayBdState::fallback(rootfs);
        };

        let rw_dir = sidecar
            .dirty_overlay_dir
            .as_ref()
            .map(PathBuf::from)
            .unwrap_or_else(|| sandbox_root.join("overlaybd_rw"));
        let Ok(active_rw) = ActiveRwLayer::open_or_create(
            &rw_dir,
            sidecar.virtual_size_bytes,
            None,
            Arc::clone(&self.inner.metrics),
        ) else {
            return RecoveredOverlayBdState::fallback(rootfs);
        };
        let Ok(vol_inner) = OverlayBdVolume::writable(stack, active_rw) else {
            return RecoveredOverlayBdState::fallback(rootfs);
        };
        let volume = Arc::new(vol_inner);
        let target = Arc::new(SandboxOverlayBdTarget::new(Arc::clone(&volume)));
        let _ = target.init_sidecar(sidecar_path, sidecar.clone());

        if sidecar.backend_kind == "ublk" {
            if let Some(dev_id) = sidecar.ublk_dev_id {
                if let Ok(recovered) = ManagedBlockDevice::recover_ublk_with_metrics(
                    dev_id,
                    Arc::clone(&target) as Arc<dyn UblkBlockTarget>,
                    Arc::clone(&self.inner.block_io_metrics),
                ) {
                    return RecoveredOverlayBdState {
                        managed_block_dev: Some(Arc::new(recovered)),
                        overlaybd_vol: Some(volume),
                        overlaybd_target: Some(target),
                        recovered_loop_dev: None,
                    };
                }
            }
        }

        RecoveredOverlayBdState {
            managed_block_dev: None,
            overlaybd_vol: Some(volume),
            overlaybd_target: Some(target),
            recovered_loop_dev: rootfs.writable_block_dev.clone(),
        }
    }
}

fn persist_sidecar_atomic(path: &Path, sidecar: &OverlayBdSandboxSidecar) -> ApiResult<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let bytes = serde_json::to_vec_pretty(sidecar)
        .map_err(|e| ApiError::internal(format!("serialize OverlayBdSandboxSidecar: {e}")))?;
    let tmp = parent.join(format!(
        ".{OVERLAYBD_SIDECAR_FILENAME}.tmp.{}",
        Uuid::new_v4().simple()
    ));
    fs::write(&tmp, &bytes)
        .map_err(|e| ApiError::internal(format!("write {}: {e}", tmp.display())))?;
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        ApiError::internal(format!("rename {}: {e}", path.display()))
    })
}
