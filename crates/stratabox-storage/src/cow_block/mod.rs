//! 256 KiB on-demand chunked Copy-on-Write (CoW) virtual block device, `/dev/loopN` kernel block
//! attachment, and incremental block-level snapshot export/restore for `MicroVm` and `FullVm`.

mod engine;
mod loop_dev;

pub use engine::{BlockSnapshotChunkRef, BlockSnapshotManifest, CowBlockEngine};
pub(crate) use engine::{CowBaseSource, ResolvedSnapshotLayer};
pub(crate) use loop_dev::attach_loop_device_with_opts;
pub use loop_dev::{
    attach_loop_device, detach_loop_device, format_ext4_image, gc_stale_loop_devices,
};

use crate::backing::BackingStoreCore;
use crate::fuse_dev::{FuseServer, FuseVirtualFile};
use loop_dev::sync_loop_device;
use parking_lot::Mutex;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use stratabox_proto::error::{ApiError, ApiResult};
use uuid::Uuid;

/// Live kernel `/dev/loopN` block device backed by a [`CowBlockEngine`] inside [`FuseServer`].
///
/// Holds an `O_CLOEXEC` keepalive FD with `LO_FLAGS_AUTOCLEAR` so `/dev/loopN` stays attached
/// across VM snapshot `pause()`/`resume()`, yet is auto-cleared by the kernel if the daemon and
/// hypervisors exit via `SIGKILL`, and detaches deterministically on `Drop`.
pub struct CowBlockDevice {
    loop_dev_path: PathBuf,
    fuse_file_path: PathBuf,
    fuse_file_name: String,
    fuse_server: Arc<FuseServer>,
    engine: Arc<CowBlockEngine>,
    default_snapshot_core: Option<Arc<BackingStoreCore>>,
    keepalive_fd: Mutex<Option<OwnedFd>>,
    detached: AtomicBool,
}

impl CowBlockDevice {
    pub(crate) fn attach(
        fuse_server: Arc<FuseServer>,
        engine: Arc<CowBlockEngine>,
        default_snapshot_core: Option<Arc<BackingStoreCore>>,
    ) -> ApiResult<Self> {
        let fuse_file_name = format!("cow-{}.raw", Uuid::new_v4().simple());
        let handler: Arc<dyn FuseVirtualFile> = Arc::clone(&engine) as Arc<dyn FuseVirtualFile>;
        let fuse_file_path = fuse_server.upsert_file(&fuse_file_name, handler);

        let (loop_dev_path, keepalive_fd) =
            match attach_loop_device_with_opts(&fuse_file_path, false, true) {
                Ok(pair) => pair,
                Err(e) => {
                    fuse_server.unregister_file(&fuse_file_name);
                    return Err(e);
                }
            };

        Ok(Self {
            loop_dev_path,
            fuse_file_path,
            fuse_file_name,
            fuse_server,
            engine,
            default_snapshot_core,
            keepalive_fd: Mutex::new(Some(keepalive_fd)),
            detached: AtomicBool::new(false),
        })
    }

    /// Kernel block device path (e.g. `/dev/loop20`) for `mount(2)`, Firecracker, or QEMU.
    pub fn device_path(&self) -> &Path {
        &self.loop_dev_path
    }

    /// Underlying virtual FUSE disk file path (`<fuse_mnt>/cow-<uuid>.raw`).
    pub fn fuse_path(&self) -> &Path {
        &self.fuse_file_path
    }

    /// Underlying CoW engine for inspecting dirty chunk telemetry.
    pub fn engine(&self) -> &Arc<CowBlockEngine> {
        &self.engine
    }

    /// Logical capacity of this block device in bytes.
    pub fn total_bytes(&self) -> u64 {
        self.engine.total_bytes()
    }

    /// Number of 256 KiB chunks dirtied by writes so far.
    pub fn dirty_chunk_count(&self) -> usize {
        self.engine.dirty_chunk_count()
    }

    /// Flush both the kernel `/dev/loopN` block cache and the underlying CoW overlay file.
    pub fn sync(&self) -> ApiResult<()> {
        if !self.detached.load(Ordering::Acquire) {
            sync_loop_device(&self.loop_dev_path)?;
        }
        self.engine
            .sync()
            .map_err(|code| ApiError::internal(format!("CoW engine sync failed: errno {code}")))
    }

    /// Export modified 256 KiB chunks into the attached backing store as an incremental
    /// [`BlockSnapshotManifest`] without repacking EROFS.
    pub fn export_incremental_snapshot(
        &self,
        snapshot_id: impl Into<String>,
    ) -> ApiResult<BlockSnapshotManifest> {
        let core = self.default_snapshot_core.as_ref().ok_or_else(|| {
            ApiError::invalid_argument("no backing store attached to this CowBlockDevice")
        })?;
        self.export_incremental_snapshot_to_core(core, &snapshot_id.into())
    }

    pub(crate) fn export_incremental_snapshot_to_core(
        &self,
        core: &Arc<BackingStoreCore>,
        snapshot_id: &str,
    ) -> ApiResult<BlockSnapshotManifest> {
        self.sync()?;
        self.engine
            .export_incremental_snapshot_to_core(core, snapshot_id)
    }

    /// Detach `/dev/loopN` (`LOOP_CLR_FD`) and unregister the FUSE virtual file.
    pub fn detach(&self) -> ApiResult<()> {
        if self.detached.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        let _ = self.keepalive_fd.lock().take();
        let res = detach_loop_device(&self.loop_dev_path);
        self.fuse_server.unregister_file(&self.fuse_file_name);
        res
    }
}

impl Drop for CowBlockDevice {
    fn drop(&mut self) {
        let _ = self.detach();
    }
}
