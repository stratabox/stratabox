//! `/dev/loopN` + `/dev/fuse` fallback block device wrapping any [`UblkBlockTarget`].
//!
//! Used automatically when `/dev/ublk-control` (`ublk_drv`) is unavailable or when
//! [`super::BlockBackendMode::LoopFuseOnly`] is requested.

use super::abi::UBLK_LOGICAL_BLOCK_SIZE;
use super::UblkBlockTarget;
use crate::block_metrics::BlockDeviceGaugeGuard;
use crate::cow_block::{attach_loop_device_with_opts, detach_loop_device};
use crate::fs_util::{path_to_cstring, remove_any_entry, writable_fallback_base_dir};
use crate::fuse_dev::{FuseServer, FuseVirtualFile};
use parking_lot::Mutex;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use stratabox_proto::error::{ApiError, ApiResult};
use uuid::Uuid;

struct TargetFuseAdapter {
    target: Arc<dyn UblkBlockTarget>,
}

impl FuseVirtualFile for TargetFuseAdapter {
    fn size_bytes(&self) -> u64 {
        self.target.size_bytes()
    }

    fn is_writable(&self) -> bool {
        self.target.is_writable()
    }

    fn direct_io(&self) -> bool {
        false
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, i32> {
        let total = self.target.size_bytes();
        if offset >= total || buf.is_empty() {
            return Ok(0);
        }
        let max_len = (total - offset).min(buf.len() as u64) as usize;
        let slice = &mut buf[..max_len];
        let got = self.target.read_at(offset, slice)?;
        if got < max_len {
            slice[got..max_len].fill(0);
        }
        Ok(max_len)
    }

    fn write_at(&self, offset: u64, data: &[u8]) -> Result<usize, i32> {
        if !self.target.is_writable() {
            self.target.record_driver_error();
            return Err(libc::EROFS);
        }
        if data.is_empty() {
            return Ok(0);
        }
        let end = offset.saturating_add(data.len() as u64);
        if end > self.target.size_bytes() {
            self.target.record_driver_error();
            return Err(libc::ENOSPC);
        }
        self.target.write_at(offset, data)
    }

    fn sync(&self) -> Result<(), i32> {
        self.target.flush()
    }
}

/// Kernel `/dev/loopN` block device backed by an [`Arc<dyn UblkBlockTarget>`] exposed via [`FuseServer`].
pub struct LoopFuseBlockDevice {
    loop_dev_path: PathBuf,
    fuse_file_path: PathBuf,
    fuse_file_name: String,
    fuse_server: Arc<FuseServer>,
    owned_fuse_dir: Option<PathBuf>,
    target: Arc<dyn UblkBlockTarget>,
    keepalive_fd: Mutex<Option<OwnedFd>>,
    gauge_guard: Option<BlockDeviceGaugeGuard>,
    quiesced: AtomicBool,
    detached: AtomicBool,
}

impl LoopFuseBlockDevice {
    /// Expose `target` as a `/dev/loopN` kernel block device via `fuse_server` (or a private
    /// temporary [`FuseServer`] when `fuse_server` is `None`).
    pub fn attach(
        target: Arc<dyn UblkBlockTarget>,
        fuse_server: Option<Arc<FuseServer>>,
    ) -> ApiResult<Self> {
        let size = target.size_bytes();
        if size == 0 || !size.is_multiple_of(UBLK_LOGICAL_BLOCK_SIZE) {
            return Err(ApiError::invalid_argument(format!(
                "block target size must be non-zero and 4 KiB-aligned, got {size}"
            )));
        }

        let (fuse_srv, owned_fuse_dir) = match fuse_server {
            Some(srv) => (srv, None),
            None => {
                let dir = writable_fallback_base_dir()
                    .join(format!("stratabox-ublk-fuse-{}", Uuid::new_v4().simple()));
                let srv = FuseServer::mount(&dir, true)?;
                (srv, Some(dir))
            }
        };

        let fuse_file_name = format!("ublk-fallback-{}.raw", Uuid::new_v4().simple());
        let adapter: Arc<dyn FuseVirtualFile> = Arc::new(TargetFuseAdapter {
            target: Arc::clone(&target),
        });
        let fuse_file_path = fuse_srv.upsert_file(&fuse_file_name, adapter);

        let read_only = !target.is_writable();
        let (loop_dev_path, keepalive_fd) =
            match attach_loop_device_with_opts(&fuse_file_path, read_only, true) {
                Ok(pair) => pair,
                Err(err) => {
                    fuse_srv.unregister_file(&fuse_file_name);
                    if let Some(dir) = &owned_fuse_dir {
                        fuse_srv.shutdown();
                        let _ = remove_any_entry(dir);
                    }
                    return Err(err);
                }
            };

        Ok(Self {
            loop_dev_path,
            fuse_file_path,
            fuse_file_name,
            fuse_server: fuse_srv,
            owned_fuse_dir,
            target,
            keepalive_fd: Mutex::new(Some(keepalive_fd)),
            gauge_guard: None,
            quiesced: AtomicBool::new(false),
            detached: AtomicBool::new(false),
        })
    }

    pub(super) fn set_gauge_guard(&mut self, guard: BlockDeviceGaugeGuard) {
        self.gauge_guard = Some(guard);
    }

    /// Kernel block device path (`/dev/loopN`).
    pub fn device_path(&self) -> &Path {
        &self.loop_dev_path
    }

    /// Underlying virtual FUSE backing file path.
    pub fn fuse_path(&self) -> &Path {
        &self.fuse_file_path
    }

    /// Underlying block target implementation.
    pub fn target(&self) -> &Arc<dyn UblkBlockTarget> {
        &self.target
    }

    pub fn size_bytes(&self) -> u64 {
        self.target.size_bytes()
    }

    pub fn is_writable(&self) -> bool {
        self.target.is_writable()
    }

    /// Flush both the kernel `/dev/loopN` block cache and the underlying block target.
    pub fn sync(&self) -> ApiResult<()> {
        if !self.detached.load(Ordering::Acquire) {
            sync_block_node(&self.loop_dev_path);
        }
        self.target
            .flush()
            .map_err(|code| ApiError::internal(format!("block target flush failed: errno {code}")))
    }

    /// Flush dirty kernel block buffers and mark this wrapper preserved across `Drop`.
    pub fn quiesce_for_hot_upgrade(&self) -> ApiResult<()> {
        self.sync()?;
        self.quiesced.store(true, Ordering::SeqCst);
        if let Some(guard) = &self.gauge_guard {
            guard.release();
        }
        Ok(())
    }

    /// Detach `/dev/loopN` (`LOOP_CLR_FD`) and unregister the FUSE virtual backing file.
    pub fn detach(&self) -> ApiResult<()> {
        if self.detached.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        let _ = self.keepalive_fd.lock().take();
        let res = detach_loop_device(&self.loop_dev_path);
        self.fuse_server.unregister_file(&self.fuse_file_name);
        if let Some(dir) = &self.owned_fuse_dir {
            self.fuse_server.shutdown();
            let _ = remove_any_entry(dir);
        }
        if let Some(guard) = &self.gauge_guard {
            guard.release();
        }
        res
    }
}

impl Drop for LoopFuseBlockDevice {
    fn drop(&mut self) {
        if !self.quiesced.load(Ordering::Acquire) {
            let _ = self.detach();
        }
    }
}

pub(super) fn sync_block_node(dev_path: &Path) {
    let Ok(c_dev) = path_to_cstring(dev_path) else {
        return;
    };
    // SAFETY: `c_dev` is NUL-terminated; fd validity checked before `OwnedFd::from_raw_fd`.
    let raw_fd = unsafe { libc::open(c_dev.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if raw_fd < 0 {
        return;
    }
    // SAFETY: `raw_fd >= 0` is owned exclusively here.
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    unsafe {
        let _ = libc::fsync(fd.as_raw_fd());
    }
}
