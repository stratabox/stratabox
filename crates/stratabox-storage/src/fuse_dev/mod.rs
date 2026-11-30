//! Multi-threaded Linux `/dev/fuse` server (`FUSE_KERNEL_VERSION = 7`) exposing on-demand
//! 256 KiB chunked EROFS `--blobdev` files and CoW virtual disks.
//!
//! For read-only EROFS `--blobdev` files (`direct_io() == true`, `max_readahead == 0`), `stat()`
//! and `readdir` read local `meta.erofs` without issuing `FUSE_READ`, while data reads fetch only
//! touched 256 KiB chunks into L2 cache and populate the shared host EROFS inode page cache once.

mod abi;
mod worker;

use crate::erofs::{init_private_mounts_root, unmount_clean};
use crate::fs_util::remove_any_entry;
use abi::DEFAULT_FUSE_WORKERS;
use dashmap::DashMap;
use nix::mount::{mount, MsFlags};
use parking_lot::Mutex;
use std::fs::{self, OpenOptions};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use stratabox_proto::error::{ApiError, ApiResult};
use worker::fuse_worker_loop;

/// Virtual file backend served dynamically inside a [`FuseServer`] mount.
pub trait FuseVirtualFile: Send + Sync + 'static {
    /// Exact logical size in bytes reported by `stat()`.
    fn size_bytes(&self) -> u64;

    /// Whether writes (`FUSE_WRITE` / `FUSE_FSYNC`) are permitted on this file.
    fn is_writable(&self) -> bool;

    /// Whether `FUSE_OPEN` sets `FOPEN_DIRECT_IO` (used for EROFS `--blobdev` files so
    /// kernel EROFS caches pages once without backing-file readahead overshoot).
    fn direct_io(&self) -> bool;

    /// Serve `[offset .. offset + buf.len())`, returning number of bytes copied into `buf`.
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, i32>;

    /// Serve write at `offset`, returning number of bytes written.
    fn write_at(&self, offset: u64, data: &[u8]) -> Result<usize, i32> {
        let _ = (offset, data);
        Err(libc::EROFS)
    }

    /// Flush durable state on `FUSE_FSYNC`.
    fn sync(&self) -> Result<(), i32> {
        Ok(())
    }
}

pub(super) struct RegisteredEntry {
    pub(super) name: String,
    pub(super) handler: Arc<dyn FuseVirtualFile>,
}

pub(super) struct FuseSharedState {
    pub(super) fuse_fd: OwnedFd,
    pub(super) by_name: DashMap<String, u64>,
    pub(super) by_ino: DashMap<u64, RegisteredEntry>,
    pub(super) next_ino: AtomicU64,
    pub(super) shutdown: AtomicBool,
}

/// Multi-threaded raw `/dev/fuse` virtual filesystem instance with RAII teardown.
pub struct FuseServer {
    base_dir: PathBuf,
    mount_dir: PathBuf,
    isolated_private_bind: bool,
    fuse_conn_minor: AtomicU64,
    state: Arc<FuseSharedState>,
    workers: Mutex<Vec<JoinHandle<()>>>,
}

impl FuseServer {
    /// Mount a new `fuse.stratabox` filesystem at `base_dir/mnt`.
    ///
    /// When `isolate_private_bind` is `true`, `base_dir` is first turned into a dedicated
    /// `MS_PRIVATE | MS_REC` bind mount so FUSE mount events never propagate to host `shared` peers.
    pub fn mount(base_dir: impl Into<PathBuf>, isolate_private_bind: bool) -> ApiResult<Arc<Self>> {
        let base_dir = base_dir.into();
        fs::create_dir_all(&base_dir).map_err(|e| {
            ApiError::internal(format!("mkdir FUSE base {}: {e}", base_dir.display()))
        })?;

        if isolate_private_bind {
            init_private_mounts_root(&base_dir)?;
        }

        let mount_dir = base_dir.join("mnt");
        if let Err(e) = fs::create_dir_all(&mount_dir) {
            if isolate_private_bind {
                let _ = unmount_clean(&base_dir);
            }
            return Err(ApiError::internal(format!(
                "mkdir FUSE mnt {}: {e}",
                mount_dir.display()
            )));
        }

        // SAFETY: static C literal path; returned fd is checked `< 0` before wrapping in `OwnedFd`.
        let raw_fd = unsafe { libc::open(c"/dev/fuse".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
        if raw_fd < 0 {
            let err = std::io::Error::last_os_error();
            if isolate_private_bind {
                let _ = unmount_clean(&base_dir);
            }
            return Err(ApiError::internal(format!("open(/dev/fuse) failed: {err}")));
        }
        // SAFETY: `raw_fd` is a valid open `/dev/fuse` descriptor.
        let fuse_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

        let opts = format!(
            "fd={},rootmode=040755,user_id=0,group_id=0,allow_other",
            fuse_fd.as_raw_fd()
        );
        if let Err(e) = mount(
            Some("stratabox_fuse"),
            &mount_dir,
            Some("fuse.stratabox"),
            MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
            Some(opts.as_str()),
        ) {
            drop(fuse_fd);
            if isolate_private_bind {
                let _ = unmount_clean(&base_dir);
            }
            return Err(ApiError::internal(format!(
                "mount(fuse.stratabox) failed at {}: {e}",
                mount_dir.display()
            )));
        }

        let state = Arc::new(FuseSharedState {
            fuse_fd,
            by_name: DashMap::new(),
            by_ino: DashMap::new(),
            next_ino: AtomicU64::new(2),
            shutdown: AtomicBool::new(false),
        });

        // Spawn worker threads before calling `fs::metadata(&mount_dir)` because `statx` on a
        // freshly mounted FUSE root blocks in the kernel until `FUSE_INIT` completes.
        let mut handles = Vec::with_capacity(DEFAULT_FUSE_WORKERS);
        for idx in 0..DEFAULT_FUSE_WORKERS {
            let st = Arc::clone(&state);
            match thread::Builder::new()
                .name(format!("stratabox-fuse-w{idx}"))
                .spawn(move || fuse_worker_loop(st))
            {
                Ok(h) => handles.push(h),
                Err(e) => {
                    state.shutdown.store(true, Ordering::SeqCst);
                    let _ = unmount_clean(&mount_dir);
                    if isolate_private_bind {
                        let _ = unmount_clean(&base_dir);
                    }
                    for prev in handles {
                        let _ = prev.join();
                    }
                    return Err(ApiError::internal(format!("spawn FUSE worker {idx}: {e}")));
                }
            }
        }

        let minor = fs::metadata(&mount_dir)
            .map(|m| u64::from(libc::minor(m.dev())))
            .unwrap_or(0);

        Ok(Arc::new(Self {
            base_dir,
            mount_dir,
            isolated_private_bind: isolate_private_bind,
            fuse_conn_minor: AtomicU64::new(minor),
            state,
            workers: Mutex::new(handles),
        }))
    }

    /// Path to the live FUSE mount directory (`<base_dir>/mnt`).
    pub fn mount_dir(&self) -> &Path {
        &self.mount_dir
    }

    /// Register (or reuse) a virtual file `name` inside the FUSE mount and return its host path.
    pub fn register_file(
        &self,
        name: impl Into<String>,
        handler: Arc<dyn FuseVirtualFile>,
    ) -> PathBuf {
        let name = name.into();
        if self.state.by_name.contains_key(&name) {
            return self.mount_dir.join(&name);
        }
        let ino = self.state.next_ino.fetch_add(1, Ordering::Relaxed);
        self.state.by_ino.insert(
            ino,
            RegisteredEntry {
                name: name.clone(),
                handler,
            },
        );
        self.state.by_name.insert(name.clone(), ino);
        self.mount_dir.join(name)
    }

    /// Replace or register `name` with a fresh inode.
    pub fn upsert_file(
        &self,
        name: impl Into<String>,
        handler: Arc<dyn FuseVirtualFile>,
    ) -> PathBuf {
        let name = name.into();
        if let Some((_, old_ino)) = self.state.by_name.remove(&name) {
            self.state.by_ino.remove(&old_ino);
        }
        let ino = self.state.next_ino.fetch_add(1, Ordering::Relaxed);
        self.state.by_ino.insert(
            ino,
            RegisteredEntry {
                name: name.clone(),
                handler,
            },
        );
        self.state.by_name.insert(name.clone(), ino);
        self.mount_dir.join(name)
    }

    /// Unregister virtual file `name` from the FUSE directory.
    pub fn unregister_file(&self, name: &str) {
        if let Some((_, ino)) = self.state.by_name.remove(name) {
            self.state.by_ino.remove(&ino);
        }
    }

    /// Returns `true` if no virtual files are currently open-referenced externally and the mount was torn down.
    pub fn try_shutdown_if_idle(&self) -> bool {
        if !self.mount_dir.exists() {
            return true;
        }
        // Non-detached `umount2(0)` succeeds only when zero kernel mounts or fds hold this FUSE mount.
        let rc = nix::mount::umount2(&self.mount_dir, nix::mount::MntFlags::empty());
        if rc.is_ok() {
            self.finish_teardown_after_umount();
            true
        } else {
            false
        }
    }

    /// Force-unmount FUSE, abort any blocked kernel requests, and join all worker threads.
    pub fn shutdown(&self) {
        if self.state.shutdown.swap(true, Ordering::SeqCst) {
            let mut guard = self.workers.lock();
            for h in guard.drain(..) {
                let _ = h.join();
            }
            return;
        }

        // Abort the kernel FUSE connection first so workers blocked in `read(/dev/fuse)` wake with `ENODEV`.
        let minor = self.fuse_conn_minor.load(Ordering::Relaxed);
        if minor > 0 {
            let abort_ctl = format!("/sys/fs/fuse/connections/{minor}/abort");
            if let Ok(mut f) = OpenOptions::new().write(true).open(&abort_ctl) {
                use std::io::Write;
                let _ = f.write_all(b"1\n");
            }
        }

        let _ = unmount_clean(&self.mount_dir);
        if self.isolated_private_bind {
            let _ = unmount_clean(&self.base_dir);
        }

        let mut guard = self.workers.lock();
        for h in guard.drain(..) {
            let _ = h.join();
        }

        self.state.by_name.clear();
        self.state.by_ino.clear();
        let _ = remove_any_entry(&self.base_dir);
    }

    fn finish_teardown_after_umount(&self) {
        self.state.shutdown.store(true, Ordering::SeqCst);
        let minor = self.fuse_conn_minor.load(Ordering::Relaxed);
        if minor > 0 {
            let abort_ctl = format!("/sys/fs/fuse/connections/{minor}/abort");
            if let Ok(mut f) = OpenOptions::new().write(true).open(&abort_ctl) {
                use std::io::Write;
                let _ = f.write_all(b"1\n");
            }
        }
        if self.isolated_private_bind {
            let _ = unmount_clean(&self.base_dir);
        }
        let mut guard = self.workers.lock();
        for h in guard.drain(..) {
            let _ = h.join();
        }
        self.state.by_name.clear();
        self.state.by_ino.clear();
        let _ = remove_any_entry(&self.base_dir);
    }
}

impl Drop for FuseServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}
