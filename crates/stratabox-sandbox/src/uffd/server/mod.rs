//! Firecracker v1.18.0 UFFD Unix domain socket handshake and dedicated-thread
//! demand-paging server (`FullFile` and unmerged multi-layer `DiffChain`).

mod fault_loop;
mod handshake;
mod page_ops;

use super::abi::host_page_size;
use super::aggregator::{UffdTelemetryAggregator, UffdTelemetryLease};
use crate::common::uds::bind_unix_listener_preserve_parent;
use fault_loop::run_uffd_server_loop;
pub use handshake::send_uffd_handshake;
use handshake::OpenedBacking;
pub(crate) use page_ops::is_all_zero;
use serde::{Deserialize, Serialize};
use std::ffi::CString;
use std::fs;
use std::io;
use std::mem::size_of;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;
use stratabox_proto::error::{ApiError, ApiResult};

/// Firecracker v1.18.0 UFFD guest memory region descriptor received as a JSON array alongside
/// the `SCM_RIGHTS` `userfaultfd` file descriptor during `PUT /snapshot/load`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestRegionUffdMapping {
    pub base_host_virt_addr: u64,
    pub size: usize,
    pub offset: u64,
    /// Page size in bytes emitted by Firecracker v1.10+ / v1.18.0 (e.g. `4096`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page_size: Option<usize>,
    /// Legacy Firecracker field (emitted in bytes `4096` by Firecracker v1.18.0 despite its name;
    /// values `< 4096` from synthetic callers are interpreted as KiB).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page_size_kib: Option<usize>,
}

impl GuestRegionUffdMapping {
    /// Resolve the effective page size in bytes.
    pub fn effective_page_size(&self) -> usize {
        if let Some(ps) = self.page_size {
            if ps >= 4096 && ps.is_power_of_two() {
                return ps;
            }
        }
        if let Some(kib_or_bytes) = self.page_size_kib {
            if kib_or_bytes >= 4096 && kib_or_bytes.is_power_of_two() {
                return kib_or_bytes;
            }
            if kib_or_bytes > 0 && kib_or_bytes < 4096 {
                let bytes = kib_or_bytes.saturating_mul(1024);
                if bytes >= 4096 && bytes.is_power_of_two() {
                    return bytes;
                }
            }
        }
        host_page_size()
    }

    /// Exclusive end host virtual address of this guest memory region.
    pub fn end_host_virt_addr(&self) -> Option<u64> {
        self.base_host_virt_addr.checked_add(self.size as u64)
    }

    /// Returns `true` iff `addr` falls within `[base_host_virt_addr, base_host_virt_addr + size)`.
    pub fn contains_addr(&self, addr: u64) -> bool {
        addr >= self.base_host_virt_addr && (addr - self.base_host_virt_addr) < (self.size as u64)
    }

    /// Translate a host virtual address inside this region into its logical snapshot file offset.
    pub fn addr_to_file_offset(&self, addr: u64) -> Option<u64> {
        if !self.contains_addr(addr) {
            return None;
        }
        let rel = addr - self.base_host_virt_addr;
        self.offset.checked_add(rel)
    }
}

/// Snapshot memory backing source served lazily by [`UffdServer`].
#[derive(Debug, Clone)]
pub enum UffdBacking {
    /// Single full memory snapshot file (sparse hole and zero-page aware).
    FullFile(PathBuf),
    /// Unmerged incremental diff snapshot chain: `base_mem` plus `diff_mems` ordered
    /// oldest-to-newest. Faults resolve newest diff to oldest diff in `O(log N)` using
    /// pre-indexed [`crate::uffd::SparseExtentMap`]s before falling back to `base_mem`.
    DiffChain {
        base_mem: PathBuf,
        diff_mems: Vec<PathBuf>,
    },
    /// Cold-node lazy demand paging over remote 256 KiB chunks (SharedDir / S3 Range / Peer HTTP Range).
    RemoteChunked(Arc<crate::uffd::remote::RemoteChunkedBacking>),
}

/// Tuning parameters for [`UffdServer::start_with_config`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UffdServerConfig {
    /// Maximum contiguous same-layer non-zero pages copied in a single `UFFDIO_COPY`
    /// (`1` = single-page demand paging; `> 1` = bounded batch read-ahead clamped to region,
    /// extent, newer diff layers, zero pages, and unpopulated pages).
    pub readahead_pages: usize,
    /// Timeout waiting for Firecracker to complete the UFFD JSON + `SCM_RIGHTS` handshake.
    pub handshake_timeout: Duration,
}

impl Default for UffdServerConfig {
    fn default() -> Self {
        Self {
            readahead_pages: 4,
            handshake_timeout: Duration::from_secs(10),
        }
    }
}

/// Live atomic metrics exposed by a running [`UffdServer`].
#[derive(Debug, Default)]
pub struct UffdMetrics {
    pub faults_served: AtomicU64,
    pub bytes_copied: AtomicU64,
    pub zero_pages_served: AtomicU64,
    pub diff_layer_hits: AtomicU64,
    pub base_layer_hits: AtomicU64,
    pub concurrent_eexist: AtomicU64,
    pub remove_events: AtomicU64,
    pub eagain_retries: AtomicU64,
    pub connected: AtomicBool,
    pub errors: AtomicU64,
}

/// Point-in-time serializable snapshot of [`UffdMetrics`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UffdMetricsSnapshot {
    pub faults_served: u64,
    pub bytes_copied: u64,
    pub zero_pages_served: u64,
    pub diff_layer_hits: u64,
    pub base_layer_hits: u64,
    pub concurrent_eexist: u64,
    pub remove_events: u64,
    #[serde(default)]
    pub eagain_retries: u64,
    pub connected: bool,
    pub errors: u64,
}

impl UffdMetrics {
    /// Capture a snapshot of all live counters.
    pub fn snapshot(&self) -> UffdMetricsSnapshot {
        UffdMetricsSnapshot {
            faults_served: self.faults_served.load(Ordering::Relaxed),
            bytes_copied: self.bytes_copied.load(Ordering::Relaxed),
            zero_pages_served: self.zero_pages_served.load(Ordering::Relaxed),
            diff_layer_hits: self.diff_layer_hits.load(Ordering::Relaxed),
            base_layer_hits: self.base_layer_hits.load(Ordering::Relaxed),
            concurrent_eexist: self.concurrent_eexist.load(Ordering::Relaxed),
            remove_events: self.remove_events.load(Ordering::Relaxed),
            eagain_retries: self.eagain_retries.load(Ordering::Relaxed),
            connected: self.connected.load(Ordering::Acquire),
            errors: self.errors.load(Ordering::Relaxed),
        }
    }
}

/// Dedicated-thread Linux `userfaultfd` demand-paging server speaking the Firecracker v1.18.0
/// Unix domain socket + `SCM_RIGHTS` protocol.
pub struct UffdServer {
    sock_path: PathBuf,
    metrics: Arc<UffdMetrics>,
    telemetry_lease: Option<UffdTelemetryLease>,
    shutdown_fd: Option<Arc<OwnedFd>>,
    shutdown_flag: Arc<AtomicBool>,
    running: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl UffdServer {
    /// Start a Firecracker UFFD demand-paging server bound to `sock_path`.
    ///
    /// If `socket_owner` is `Some((uid, gid))`, `sock_path` is `chown`ed and set to mode `0o660`
    /// so a jailed non-root Firecracker process can connect.
    pub fn start(
        sock_path: &Path,
        backing: UffdBacking,
        socket_owner: Option<(u32, u32)>,
    ) -> ApiResult<Self> {
        Self::start_with_config(
            sock_path,
            backing,
            socket_owner,
            UffdServerConfig::default(),
        )
    }

    /// Start a [`UffdServer`] with explicit [`UffdServerConfig`] options.
    pub fn start_with_config(
        sock_path: &Path,
        backing: UffdBacking,
        socket_owner: Option<(u32, u32)>,
        config: UffdServerConfig,
    ) -> ApiResult<Self> {
        // Pre-index all sparse backing layers synchronously so missing or unreadable files fail fast.
        let opened = OpenedBacking::open(&backing)?;

        let listener = bind_unix_listener_preserve_parent(sock_path).map_err(|e| {
            ApiError::internal(format!(
                "failed binding UFFD listener socket {}: {e}",
                sock_path.display()
            ))
        })?;
        listener.set_nonblocking(true).map_err(|e| {
            let _ = fs::remove_file(sock_path);
            ApiError::internal(format!("failed setting UFFD listener non-blocking: {e}"))
        })?;

        if let Some((uid, gid)) = socket_owner {
            if let Err(e) = set_socket_owner_and_mode(sock_path, uid, gid, 0o660) {
                let _ = fs::remove_file(sock_path);
                return Err(ApiError::internal(format!(
                    "failed chown/chmod UFFD socket {} to {uid}:{gid}: {e}",
                    sock_path.display()
                )));
            }
        }

        // SAFETY: `eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC)` creates an owned notification descriptor.
        let raw_efd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        if raw_efd < 0 {
            let err = io::Error::last_os_error();
            let _ = fs::remove_file(sock_path);
            return Err(ApiError::internal(format!(
                "failed creating UFFD shutdown eventfd: {err}"
            )));
        }
        // SAFETY: `raw_efd >= 0` is freshly allocated by `eventfd`.
        let shutdown_fd = Arc::new(unsafe { OwnedFd::from_raw_fd(raw_efd) });
        let shutdown_flag = Arc::new(AtomicBool::new(false));
        let running = Arc::new(AtomicBool::new(true));
        let metrics = Arc::new(UffdMetrics::default());

        let t_metrics = Arc::clone(&metrics);
        let t_shutdown_fd = Arc::clone(&shutdown_fd);
        let t_shutdown_flag = Arc::clone(&shutdown_flag);
        let t_running = Arc::clone(&running);
        let t_sock_path = sock_path.to_path_buf();

        let thread = thread::Builder::new()
            .name("stratabox-uffd".to_string())
            .spawn(move || {
                run_uffd_server_loop(
                    listener,
                    opened,
                    config,
                    t_shutdown_fd,
                    t_shutdown_flag,
                    t_metrics,
                    &t_sock_path,
                );
                t_running.store(false, Ordering::Release);
            })
            .map_err(|e| {
                let _ = fs::remove_file(sock_path);
                ApiError::internal(format!("failed spawning UFFD server thread: {e}"))
            })?;

        Ok(Self {
            sock_path: sock_path.to_path_buf(),
            metrics,
            telemetry_lease: None,
            shutdown_fd: Some(shutdown_fd),
            shutdown_flag,
            running,
            thread: Some(thread),
        })
    }

    /// Register this server with a node-wide [`UffdTelemetryAggregator`] so live counters and
    /// `active_sessions` are included while active and atomically retired on shutdown or drop.
    pub fn attach_telemetry(&mut self, aggregator: &Arc<UffdTelemetryAggregator>) {
        if self
            .telemetry_lease
            .as_ref()
            .is_some_and(|lease| lease.belongs_to(aggregator))
        {
            return;
        }
        self.telemetry_lease = Some(
            aggregator.register_session(Arc::clone(&self.metrics), Arc::clone(&self.running)),
        );
    }

    /// Path of the Unix domain socket listening for Firecracker's UFFD handshake.
    pub fn sock_path(&self) -> &Path {
        &self.sock_path
    }

    /// Shared handle to live atomic fault-handling metrics.
    pub fn metrics(&self) -> Arc<UffdMetrics> {
        Arc::clone(&self.metrics)
    }

    /// Point-in-time copy of all live metrics counters.
    pub fn metrics_snapshot(&self) -> UffdMetricsSnapshot {
        self.metrics.snapshot()
    }

    /// Returns `true` while the background fault-handling thread is alive.
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Acquire)
    }

    /// Signal and join the UFFD OS thread and remove the Unix socket file.
    ///
    /// Idempotent and invoked automatically on [`Drop`].
    pub fn shutdown(&mut self) {
        self.signal_shutdown();
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
        if let Some(mut lease) = self.telemetry_lease.take() {
            lease.retire();
        }
        self.shutdown_fd.take();
        let _ = fs::remove_file(&self.sock_path);
    }

    fn signal_shutdown(&self) {
        if !self.shutdown_flag.swap(true, Ordering::AcqRel) {
            if let Some(ref efd) = self.shutdown_fd {
                let val: u64 = 1;
                // SAFETY: `efd` is a live `eventfd` descriptor and `val` is an 8-byte `u64`.
                let _ = unsafe {
                    libc::write(
                        efd.as_raw_fd(),
                        (&val as *const u64).cast::<libc::c_void>(),
                        size_of::<u64>(),
                    )
                };
            }
        }
    }
}

impl Drop for UffdServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn set_socket_owner_and_mode(path: &Path, uid: u32, gid: u32, mode: u32) -> io::Result<()> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "socket path contains NUL"))?;
    // SAFETY: `c_path` is a valid NUL-terminated filesystem path.
    let rc = unsafe { libc::chown(c_path.as_ptr(), uid as libc::uid_t, gid as libc::gid_t) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}
