//! Core `EdgeDaemon` state and lifecycle wiring.
//!
//! `EdgeDaemon` wraps an `Arc<EdgeInner>` for cheap cloning across Axum handlers. Background
//! reaper and health-check tasks hold only a `Weak<EdgeInner>` plus a shutdown watch channel,
//! terminating automatically when all strong handles are dropped or `shutdown()` is called.

pub(crate) mod dataplane;
mod file_ops;
mod frozen_fs;
mod helpers;
mod layers;
mod lifecycle;
mod pause_resume;
pub mod reattach;
mod snapshots;
mod sweeps;
#[cfg(test)]
mod tests;

pub use reattach::RecoveryReport;

use crate::admission::{AdmissionController, AdmissionRejectionSnapshot, AdmissionSnapshot};
use crate::config::EdgeConfig;
use crate::host_probe::{DiskStatFn, HostResourceProbe, LinuxHostResourceProbe};
use crate::metrics::HttpMetricsRegistry;
use crate::router::build_edge_router;
use crate::state::SandboxRecord;
use crate::ticket::EdgeTicketPolicy;
use crate::time_machine::{
    TimeMachineGateway, TimeMachineGatewayConfig, TimeMachineMetricsSnapshot,
};
use dashmap::DashMap;
use parking_lot::{Mutex, RwLock};
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;
use stratabox_proto::{
    HostResourceMetrics, SandboxId, SandboxRuntime, SandboxState, StorageProvider, StorageStats,
};
use tokio::net::TcpListener;
use tokio::sync::{watch, Notify, OwnedSemaphorePermit, Semaphore};

/// Outcome of ensuring a sandbox is `Running` prior to a data-plane operation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AutoResumeOutcome {
    pub auto_resumed: bool,
    pub auto_resume_ms: u64,
}

pub(crate) struct EdgeInner {
    pub(crate) config: EdgeConfig,
    pub(crate) advertised_endpoint: RwLock<String>,
    pub(crate) storage: Arc<dyn StorageProvider>,
    pub(crate) runtime: Arc<dyn SandboxRuntime>,
    pub(crate) host_probe: Arc<dyn HostResourceProbe>,
    pub(crate) admission: Arc<AdmissionController>,
    pub(crate) sandboxes: DashMap<SandboxId, Arc<SandboxRecord>>,
    pub(crate) extra_cached_layers: RwLock<BTreeSet<String>>,
    /// In-memory cache of snapshot template IDs stored on this edge, kept fresh on snapshot
    /// mutations and via non-blocking throttled background refreshes so `heartbeat_snapshot()`
    /// never blocks on filesystem I/O.
    pub(crate) cached_snapshots: RwLock<BTreeSet<String>>,
    pub(crate) snapshot_cache_gen: AtomicU64,
    pub(crate) snapshot_refresh_in_flight: AtomicBool,
    pub(crate) last_snapshot_refresh_ms: AtomicU64,
    pub(crate) next_rpc_id: AtomicU64,
    pub(crate) total_auto_pause_count: AtomicU64,
    pub(crate) total_auto_resume_count: AtomicU64,
    pub(crate) total_reclaimed_bytes: AtomicU64,
    pub(crate) total_fncall_invocations: AtomicU64,
    pub(crate) total_fncall_warm_hits: AtomicU64,
    pub(crate) total_terminal_records_evicted: AtomicU64,
    pub(crate) total_recovered_sandboxes: AtomicU64,
    pub(crate) total_cleaned_orphans: AtomicU64,
    pub(crate) preserve_sandboxes_on_shutdown: AtomicBool,
    pub(crate) recovered_once: AtomicBool,
    pub(crate) completed_paused_byte_ms: Mutex<u128>,
    pub(crate) http_metrics: HttpMetricsRegistry,
    pub(crate) snapshot_io_semaphore: Arc<Semaphore>,
    pub(crate) snapshot_io_in_flight: AtomicU64,
    pub(crate) snapshot_io_peak_in_flight: AtomicU64,
    pub(crate) snapshot_io_waiting: AtomicU64,
    pub(crate) snapshot_io_acquired_total: AtomicU64,
    pub(crate) snapshot_io_timeouts_total: AtomicU64,
    pub(crate) materializing_snapshots: DashMap<String, Arc<Notify>>,
    pub(crate) ticket_policy: RwLock<EdgeTicketPolicy>,
    pub(crate) http_client: reqwest::Client,
    pub(crate) time_machine: Arc<TimeMachineGateway>,
    pub(crate) shutdown_tx: watch::Sender<bool>,
}

/// RAII guard for an acquired heavy snapshot disk-I/O semaphore permit.
pub(crate) struct SnapshotIoPermitGuard {
    pub(super) inner: Arc<EdgeInner>,
    pub(super) permit: Option<OwnedSemaphorePermit>,
}

impl Drop for SnapshotIoPermitGuard {
    fn drop(&mut self) {
        // Decrement in-flight gauge before releasing the semaphore permit so waking waiters
        // never observe a transient over-cap `snapshot_io_in_flight` reading.
        self.inner
            .snapshot_io_in_flight
            .fetch_sub(1, Ordering::AcqRel);
        let _ = self.permit.take();
    }
}

/// Node-local StrataBox `Edge` daemon backed by `StorageProvider` and `SandboxRuntime`.
#[derive(Clone)]
pub struct EdgeDaemon {
    pub(crate) inner: Arc<EdgeInner>,
}

impl EdgeDaemon {
    /// Construct a new `EdgeDaemon` with the default Linux host resource probe and automatically
    /// spawn its background TTL reaper and `Aether` health-monitor tasks if running inside a Tokio runtime.
    pub fn new(
        config: EdgeConfig,
        storage: Arc<dyn StorageProvider>,
        runtime: Arc<dyn SandboxRuntime>,
    ) -> Self {
        let probe = Arc::new(LinuxHostResourceProbe::new(config.runtime_base_dir.clone()));
        Self::with_host_probe(config, storage, runtime, probe)
    }

    /// Construct a new `EdgeDaemon` with a custom filesystem [`DiskStatFn`] (e.g. `nix::sys::statvfs`
    /// injected by `stratabox-daemon`) for disk capacity and inode watermark checks.
    pub fn with_disk_stat_fn(
        config: EdgeConfig,
        storage: Arc<dyn StorageProvider>,
        runtime: Arc<dyn SandboxRuntime>,
        disk_stat_fn: DiskStatFn,
    ) -> Self {
        let probe = Arc::new(LinuxHostResourceProbe::with_disk_stat_fn(
            config.runtime_base_dir.clone(),
            disk_stat_fn,
        ));
        Self::with_host_probe(config, storage, runtime, probe)
    }

    /// Construct a new `EdgeDaemon` with an explicitly injected [`HostResourceProbe`].
    pub fn with_host_probe(
        mut config: EdgeConfig,
        storage: Arc<dyn StorageProvider>,
        runtime: Arc<dyn SandboxRuntime>,
        host_probe: Arc<dyn HostResourceProbe>,
    ) -> Self {
        let runtime_backends = runtime.supported_backends();
        config
            .supported_backends
            .retain(|b| runtime_backends.contains(b));

        if config.hardware_tags.is_empty() {
            config.hardware_tags = runtime.hardware_tags();
        }

        let admission = AdmissionController::with_host_watermarks(
            config.edge_id.clone(),
            config.supported_backends.clone(),
            config.hardware_tags.clone(),
            config.max_sandboxes,
            config.memory_capacity_mb,
            Arc::clone(&host_probe),
            config.host_watermark_thresholds(),
        );

        let (shutdown_tx, _) = watch::channel(false);
        let advertised_endpoint = RwLock::new(config.public_endpoint.clone());
        let max_snap_io = config.max_concurrent_snapshots.max(1);
        let snapshot_io_semaphore = Arc::new(Semaphore::new(max_snap_io));
        let http_client = reqwest::Client::builder()
            .no_proxy()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(60))
            .build()
            .unwrap_or_default();
        let time_machine = TimeMachineGateway::new(TimeMachineGatewayConfig {
            bind_addr: config.l7_gateway_bind_addr,
            advertise_host: config.l7_gateway_advertise_host.clone(),
            edge_listen_port: config.listen_addr.port(),
            pypi_upstream_url: config.pypi_upstream_url.clone(),
            npm_upstream_url: config.npm_upstream_url.clone(),
            upstream_overrides: config.l7_upstream_overrides.clone(),
        });

        if config.preserve_sandboxes_on_shutdown {
            runtime.set_preserve_sandboxes_on_drop(true);
            storage.set_preserve_sandboxes_on_drop(true);
        }
        let preserve_on_shutdown = config.preserve_sandboxes_on_shutdown;

        let inner = Arc::new(EdgeInner {
            config,
            advertised_endpoint,
            storage,
            runtime,
            host_probe,
            admission,
            sandboxes: DashMap::new(),
            extra_cached_layers: RwLock::new(BTreeSet::new()),
            cached_snapshots: RwLock::new(BTreeSet::new()),
            snapshot_cache_gen: AtomicU64::new(0),
            snapshot_refresh_in_flight: AtomicBool::new(false),
            last_snapshot_refresh_ms: AtomicU64::new(0),
            next_rpc_id: AtomicU64::new(1),
            total_auto_pause_count: AtomicU64::new(0),
            total_auto_resume_count: AtomicU64::new(0),
            total_reclaimed_bytes: AtomicU64::new(0),
            total_fncall_invocations: AtomicU64::new(0),
            total_fncall_warm_hits: AtomicU64::new(0),
            total_terminal_records_evicted: AtomicU64::new(0),
            total_recovered_sandboxes: AtomicU64::new(0),
            total_cleaned_orphans: AtomicU64::new(0),
            preserve_sandboxes_on_shutdown: AtomicBool::new(preserve_on_shutdown),
            recovered_once: AtomicBool::new(false),
            completed_paused_byte_ms: Mutex::new(0),
            http_metrics: HttpMetricsRegistry::default(),
            snapshot_io_semaphore,
            snapshot_io_in_flight: AtomicU64::new(0),
            snapshot_io_peak_in_flight: AtomicU64::new(0),
            snapshot_io_waiting: AtomicU64::new(0),
            snapshot_io_acquired_total: AtomicU64::new(0),
            snapshot_io_timeouts_total: AtomicU64::new(0),
            materializing_snapshots: DashMap::new(),
            ticket_policy: RwLock::new(EdgeTicketPolicy::default()),
            http_client,
            time_machine,
            shutdown_tx,
        });

        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            Self::spawn_background_loops(&handle, &inner);
        }

        Self { inner }
    }

    fn spawn_background_loops(handle: &tokio::runtime::Handle, inner: &Arc<EdgeInner>) {
        Self::spawn_snapshot_cache_refresh(handle, inner);

        let ttl_interval = inner.config.ttl_check_interval;
        if !ttl_interval.is_zero() {
            let weak: Weak<EdgeInner> = Arc::downgrade(inner);
            let mut shutdown_rx = inner.shutdown_tx.subscribe();
            handle.spawn(async move {
                let mut ticker = tokio::time::interval(ttl_interval);
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                ticker.tick().await;
                loop {
                    tokio::select! {
                        _ = ticker.tick() => {}
                        res = shutdown_rx.changed() => {
                            if res.is_err() || *shutdown_rx.borrow() {
                                break;
                            }
                        }
                    }

                    if *shutdown_rx.borrow() {
                        break;
                    }
                    let Some(strong) = weak.upgrade() else {
                        break;
                    };
                    let daemon = EdgeDaemon { inner: strong };
                    let _ = daemon.reap_expired_once().await;
                }
            });
        }

        let health_interval = inner.config.health_check_interval;
        if !health_interval.is_zero() {
            let weak: Weak<EdgeInner> = Arc::downgrade(inner);
            let mut shutdown_rx = inner.shutdown_tx.subscribe();
            handle.spawn(async move {
                let mut ticker = tokio::time::interval(health_interval);
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                ticker.tick().await;
                loop {
                    tokio::select! {
                        _ = ticker.tick() => {}
                        res = shutdown_rx.changed() => {
                            if res.is_err() || *shutdown_rx.borrow() {
                                break;
                            }
                        }
                    }

                    if *shutdown_rx.borrow() {
                        break;
                    }
                    let Some(strong) = weak.upgrade() else {
                        break;
                    };
                    let daemon = EdgeDaemon { inner: strong };
                    let _ = daemon.check_health_once().await;
                }
            });
        }
    }

    pub fn config(&self) -> &EdgeConfig {
        &self.inner.config
    }

    pub fn edge_id(&self) -> &str {
        &self.inner.config.edge_id
    }

    pub fn storage_stats(&self) -> StorageStats {
        self.inner.storage.storage_stats()
    }

    /// Sample current real host resource telemetry from the configured [`HostResourceProbe`].
    pub fn host_resources(&self) -> HostResourceMetrics {
        self.inner.host_probe.sample()
    }

    /// Snapshot current active sandbox slot, memory, vCPU, and FnCall admission counters.
    pub fn admission_snapshot(&self) -> AdmissionSnapshot {
        self.inner.admission.snapshot()
    }

    /// Snapshot cumulative admission rejection counts grouped by reason.
    pub fn admission_rejections(&self) -> AdmissionRejectionSnapshot {
        self.inner.admission.rejection_snapshot()
    }

    /// Current total number of `SandboxRecord` entries retained in memory (live + terminal).
    pub fn sandbox_record_count(&self) -> usize {
        self.inner.sandboxes.len()
    }

    /// Number of tracked singleflight `inflight_locks` on a sandbox's `CommandLog`.
    pub fn command_log_inflight_lock_count(&self, sandbox_id: &SandboxId) -> Option<usize> {
        self.inner
            .sandboxes
            .get(sandbox_id)
            .map(|r| r.command_log.inflight_lock_count())
    }

    #[cfg(test)]
    pub(crate) fn set_record_terminal_since_ms_for_test(
        &self,
        sandbox_id: &SandboxId,
        ts_ms: Option<u64>,
    ) {
        if let Some(rec) = self.inner.sandboxes.get(sandbox_id) {
            rec.set_terminal_since_ms_for_test(ts_ms);
        }
    }

    #[cfg(test)]
    pub(crate) fn get_record_for_test(&self, sandbox_id: &SandboxId) -> Option<Arc<SandboxRecord>> {
        self.inner
            .sandboxes
            .get(sandbox_id)
            .map(|r| Arc::clone(r.value()))
    }

    pub(crate) fn record_http_request(
        &self,
        method: &str,
        route: &str,
        status: u16,
        duration: Duration,
    ) {
        self.inner
            .http_metrics
            .record(method, route, status, duration);
    }

    /// Build the canonical Axum router serving `/v1/edge/*` and `/healthz`.
    pub fn router(&self) -> axum::Router {
        build_edge_router(self.clone())
    }

    /// Bind `config.listen_addr` and serve HTTP requests until shutdown.
    pub async fn serve(self) -> anyhow::Result<()> {
        let listener = TcpListener::bind(self.inner.config.listen_addr).await?;
        self.serve_with_listener(listener).await
    }

    /// Serve HTTP requests on a pre-bound `TcpListener` until `shutdown()` is invoked.
    pub async fn serve_with_listener(self, listener: TcpListener) -> anyhow::Result<()> {
        if let Ok(bound_addr) = listener.local_addr() {
            let default_ep = EdgeConfig::default().public_endpoint;
            let curr_ep = self.inner.advertised_endpoint.read().clone();
            if self.inner.config.listen_addr.port() == 0
                && (curr_ep.is_empty() || curr_ep == default_ep || curr_ep.ends_with(":0"))
            {
                let host = if bound_addr.ip().is_unspecified() {
                    std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
                } else {
                    bound_addr.ip()
                };
                *self.inner.advertised_endpoint.write() = format!(
                    "http://{}",
                    std::net::SocketAddr::new(host, bound_addr.port())
                );
            }
        }

        if self.inner.config.recover_on_startup
            && !self.inner.recovered_once.swap(true, Ordering::AcqRel)
        {
            if let Err(err) = self.recover_sandboxes().await {
                tracing::warn!(
                    edge_id = %self.inner.config.edge_id,
                    error = %err,
                    "startup sandbox recovery encountered an error"
                );
            }
        }

        let app = self.router();
        let mut shutdown_rx = self.inner.shutdown_tx.subscribe();
        axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                while !*shutdown_rx.borrow() {
                    if shutdown_rx.changed().await.is_err() {
                        break;
                    }
                }
            })
            .await?;
        Ok(())
    }

    /// Signal background tasks and any running HTTP server to shut down cleanly.
    pub fn shutdown(&self) {
        let _ = self.inner.shutdown_tx.send_replace(true);
        self.inner.time_machine.shutdown();
    }

    /// Snapshot L7 Time-Machine gateway filtering & blocked-repo counters on this edge node.
    pub fn l7_metrics_snapshot(&self) -> TimeMachineMetricsSnapshot {
        self.inner.time_machine.metrics_snapshot()
    }

    /// Current number of active L7 Time-Machine per-sandbox capability tokens on this edge node.
    pub fn l7_active_session_count(&self) -> usize {
        self.inner.time_machine.active_session_count()
    }

    /// Synchronously stop all active sandboxes on this `EdgeDaemon`, tear down their backend
    /// processes/VMs/FnCall slots, and unmount their per-sandbox rootfses without requiring `.await`
    /// (unless `preserve_sandboxes_on_shutdown` / `shutdown_for_hot_upgrade()` is active).
    pub fn shutdown_blocking_cleanup(&self) {
        if self.is_preserving_sandboxes() {
            self.shutdown_for_hot_upgrade();
            self.inner.runtime.shutdown_blocking_cleanup();
            return;
        }

        self.shutdown();

        let records: Vec<Arc<SandboxRecord>> = self
            .inner
            .sandboxes
            .iter()
            .map(|e| Arc::clone(e.value()))
            .collect();

        for record in &records {
            record.clear_idle_streams();
        }

        self.inner.runtime.shutdown_blocking_cleanup();

        for record in records {
            if record.state() != SandboxState::Stopped {
                self.close_pause_interval(&record);
                record.set_state(SandboxState::Stopping);
                if let Some(rootfs) = record.take_rootfs() {
                    let _ = self
                        .inner
                        .storage
                        .cleanup_rootfs_blocking(&record.sandbox_id, &rootfs);
                }
                record.remove_persisted_state_blocking();
                let _ = std::fs::remove_dir_all(&record.host_runtime_dir);
                self.release_admission_once(&record);
                record.set_state(SandboxState::Stopped);
            }
        }
        self.inner.sandboxes.clear();
        self.inner.storage.shutdown_blocking_cleanup();
    }
}
