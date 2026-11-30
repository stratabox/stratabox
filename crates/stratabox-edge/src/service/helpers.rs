//! Shared `EdgeDaemon` snapshot I/O semaphore, snapshot template cache refresh, initial Aether
//! ping verification, and record/error lookup helpers.

use super::{EdgeDaemon, EdgeInner, SnapshotIoPermitGuard};
use crate::command_log::CommandLogEntry;
use crate::state::SandboxRecord;
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;
use stratabox_proto::{
    now_epoch_ms, read_rpc_response, write_rpc_request, AetherEndpoint, AetherRpcRequest,
    AetherRpcResponse, ApiError, ApiResult, SandboxId, SnapshotInfo,
};

impl EdgeDaemon {
    /// Inspect ordered command-log entries recorded for `sandbox_id`.
    pub fn command_log(&self, sandbox_id: &SandboxId) -> Option<Vec<CommandLogEntry>> {
        self.inner
            .sandboxes
            .get(sandbox_id)
            .map(|r| r.command_log.entries_snapshot())
    }

    /// Number of times `runtime.resume` was triggered automatically by an incoming op.
    pub fn auto_resume_count(&self, sandbox_id: &SandboxId) -> Option<u64> {
        self.inner
            .sandboxes
            .get(sandbox_id)
            .map(|r| r.auto_resume_count.load(Ordering::Acquire))
    }

    /// Total number of times `runtime.resume` was invoked (explicit + transparent auto-resume).
    pub fn resume_count(&self, sandbox_id: &SandboxId) -> Option<u64> {
        self.inner
            .sandboxes
            .get(sandbox_id)
            .map(|r| r.resume_count.load(Ordering::Acquire))
    }

    /// Current number of active heavy snapshot I/O permits held on this edge.
    pub fn snapshot_io_in_flight(&self) -> u64 {
        self.inner.snapshot_io_in_flight.load(Ordering::Acquire)
    }

    /// High-water mark of concurrent heavy snapshot I/O permits observed since startup.
    pub fn snapshot_io_peak_in_flight(&self) -> u64 {
        self.inner
            .snapshot_io_peak_in_flight
            .load(Ordering::Acquire)
    }

    /// Cumulative heavy snapshot I/O permits acquired on this edge.
    pub fn snapshot_io_acquired_total(&self) -> u64 {
        self.inner
            .snapshot_io_acquired_total
            .load(Ordering::Acquire)
    }

    /// Wait until any in-flight background cold-snapshot materialization for `snapshot_id` completes.
    pub async fn wait_snapshot_materialized(&self, snapshot_id: &str) {
        loop {
            let Some(notify) = self
                .inner
                .materializing_snapshots
                .get(snapshot_id)
                .map(|n| Arc::clone(n.value()))
            else {
                return;
            };
            let notified = notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if !self.inner.materializing_snapshots.contains_key(snapshot_id) {
                return;
            }
            notified.await;
        }
    }

    /// Acquire a bounded heavy-I/O semaphore permit (`max_concurrent_snapshots`) with clean
    /// timeout, shutdown cancellation, and Prometheus gauge/counter tracking.
    pub(crate) async fn acquire_snapshot_io_permit(
        &self,
        op: &'static str,
    ) -> ApiResult<SnapshotIoPermitGuard> {
        struct WaitingGuard<'a>(&'a AtomicU64);
        impl Drop for WaitingGuard<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::AcqRel);
            }
        }

        self.inner
            .snapshot_io_waiting
            .fetch_add(1, Ordering::AcqRel);
        let wait_guard = WaitingGuard(&self.inner.snapshot_io_waiting);

        let timeout_dur = Duration::from_millis(self.inner.config.snapshot_io_timeout_ms.max(1));
        let sem = Arc::clone(&self.inner.snapshot_io_semaphore);
        let mut shutdown_rx = self.inner.shutdown_tx.subscribe();

        let acquired = tokio::select! {
            res = tokio::time::timeout(timeout_dur, sem.acquire_owned()) => res,
            _ = shutdown_rx.changed() => {
                return Err(ApiError::resource_exhausted(format!(
                    "edge '{}' shutting down while waiting for snapshot I/O permit ({op})",
                    self.inner.config.edge_id
                ))
                .with_edge_id(&self.inner.config.edge_id));
            }
        };
        drop(wait_guard);

        let permit = match acquired {
            Ok(Ok(p)) => p,
            Ok(Err(_)) => {
                return Err(ApiError::resource_exhausted(format!(
                    "snapshot I/O semaphore closed on edge '{}'",
                    self.inner.config.edge_id
                ))
                .with_edge_id(&self.inner.config.edge_id));
            }
            Err(_) => {
                self.inner
                    .snapshot_io_timeouts_total
                    .fetch_add(1, Ordering::Relaxed);
                return Err(ApiError::timeout(format!(
                    "timed out after {} ms waiting for snapshot heavy-I/O semaphore permit ({op}, max={})",
                    timeout_dur.as_millis(),
                    self.inner.config.max_concurrent_snapshots.max(1)
                ))
                .with_edge_id(&self.inner.config.edge_id));
            }
        };

        let cur = self
            .inner
            .snapshot_io_in_flight
            .fetch_add(1, Ordering::AcqRel)
            + 1;
        self.inner
            .snapshot_io_peak_in_flight
            .fetch_max(cur, Ordering::AcqRel);
        self.inner
            .snapshot_io_acquired_total
            .fetch_add(1, Ordering::Relaxed);

        Ok(SnapshotIoPermitGuard {
            inner: Arc::clone(&self.inner),
            permit: Some(permit),
        })
    }

    pub(super) async fn verify_initial_aether_ping(
        &self,
        sandbox_id: &SandboxId,
        endpoint: &AetherEndpoint,
        record: &Arc<SandboxRecord>,
    ) -> ApiResult<()> {
        let mut stream = self
            .inner
            .runtime
            .connect_aether(sandbox_id, endpoint)
            .await?;
        let req_id = self.next_request_id();
        write_rpc_request(&mut stream, req_id, AetherRpcRequest::Ping)
            .await
            .map_err(|e| {
                ApiError::sandbox_failed(format!(
                    "initial aether ping write failed for {sandbox_id}: {e}"
                ))
            })?;
        let frame = read_rpc_response(&mut stream)
            .await
            .map_err(|e| {
                ApiError::sandbox_failed(format!(
                    "initial aether ping read failed for {sandbox_id}: {e}"
                ))
            })?
            .ok_or_else(|| {
                ApiError::sandbox_failed(format!(
                    "aether control channel closed immediately during initial ping for {sandbox_id}"
                ))
            })?;

        if frame.request_id != req_id {
            return Err(ApiError::internal(format!(
                "mismatched aether ping request_id (expected {req_id}, got {})",
                frame.request_id
            )));
        }

        match frame.response {
            AetherRpcResponse::Pong { .. } => {
                record.push_idle_stream(stream);
                Ok(())
            }
            AetherRpcResponse::Error(err) => Err(err),
            other => Err(ApiError::sandbox_failed(format!(
                "unexpected initial ping response from aether: {other:?}"
            ))),
        }
    }

    pub(super) fn release_admission_once(&self, record: &Arc<SandboxRecord>) {
        if !record.admission_released.swap(true, Ordering::AcqRel) {
            self.inner
                .admission
                .release_sandbox(record.memory_limit_mb, record.reserved_vcpus);
        }
    }

    pub(super) fn lookup_record(&self, raw_id: &str) -> ApiResult<Arc<SandboxRecord>> {
        let Ok(parsed) = SandboxId::parse(raw_id) else {
            return Err(ApiError::not_found(format!(
                "sandbox '{raw_id}' not found on edge '{}'",
                self.inner.config.edge_id
            ))
            .with_edge_id(&self.inner.config.edge_id));
        };
        self.inner
            .sandboxes
            .get(&parsed)
            .map(|r| Arc::clone(r.value()))
            .ok_or_else(|| {
                ApiError::not_found(format!(
                    "sandbox '{parsed}' not found on edge '{}'",
                    self.inner.config.edge_id
                ))
                .with_edge_id(&self.inner.config.edge_id)
            })
    }

    pub(super) fn next_request_id(&self) -> u64 {
        self.inner.next_rpc_id.fetch_add(1, Ordering::Relaxed)
    }

    pub(super) fn tag_err(&self, mut err: ApiError) -> ApiError {
        if err.edge_id.is_none() {
            err.edge_id = Some(self.inner.config.edge_id.clone());
        }
        err
    }

    pub(super) fn failed_err(&self, sandbox_id: &SandboxId) -> ApiError {
        ApiError::sandbox_failed(format!("sandbox '{sandbox_id}' is in FAILED state"))
            .with_edge_id(&self.inner.config.edge_id)
    }

    pub(super) fn failed_err_with_detail(&self, sandbox_id: &SandboxId, detail: &str) -> ApiError {
        ApiError::sandbox_failed(format!("sandbox '{sandbox_id}' failed: {detail}"))
            .with_edge_id(&self.inner.config.edge_id)
    }

    pub(super) fn stopped_err(&self, sandbox_id: &SandboxId) -> ApiError {
        ApiError::not_found(format!("sandbox '{sandbox_id}' is already stopped"))
            .with_edge_id(&self.inner.config.edge_id)
    }

    pub(crate) fn record_cached_snapshot(&self, snapshot_id: &str) {
        let mut cache = self.inner.cached_snapshots.write();
        cache.insert(snapshot_id.to_string());
        self.inner.snapshot_cache_gen.fetch_add(1, Ordering::AcqRel);
    }

    pub(crate) fn remove_cached_snapshot(&self, snapshot_id: &str) {
        let mut cache = self.inner.cached_snapshots.write();
        if cache.remove(snapshot_id) {
            self.inner.snapshot_cache_gen.fetch_add(1, Ordering::AcqRel);
        }
    }

    pub(crate) fn replace_cached_snapshots_if_unchanged(
        &self,
        gen_before: u64,
        snapshots: &[SnapshotInfo],
    ) {
        let ids: BTreeSet<String> = snapshots.iter().map(|s| s.snapshot_id.clone()).collect();
        let mut cache = self.inner.cached_snapshots.write();
        if self.inner.snapshot_cache_gen.load(Ordering::Acquire) == gen_before {
            *cache = ids;
            self.inner
                .last_snapshot_refresh_ms
                .store(now_epoch_ms(), Ordering::Release);
        }
    }

    /// Asynchronously rescan snapshot templates from the backing runtime and refresh the
    /// in-memory `cached_snapshots` cache used by `heartbeat_snapshot()`.
    pub async fn refresh_cached_snapshots(&self) {
        let gen_before = self.inner.snapshot_cache_gen.load(Ordering::Acquire);
        match self.inner.runtime.list_snapshots().await {
            Ok(snapshots) => {
                self.replace_cached_snapshots_if_unchanged(gen_before, &snapshots);
            }
            Err(_) => {
                self.inner
                    .last_snapshot_refresh_ms
                    .store(now_epoch_ms(), Ordering::Release);
            }
        }
    }

    pub(crate) fn maybe_spawn_snapshot_cache_refresh(&self, now_ms: u64) {
        const SNAPSHOT_CACHE_REFRESH_INTERVAL_MS: u64 = 2_000;

        if *self.inner.shutdown_tx.borrow() {
            return;
        }
        let last_ms = self.inner.last_snapshot_refresh_ms.load(Ordering::Acquire);
        if last_ms != 0 && now_ms.saturating_sub(last_ms) < SNAPSHOT_CACHE_REFRESH_INTERVAL_MS {
            return;
        }
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            Self::spawn_snapshot_cache_refresh(&handle, &self.inner);
        }
    }

    pub(super) fn spawn_snapshot_cache_refresh(
        handle: &tokio::runtime::Handle,
        inner: &Arc<EdgeInner>,
    ) {
        if *inner.shutdown_tx.borrow() {
            return;
        }
        if inner
            .snapshot_refresh_in_flight
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }

        struct SnapshotRefreshGuard(Weak<EdgeInner>);
        impl Drop for SnapshotRefreshGuard {
            fn drop(&mut self) {
                if let Some(strong) = self.0.upgrade() {
                    strong
                        .snapshot_refresh_in_flight
                        .store(false, Ordering::Release);
                }
            }
        }

        let weak = Arc::downgrade(inner);
        let guard = SnapshotRefreshGuard(weak.clone());
        handle.spawn(async move {
            let _guard = guard;
            let Some(strong) = weak.upgrade() else {
                return;
            };
            if *strong.shutdown_tx.borrow() {
                return;
            }
            let daemon = EdgeDaemon { inner: strong };
            daemon.refresh_cached_snapshots().await;
        });
    }
}
