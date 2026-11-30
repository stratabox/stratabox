//! Pause, explicit resume, and transparent singleflight auto-resume gate.

use super::{AutoResumeOutcome, EdgeDaemon};
use crate::state::{
    ActiveOpGuard, FastAcquireOutcome, FastLiveAcquireOutcome, PausingGuard, SandboxRecord,
};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Instant;
use stratabox_proto::{
    now_epoch_ms, ApiError, ApiResult, BackendKind, ErrorCode, PauseResponse, ResumeResponse,
    SandboxState,
};

impl EdgeDaemon {
    pub(super) fn record_pause_entered_from_pausing(
        &self,
        record: &SandboxRecord,
        pausing_guard: PausingGuard,
        reclaimed_bytes: u64,
        is_auto: bool,
    ) {
        record.begin_pause_interval(reclaimed_bytes, now_epoch_ms(), is_auto);
        if is_auto {
            self.inner
                .total_auto_pause_count
                .fetch_add(1, Ordering::Relaxed);
        }
        self.inner
            .total_reclaimed_bytes
            .fetch_add(reclaimed_bytes, Ordering::Relaxed);
        if matches!(record.backend, BackendKind::MicroVm | BackendKind::FullVm) {
            record.set_pid(None);
        }
        record.finish_pause_locked(pausing_guard);
        record.touch_active();
        let _ = record.persist_state_blocking();
    }

    pub(super) fn close_pause_interval(&self, record: &SandboxRecord) {
        let (_elapsed, byte_ms) = record.finish_pause_interval(now_epoch_ms());
        if byte_ms > 0 {
            let mut guard = self.inner.completed_paused_byte_ms.lock();
            *guard = guard.saturating_add(byte_ms);
        }
    }

    pub(super) fn reject_non_live_state(
        &self,
        record: &SandboxRecord,
        state: SandboxState,
    ) -> ApiError {
        match state {
            SandboxState::Failed => self.failed_err(&record.sandbox_id),
            SandboxState::Stopping | SandboxState::Stopped => self.stopped_err(&record.sandbox_id),
            SandboxState::Creating => ApiError::invalid_argument(format!(
                "sandbox '{}' is still creating",
                record.sandbox_id
            ))
            .with_edge_id(&self.inner.config.edge_id),
            SandboxState::Running | SandboxState::Paused => ApiError::internal(format!(
                "unexpected live state '{state:?}' for sandbox '{}'",
                record.sandbox_id
            ))
            .with_edge_id(&self.inner.config.edge_id),
        }
    }

    pub async fn pause_sandbox(&self, raw_id: &str) -> ApiResult<PauseResponse> {
        let record = self.lookup_record(raw_id)?;
        let _guard = record.lifecycle_lock.lock().await;
        match record.state() {
            SandboxState::Running => {
                // Raise the `pausing` barrier before draining in-flight ops so new requests
                // queue cleanly on `lifecycle_lock` while existing RPCs finish safely.
                // `_guard` is declared before `pausing_guard`, so cancellation/error drops
                // `pausing_guard` (clearing `pausing = false`) before releasing `lifecycle_lock`.
                let pausing_guard = record.begin_pausing_locked();
                record.wait_ops_drained().await;
                record.clear_idle_streams();
                let _io_permit = self.acquire_snapshot_io_permit("pause_sandbox").await?;
                match self.inner.runtime.pause(&record.sandbox_id).await {
                    Ok(metrics) => {
                        self.record_pause_entered_from_pausing(
                            &record,
                            pausing_guard,
                            metrics.cgroup_reclaimed_bytes,
                            false,
                        );
                        Ok(PauseResponse {
                            sandbox_id: record.sandbox_id.clone(),
                            state: SandboxState::Paused,
                            reclaimed_bytes: metrics.reclaimed_bytes,
                            cgroup_reclaimed_bytes: metrics.cgroup_reclaimed_bytes,
                            advised_vma_bytes: metrics.advised_vma_bytes,
                        })
                    }
                    Err(err) => {
                        if err.code == ErrorCode::SandboxFailed {
                            self.mark_failed_locked(&record, &err.message).await;
                            pausing_guard.disarm();
                        }
                        Err(self.tag_err(err))
                    }
                }
            }
            SandboxState::Paused => {
                record.touch_active();
                Ok(PauseResponse {
                    sandbox_id: record.sandbox_id.clone(),
                    state: SandboxState::Paused,
                    reclaimed_bytes: 0,
                    cgroup_reclaimed_bytes: 0,
                    advised_vma_bytes: 0,
                })
            }
            other => Err(self.reject_non_live_state(&record, other)),
        }
    }

    pub async fn resume_sandbox(&self, raw_id: &str) -> ApiResult<ResumeResponse> {
        let record = self.lookup_record(raw_id)?;
        let _guard = record.lifecycle_lock.lock().await;
        match record.state() {
            SandboxState::Paused => {
                record.clear_idle_streams();
                match self.inner.runtime.resume(&record.sandbox_id).await {
                    Ok(metrics) => {
                        if let Some(new_pid) =
                            self.inner.runtime.sandbox_pid(&record.sandbox_id).await
                        {
                            record.set_pid(Some(new_pid));
                        }
                        self.close_pause_interval(&record);
                        record.resume_count.fetch_add(1, Ordering::Relaxed);
                        record.set_state(SandboxState::Running);
                        record.touch_active();
                        let rec_for_persist = Arc::clone(&record);
                        let _ = tokio::task::spawn_blocking(move || {
                            rec_for_persist.persist_state_blocking()
                        })
                        .await;
                        Ok(ResumeResponse {
                            sandbox_id: record.sandbox_id.clone(),
                            state: SandboxState::Running,
                            auto_resumed: false,
                            duration_ms: metrics.duration_ms,
                        })
                    }
                    Err(err) => {
                        if err.code == ErrorCode::SandboxFailed {
                            self.mark_failed_locked(&record, &err.message).await;
                        }
                        Err(self.tag_err(err))
                    }
                }
            }
            SandboxState::Running => {
                record.touch_active();
                Ok(ResumeResponse {
                    sandbox_id: record.sandbox_id.clone(),
                    state: SandboxState::Running,
                    auto_resumed: false,
                    duration_ms: 0,
                })
            }
            other => Err(self.reject_non_live_state(&record, other)),
        }
    }

    /// Acquire an active-op guard for a running sandbox, transparently auto-resuming if paused:
    /// - Fast path: under `runtime_state`, if `state == Running && !pausing`, increments
    ///   `in_flight_ops` and returns `(ActiveOpGuard, default)` without locking `lifecycle_lock`.
    /// - Slow path (`Paused` or `pausing == true`): serializes under `lifecycle_lock` before
    ///   incrementing `in_flight_ops` so any in-progress `pause()` completes cleanly and concurrent
    ///   callers invoke `runtime.resume()` at most once.
    pub(super) async fn acquire_running_op(
        &self,
        record: &Arc<SandboxRecord>,
    ) -> ApiResult<(ActiveOpGuard, AutoResumeOutcome)> {
        match record.try_acquire_running_fast() {
            FastAcquireOutcome::Acquired(guard) => {
                return Ok((guard, AutoResumeOutcome::default()))
            }
            FastAcquireOutcome::Rejected(state) => {
                return Err(self.reject_non_live_state(record, state));
            }
            FastAcquireOutcome::NeedSlowPath => {}
        }

        let _guard = record.lifecycle_lock.lock().await;
        match record.state() {
            SandboxState::Running => {
                let active = record.acquire_active_op_locked();
                Ok((active, AutoResumeOutcome::default()))
            }
            SandboxState::Paused => {
                record.clear_idle_streams();
                let started = Instant::now();
                match self.inner.runtime.resume(&record.sandbox_id).await {
                    Ok(metrics) => {
                        if let Some(new_pid) =
                            self.inner.runtime.sandbox_pid(&record.sandbox_id).await
                        {
                            record.set_pid(Some(new_pid));
                        }
                        let elapsed_ms = started.elapsed().as_millis() as u64;
                        let auto_resume_ms = metrics.duration_ms.max(elapsed_ms);
                        self.close_pause_interval(record);
                        record.resume_count.fetch_add(1, Ordering::Relaxed);
                        record.auto_resume_count.fetch_add(1, Ordering::Relaxed);
                        self.inner
                            .total_auto_resume_count
                            .fetch_add(1, Ordering::Relaxed);
                        let active = record.finish_resume_and_acquire_op_locked();
                        let _ = record.persist_state_blocking();
                        Ok((
                            active,
                            AutoResumeOutcome {
                                auto_resumed: true,
                                auto_resume_ms,
                            },
                        ))
                    }
                    Err(err) => {
                        if err.code == ErrorCode::SandboxFailed {
                            self.mark_failed_locked(record, &err.message).await;
                        }
                        Err(self.tag_err(err))
                    }
                }
            }
            other => Err(self.reject_non_live_state(record, other)),
        }
    }

    /// Atomic acquisition for operations permitted in either `Running` or `Paused` (`diff_files`,
    /// `pack_diff`, `update_network_rules`). Waits for any in-progress `pausing` transition under
    /// `lifecycle_lock` before incrementing `in_flight_ops`, preventing both vsock races and AB-BA deadlocks.
    pub(super) async fn acquire_running_or_paused_op(
        &self,
        record: &Arc<SandboxRecord>,
    ) -> ApiResult<(ActiveOpGuard, SandboxState)> {
        match record.try_acquire_live_fast() {
            FastLiveAcquireOutcome::Acquired(guard, st) => return Ok((guard, st)),
            FastLiveAcquireOutcome::Rejected(state) => {
                return Err(self.reject_non_live_state(record, state));
            }
            FastLiveAcquireOutcome::NeedSlowPath => {}
        }

        let _guard = record.lifecycle_lock.lock().await;
        let state = record.state();
        match state {
            SandboxState::Running | SandboxState::Paused => {
                let active = record.acquire_active_op_locked();
                Ok((active, state))
            }
            other => Err(self.reject_non_live_state(record, other)),
        }
    }
}
