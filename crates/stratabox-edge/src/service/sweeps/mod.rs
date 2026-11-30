//! Background control-channel health monitor, TTL/idle auto-pause reaper, and terminal record
//! eviction.

mod rpc_health;

use super::EdgeDaemon;
use crate::state::SandboxRecord;
use futures::stream::{self, StreamExt};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use stratabox_proto::{now_epoch_ms, BackendKind, ErrorCode, SandboxId, SandboxState};

const MAX_SWEEP_CONCURRENCY: usize = 16;

impl EdgeDaemon {
    /// Sweep all `Running` sandboxes once with bounded concurrency, transitioning any crashed or
    /// disconnected sandbox to `SandboxState::Failed` (without updating `last_active_at_ms`).
    pub async fn check_health_once(&self) -> usize {
        let candidates: Vec<Arc<SandboxRecord>> = self
            .inner
            .sandboxes
            .iter()
            .filter_map(|e| {
                let r = e.value();
                let snap = r.runtime_state_snapshot();
                (snap.state == SandboxState::Running && !snap.pausing && snap.in_flight_ops == 0)
                    .then(|| Arc::clone(r))
            })
            .collect();

        let outcomes = stream::iter(candidates)
            .map(|record| async move { self.check_single_sandbox_health(record).await })
            .buffer_unordered(MAX_SWEEP_CONCURRENCY)
            .collect::<Vec<bool>>()
            .await;

        outcomes.into_iter().filter(|&failed| failed).count()
    }

    async fn check_single_sandbox_health(&self, record: Arc<SandboxRecord>) -> bool {
        let expected_gen = {
            let Ok(_try_guard) = record.lifecycle_lock.try_lock() else {
                return false;
            };
            let snap = record.runtime_state_snapshot();
            if snap.state != SandboxState::Running || snap.pausing || snap.in_flight_ops > 0 {
                return false;
            }
            snap.lifecycle_gen
        };

        let alive = self
            .inner
            .runtime
            .is_alive(&record.sandbox_id)
            .await
            .unwrap_or(false);
        if !alive {
            return self
                .transition_running_to_failed(
                    &record,
                    expected_gen,
                    "sandbox runtime reported not alive",
                )
                .await;
        }

        if record.backend == BackendKind::FnCall {
            return false;
        }

        {
            let Ok(_try_guard) = record.lifecycle_lock.try_lock() else {
                return false;
            };
            let snap = record.runtime_state_snapshot();
            if snap.state != SandboxState::Running
                || snap.pausing
                || snap.in_flight_ops > 0
                || snap.lifecycle_gen != expected_gen
            {
                return false;
            }
        }

        self.ping_aether_for_health(&record, expected_gen).await
    }

    /// Sweep all live sandboxes once with bounded concurrency for TTL expiration and idle auto-pause.
    pub async fn reap_expired_once(&self) -> usize {
        let now = now_epoch_ms();
        let mut expired = Vec::new();
        let mut auto_pause_candidates = Vec::new();

        for entry in self.inner.sandboxes.iter() {
            let rec = entry.value();
            let snap = rec.runtime_state_snapshot();
            if !matches!(snap.state, SandboxState::Running | SandboxState::Paused) {
                continue;
            }

            let hard_expired = rec.ttl_max_lifetime > 0
                && now.saturating_sub(rec.created_at_ms)
                    >= rec.ttl_max_lifetime.saturating_mul(1000);

            let idle_expired = snap.state == SandboxState::Running
                && !snap.pausing
                && rec.ttl_running_stop > 0
                && snap.in_flight_ops == 0
                && rec.active_stream_count() == 0
                && now.saturating_sub(rec.last_active_ms())
                    >= rec.ttl_running_stop.saturating_mul(1000);

            if hard_expired || idle_expired {
                expired.push((Arc::clone(rec), hard_expired));
            } else if snap.state == SandboxState::Running && !snap.pausing {
                if let Some(idle_pause_ms) = rec.idle_auto_pause_ms {
                    if idle_pause_ms > 0
                        && snap.in_flight_ops == 0
                        && rec.active_stream_count() == 0
                        && now.saturating_sub(rec.last_active_ms()) >= idle_pause_ms
                    {
                        auto_pause_candidates.push((Arc::clone(rec), idle_pause_ms));
                    }
                }
            }
        }

        let stop_outcomes = stream::iter(expired)
            .map(|(record, hard_expired)| async move {
                let now_check = now_epoch_ms();
                let snap = record.runtime_state_snapshot();
                if !matches!(snap.state, SandboxState::Running | SandboxState::Paused) {
                    return false;
                }
                if !hard_expired {
                    let still_idle = snap.state == SandboxState::Running
                        && !snap.pausing
                        && record.ttl_running_stop > 0
                        && snap.in_flight_ops == 0
                        && record.active_stream_count() == 0
                        && now_check.saturating_sub(record.last_active_ms())
                            >= record.ttl_running_stop.saturating_mul(1000);
                    if !still_idle {
                        return false;
                    }
                }
                self.stop_record(&record).await.is_ok()
            })
            .buffer_unordered(MAX_SWEEP_CONCURRENCY)
            .collect::<Vec<bool>>()
            .await;

        let stopped = stop_outcomes.into_iter().filter(|&ok| ok).count();

        stream::iter(auto_pause_candidates)
            .for_each_concurrent(
                MAX_SWEEP_CONCURRENCY,
                |(record, idle_pause_ms)| async move {
                    let _ = self.auto_pause_if_idle(&record, idle_pause_ms).await;
                },
            )
            .await;

        let _ = self.evict_terminal_records_once();

        stopped
    }

    /// Evict expired or over-cap terminal (`Stopped`/`Failed`) `SandboxRecord`s from `sandboxes`.
    pub fn evict_terminal_records_once(&self) -> usize {
        self.evict_terminal_records_at(now_epoch_ms())
    }

    /// Deterministic timestamp-parameterized variant of [`Self::evict_terminal_records_once`].
    pub fn evict_terminal_records_at(&self, now_ms: u64) -> usize {
        let retention_ms = self
            .inner
            .config
            .terminal_record_retention_secs
            .saturating_mul(1000);
        let max_terminal = self.inner.config.max_terminal_records;

        let mut expired: Vec<(SandboxId, Arc<SandboxRecord>)> = Vec::new();
        let mut surviving_terminal: Vec<(SandboxId, Arc<SandboxRecord>, u64)> = Vec::new();

        for entry in self.inner.sandboxes.iter() {
            let rec = entry.value();
            rec.command_log.prune_unreferenced_locks();

            let snap = rec.runtime_state_snapshot();
            if !snap.state.is_terminal() || snap.pausing || snap.in_flight_ops > 0 {
                continue;
            }

            let terminal_since = rec
                .terminal_since_ms()
                .unwrap_or_else(|| rec.last_active_ms());

            if retention_ms == 0 || now_ms.saturating_sub(terminal_since) >= retention_ms {
                expired.push((entry.key().clone(), Arc::clone(rec)));
            } else {
                surviving_terminal.push((entry.key().clone(), Arc::clone(rec), terminal_since));
            }
        }

        let mut to_evict = expired;
        if surviving_terminal.len() > max_terminal {
            surviving_terminal
                .sort_by(|a, b| a.2.cmp(&b.2).then_with(|| a.0.as_str().cmp(b.0.as_str())));
            let overflow = surviving_terminal.len() - max_terminal;
            for (sid, rec, _) in surviving_terminal.into_iter().take(overflow) {
                to_evict.push((sid, rec));
            }
        }

        let mut evicted = 0usize;
        for (sid, rec) in to_evict {
            let Ok(_guard) = rec.lifecycle_lock.try_lock() else {
                continue;
            };
            let snap = rec.runtime_state_snapshot();
            if !snap.state.is_terminal() || snap.pausing || snap.in_flight_ops > 0 {
                continue;
            }
            let removed = self.inner.sandboxes.remove_if(&sid, |_, current| {
                let s = current.runtime_state_snapshot();
                Arc::ptr_eq(current, &rec)
                    && s.state.is_terminal()
                    && !s.pausing
                    && s.in_flight_ops == 0
            });
            if removed.is_some() {
                rec.clear_idle_streams();
                rec.command_log.clear();
                rec.remove_persisted_state_blocking();
                evicted += 1;
            }
        }

        if evicted > 0 {
            self.inner
                .total_terminal_records_evicted
                .fetch_add(evicted as u64, Ordering::Relaxed);
            tracing::debug!(
                edge_id = %self.inner.config.edge_id,
                evicted,
                remaining_records = self.inner.sandboxes.len(),
                "evicted terminal sandbox records"
            );
        }

        evicted
    }

    async fn auto_pause_if_idle(&self, record: &Arc<SandboxRecord>, idle_pause_ms: u64) -> bool {
        let Ok(_guard) = record.lifecycle_lock.try_lock() else {
            return false;
        };
        let Some(pausing_guard) = record.try_begin_auto_pause_locked(idle_pause_ms) else {
            return false;
        };

        record.clear_idle_streams();
        match self.inner.runtime.pause(&record.sandbox_id).await {
            Ok(metrics) => {
                self.record_pause_entered_from_pausing(
                    record,
                    pausing_guard,
                    metrics.cgroup_reclaimed_bytes,
                    true,
                );
                tracing::debug!(
                    sandbox_id = %record.sandbox_id,
                    idle_auto_pause_ms = idle_pause_ms,
                    cgroup_reclaimed_bytes = metrics.cgroup_reclaimed_bytes,
                    "auto-paused idle sandbox"
                );
                true
            }
            Err(err) => {
                if err.code == ErrorCode::SandboxFailed {
                    self.mark_failed_locked(record, &err.message).await;
                    pausing_guard.disarm();
                }
                false
            }
        }
    }
}
