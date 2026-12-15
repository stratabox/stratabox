//! Node-level monotonic aggregation of live and retired [`super::UffdServer`] counters.

use super::{UffdMetrics, UffdMetricsSnapshot};
use parking_lot::Mutex;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use stratabox_proto::UffdTelemetry;

struct LiveSessionEntry {
    metrics: Arc<UffdMetrics>,
    running: Arc<AtomicBool>,
}

#[derive(Default)]
struct AggregatorState {
    retired: UffdTelemetry,
    live_sessions: BTreeMap<u64, LiveSessionEntry>,
}

/// Thread-safe node-wide collector aggregating live [`super::UffdServer`] sessions with
/// cumulative counters from retired VM restore generations.
///
/// Live page-fault workers update only their per-session atomic [`UffdMetrics`]. When a
/// [`super::UffdServer`] shuts down or drops, its [`UffdTelemetryLease`] atomically removes
/// the session from `live_sessions` and folds its final snapshot into `retired` under one lock
/// acquisition so cumulative `*_total` counters never dip or double-count.
pub struct UffdTelemetryAggregator {
    next_session_id: AtomicU64,
    state: Mutex<AggregatorState>,
}

impl std::fmt::Debug for UffdTelemetryAggregator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let snap = self.snapshot();
        f.debug_struct("UffdTelemetryAggregator")
            .field("snapshot", &snap)
            .finish()
    }
}

impl Default for UffdTelemetryAggregator {
    fn default() -> Self {
        Self::new()
    }
}

impl UffdTelemetryAggregator {
    /// Construct an empty node-level UFFD telemetry aggregator.
    pub fn new() -> Self {
        Self {
            next_session_id: AtomicU64::new(1),
            state: Mutex::new(AggregatorState::default()),
        }
    }

    /// Register a live [`super::UffdServer`]'s atomic counters and running flag, returning an
    /// RAII lease that folds the final counters into retired totals on shutdown or drop.
    pub(crate) fn register_session(
        self: &Arc<Self>,
        metrics: Arc<UffdMetrics>,
        running: Arc<AtomicBool>,
    ) -> UffdTelemetryLease {
        let session_id = self.next_session_id.fetch_add(1, Ordering::Relaxed);
        self.state
            .lock()
            .live_sessions
            .insert(session_id, LiveSessionEntry { metrics, running });
        UffdTelemetryLease {
            aggregator: Arc::clone(self),
            session_id: Some(session_id),
        }
    }

    /// Sample `active_sessions` across currently running [`super::UffdServer`] threads and sum
    /// all live plus retired cumulative demand-paging counters.
    pub fn snapshot(&self) -> UffdTelemetry {
        let state = self.state.lock();
        let mut out = state.retired;
        out.active_sessions = 0;
        for entry in state.live_sessions.values() {
            if entry.running.load(Ordering::Acquire) {
                out.active_sessions = out.active_sessions.saturating_add(1);
            }
            let snap = entry.metrics.snapshot();
            accumulate_snapshot(&mut out, &snap);
        }
        out
    }
}

/// RAII registration guard tying a [`super::UffdServer`] generation to [`UffdTelemetryAggregator`].
pub(crate) struct UffdTelemetryLease {
    aggregator: Arc<UffdTelemetryAggregator>,
    session_id: Option<u64>,
}

impl UffdTelemetryLease {
    pub(crate) fn belongs_to(&self, aggregator: &Arc<UffdTelemetryAggregator>) -> bool {
        self.session_id.is_some() && Arc::ptr_eq(&self.aggregator, aggregator)
    }

    /// Atomically remove the session from `live_sessions` and fold its final counters into
    /// `retired`. Idempotent across explicit `shutdown()` and `Drop`.
    pub(crate) fn retire(&mut self) {
        let Some(id) = self.session_id.take() else {
            return;
        };
        let mut state = self.aggregator.state.lock();
        if let Some(entry) = state.live_sessions.remove(&id) {
            let _ = entry.running.load(Ordering::Acquire);
            let snap = entry.metrics.snapshot();
            accumulate_snapshot(&mut state.retired, &snap);
        }
    }
}

impl Drop for UffdTelemetryLease {
    fn drop(&mut self) {
        self.retire();
    }
}

fn accumulate_snapshot(dst: &mut UffdTelemetry, snap: &UffdMetricsSnapshot) {
    dst.faults_served_total = dst.faults_served_total.saturating_add(snap.faults_served);
    dst.bytes_copied_total = dst.bytes_copied_total.saturating_add(snap.bytes_copied);
    dst.zero_pages_served_total = dst
        .zero_pages_served_total
        .saturating_add(snap.zero_pages_served);
    dst.diff_layer_hits_total = dst
        .diff_layer_hits_total
        .saturating_add(snap.diff_layer_hits);
    dst.base_layer_hits_total = dst
        .base_layer_hits_total
        .saturating_add(snap.base_layer_hits);
    dst.concurrent_eexist_total = dst
        .concurrent_eexist_total
        .saturating_add(snap.concurrent_eexist);
    dst.remove_events_total = dst.remove_events_total.saturating_add(snap.remove_events);
    dst.eagain_retries_total = dst.eagain_retries_total.saturating_add(snap.eagain_retries);
    dst.errors_total = dst.errors_total.saturating_add(snap.errors);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aggregator_preserves_monotonic_totals_and_never_double_counts() {
        let agg = Arc::new(UffdTelemetryAggregator::new());
        assert_eq!(agg.snapshot(), UffdTelemetry::default());

        let m1 = Arc::new(UffdMetrics::default());
        let r1 = Arc::new(AtomicBool::new(true));
        let mut lease1 = agg.register_session(Arc::clone(&m1), Arc::clone(&r1));

        m1.faults_served.store(12, Ordering::Relaxed);
        m1.bytes_copied.store(32_768, Ordering::Relaxed);
        m1.zero_pages_served.store(4, Ordering::Relaxed);
        m1.diff_layer_hits.store(3, Ordering::Relaxed);
        m1.base_layer_hits.store(5, Ordering::Relaxed);
        m1.concurrent_eexist.store(1, Ordering::Relaxed);
        m1.remove_events.store(2, Ordering::Relaxed);
        m1.eagain_retries.store(6, Ordering::Relaxed);

        let s1 = agg.snapshot();
        assert_eq!(
            s1,
            UffdTelemetry {
                active_sessions: 1,
                faults_served_total: 12,
                bytes_copied_total: 32_768,
                zero_pages_served_total: 4,
                diff_layer_hits_total: 3,
                base_layer_hits_total: 5,
                concurrent_eexist_total: 1,
                remove_events_total: 2,
                eagain_retries_total: 6,
                errors_total: 0,
            }
        );

        let m2 = Arc::new(UffdMetrics::default());
        let r2 = Arc::new(AtomicBool::new(true));
        let lease2 = agg.register_session(Arc::clone(&m2), Arc::clone(&r2));
        m2.faults_served.store(5, Ordering::Relaxed);
        m2.bytes_copied.store(16_384, Ordering::Relaxed);
        m2.zero_pages_served.store(1, Ordering::Relaxed);
        m2.base_layer_hits.store(4, Ordering::Relaxed);
        m2.errors.store(1, Ordering::Relaxed);

        let s_both = agg.snapshot();
        assert_eq!(s_both.active_sessions, 2);
        assert_eq!(s_both.faults_served_total, 17);
        assert_eq!(s_both.bytes_copied_total, 49_152);
        assert_eq!(s_both.zero_pages_served_total, 5);
        assert_eq!(s_both.diff_layer_hits_total, 3);
        assert_eq!(s_both.base_layer_hits_total, 9);
        assert_eq!(s_both.errors_total, 1);

        // Session 1 stops and retires explicitly; repeated retire() calls are idempotent.
        r1.store(false, Ordering::Release);
        lease1.retire();
        lease1.retire();
        let s_after_1 = agg.snapshot();
        assert_eq!(s_after_1.active_sessions, 1);
        assert_eq!(s_after_1.faults_served_total, 17);
        assert_eq!(s_after_1.bytes_copied_total, 49_152);

        // Session 2 worker thread exits before its lease drops: active_sessions drops immediately
        // while totals stay monotonic, and dropping lease2 does not double-count.
        r2.store(false, Ordering::Release);
        let s_thread_exited = agg.snapshot();
        assert_eq!(s_thread_exited.active_sessions, 0);
        assert_eq!(s_thread_exited.faults_served_total, 17);

        drop(lease2);
        let s_final = agg.snapshot();
        assert_eq!(
            s_final,
            UffdTelemetry {
                active_sessions: 0,
                faults_served_total: 17,
                bytes_copied_total: 49_152,
                zero_pages_served_total: 5,
                diff_layer_hits_total: 3,
                base_layer_hits_total: 9,
                concurrent_eexist_total: 1,
                remove_events_total: 2,
                eagain_retries_total: 6,
                errors_total: 1,
            }
        );
    }
}
