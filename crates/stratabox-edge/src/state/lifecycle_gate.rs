//! Linearizable `RuntimeState` gate, fast-path / slow-path acquisition, and RAII `ActiveOpGuard`
//! & `PausingGuard` transition guards for [`SandboxRecord`].

use super::SandboxRecord;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use stratabox_proto::{now_epoch_ms, SandboxState};

/// Linearizable point-in-time snapshot of a `SandboxRecord`'s internal runtime gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RuntimeStateSnapshot {
    pub state: SandboxState,
    pub lifecycle_gen: u64,
    pub pausing: bool,
    pub in_flight_ops: usize,
}

#[derive(Debug)]
pub(super) struct RuntimeState {
    pub(super) state: SandboxState,
    pub(super) lifecycle_gen: u64,
    pub(super) pausing: bool,
    pub(super) in_flight_ops: usize,
}

/// Result of attempting the lock-free-of-async-mutex `Running && !pausing` fast path.
pub(crate) enum FastAcquireOutcome {
    Acquired(ActiveOpGuard),
    NeedSlowPath,
    Rejected(SandboxState),
}

/// Result of attempting fast-path acquisition for ops permitted in either `Running` or `Paused`.
pub(crate) enum FastLiveAcquireOutcome {
    Acquired(ActiveOpGuard, SandboxState),
    NeedSlowPath,
    Rejected(SandboxState),
}

impl SandboxRecord {
    /// Atomically snapshot `(state, lifecycle_gen, pausing, in_flight_ops)`.
    pub(crate) fn runtime_state_snapshot(&self) -> RuntimeStateSnapshot {
        let rt = self.runtime_state.lock();
        RuntimeStateSnapshot {
            state: rt.state,
            lifecycle_gen: rt.lifecycle_gen,
            pausing: rt.pausing,
            in_flight_ops: rt.in_flight_ops,
        }
    }

    pub fn state(&self) -> SandboxState {
        self.runtime_state.lock().state
    }

    /// Linearizably read `(state, lifecycle_gen)` so callers can detect ABA transitions
    /// (such as `Running(g) -> Paused(g+1) -> Running(g+2)`).
    pub(crate) fn state_with_gen(&self) -> (SandboxState, u64) {
        let rt = self.runtime_state.lock();
        (rt.state, rt.lifecycle_gen)
    }

    #[cfg(test)]
    pub(crate) fn is_pausing(&self) -> bool {
        self.runtime_state.lock().pausing
    }

    #[cfg(test)]
    pub(crate) fn in_flight_ops(&self) -> usize {
        self.runtime_state.lock().in_flight_ops
    }

    /// Create a future notified whenever `state`, `pausing`, or `lifecycle_gen` changes.
    pub(crate) fn state_changed_notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.state_changed_notify.notified()
    }

    pub(crate) fn set_state(&self, next: SandboxState) {
        {
            let mut rt = self.runtime_state.lock();
            rt.state = next;
            rt.pausing = false;
            rt.lifecycle_gen = rt.lifecycle_gen.saturating_add(1);
            if next.is_terminal() {
                let ts = now_epoch_ms().max(1);
                let _ = self.terminal_since_ms.compare_exchange(
                    0,
                    ts,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                );
            } else {
                self.terminal_since_ms.store(0, Ordering::Release);
            }
        }
        self.state_changed_notify.notify_waiters();
    }

    /// Fast-path gate for operations requiring `SandboxState::Running`.
    pub(crate) fn try_acquire_running_fast(self: &Arc<Self>) -> FastAcquireOutcome {
        let outcome = {
            let mut rt = self.runtime_state.lock();
            if rt.pausing || rt.state == SandboxState::Paused {
                FastAcquireOutcome::NeedSlowPath
            } else if rt.state == SandboxState::Running {
                rt.in_flight_ops = rt.in_flight_ops.saturating_add(1);
                FastAcquireOutcome::Acquired(ActiveOpGuard {
                    record: Arc::clone(self),
                })
            } else {
                FastAcquireOutcome::Rejected(rt.state)
            }
        };
        if matches!(outcome, FastAcquireOutcome::Acquired(_)) {
            self.touch_active();
        }
        outcome
    }

    /// Fast-path gate for operations valid in either `Running` or `Paused`.
    pub(crate) fn try_acquire_live_fast(self: &Arc<Self>) -> FastLiveAcquireOutcome {
        let outcome = {
            let mut rt = self.runtime_state.lock();
            if rt.pausing {
                FastLiveAcquireOutcome::NeedSlowPath
            } else if matches!(rt.state, SandboxState::Running | SandboxState::Paused) {
                rt.in_flight_ops = rt.in_flight_ops.saturating_add(1);
                FastLiveAcquireOutcome::Acquired(
                    ActiveOpGuard {
                        record: Arc::clone(self),
                    },
                    rt.state,
                )
            } else {
                FastLiveAcquireOutcome::Rejected(rt.state)
            }
        };
        if matches!(outcome, FastLiveAcquireOutcome::Acquired(_, _)) {
            self.touch_active();
        }
        outcome
    }

    /// Increment `in_flight_ops` while the caller holds `lifecycle_lock`.
    pub(crate) fn acquire_active_op_locked(self: &Arc<Self>) -> ActiveOpGuard {
        {
            let mut rt = self.runtime_state.lock();
            rt.in_flight_ops = rt.in_flight_ops.saturating_add(1);
        }
        self.touch_active();
        ActiveOpGuard {
            record: Arc::clone(self),
        }
    }

    /// Atomically transition `Paused -> Running`, clear `pausing`, bump `lifecycle_gen`, and
    /// increment `in_flight_ops` in a single sync lock while holding `lifecycle_lock`.
    pub(crate) fn finish_resume_and_acquire_op_locked(self: &Arc<Self>) -> ActiveOpGuard {
        {
            let mut rt = self.runtime_state.lock();
            rt.state = SandboxState::Running;
            rt.pausing = false;
            rt.lifecycle_gen = rt.lifecycle_gen.saturating_add(1);
            rt.in_flight_ops = rt.in_flight_ops.saturating_add(1);
            self.terminal_since_ms.store(0, Ordering::Release);
        }
        self.touch_active();
        self.state_changed_notify.notify_waiters();
        ActiveOpGuard {
            record: Arc::clone(self),
        }
    }

    /// Atomically verify idle conditions and raise the `pausing` barrier while holding `lifecycle_lock`.
    pub(crate) fn try_begin_auto_pause_locked(
        self: &Arc<Self>,
        idle_pause_ms: u64,
    ) -> Option<PausingGuard> {
        let entered = {
            let mut rt = self.runtime_state.lock();
            if rt.state == SandboxState::Running
                && !rt.pausing
                && rt.in_flight_ops == 0
                && self.active_stream_count() == 0
                && now_epoch_ms().saturating_sub(self.last_active_ms()) >= idle_pause_ms
            {
                rt.pausing = true;
                rt.lifecycle_gen = rt.lifecycle_gen.saturating_add(1);
                true
            } else {
                false
            }
        };
        if entered {
            self.state_changed_notify.notify_waiters();
            Some(PausingGuard {
                record: Arc::clone(self),
                armed: true,
            })
        } else {
            None
        }
    }

    pub(crate) fn begin_active_stream(self: &Arc<Self>) -> ActiveStreamGuard {
        self.active_streams.fetch_add(1, Ordering::AcqRel);
        self.touch_active();
        ActiveStreamGuard {
            record: Arc::clone(self),
        }
    }

    pub(crate) fn active_stream_count(&self) -> usize {
        self.active_streams.load(Ordering::Acquire)
    }

    /// Raise the `pausing` barrier while the caller holds `lifecycle_lock`.
    pub(crate) fn begin_pausing_locked(self: &Arc<Self>) -> PausingGuard {
        {
            let mut rt = self.runtime_state.lock();
            rt.pausing = true;
            rt.lifecycle_gen = rt.lifecycle_gen.saturating_add(1);
        }
        self.state_changed_notify.notify_waiters();
        PausingGuard {
            record: Arc::clone(self),
            armed: true,
        }
    }

    /// Atomically complete a pause transition (`state = Paused; pausing = false; lifecycle_gen += 1`)
    /// and disarm `pausing_guard` while holding `lifecycle_lock`.
    pub(crate) fn finish_pause_locked(&self, pausing_guard: PausingGuard) {
        {
            let mut rt = self.runtime_state.lock();
            rt.state = SandboxState::Paused;
            rt.pausing = false;
            rt.lifecycle_gen = rt.lifecycle_gen.saturating_add(1);
            self.terminal_since_ms.store(0, Ordering::Release);
            pausing_guard.disarm();
        }
        self.state_changed_notify.notify_waiters();
    }

    /// Wait without lost wakeups until all pre-existing `in_flight_ops` drain to `0`.
    pub(crate) async fn wait_ops_drained(&self) {
        loop {
            let notified = self.ops_drained_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.runtime_state.lock().in_flight_ops == 0 {
                return;
            }
            notified.await;
        }
    }

    fn clear_pausing_flag(&self) {
        let cleared = {
            let mut rt = self.runtime_state.lock();
            if rt.pausing {
                rt.pausing = false;
                rt.lifecycle_gen = rt.lifecycle_gen.saturating_add(1);
                true
            } else {
                false
            }
        };
        if cleared {
            self.state_changed_notify.notify_waiters();
        }
    }

    /// Epoch timestamp (ms) when this sandbox entered a terminal state (`Stopped` or `Failed`).
    pub fn terminal_since_ms(&self) -> Option<u64> {
        let ts = self.terminal_since_ms.load(Ordering::Acquire);
        (ts > 0).then_some(ts)
    }

    #[cfg(test)]
    pub(crate) fn set_terminal_since_ms_for_test(&self, ts_ms: Option<u64>) {
        self.terminal_since_ms
            .store(ts_ms.unwrap_or(0), Ordering::Release);
    }
}

/// RAII guard tracking an in-flight active operation on a `SandboxRecord`.
pub(crate) struct ActiveOpGuard {
    record: Arc<SandboxRecord>,
}

impl Drop for ActiveOpGuard {
    fn drop(&mut self) {
        self.record.touch_active();
        let drained = {
            let mut rt = self.record.runtime_state.lock();
            rt.in_flight_ops = rt.in_flight_ops.saturating_sub(1);
            rt.in_flight_ops == 0
        };
        if drained {
            self.record.ops_drained_notify.notify_waiters();
        }
    }
}

/// RAII guard tracking an open long-lived stream (PTY WebSocket, port WebSocket, or streaming
/// HTTP tunnel body) so idle auto-pause and idle TTL do not interrupt open sessions while
/// explicit manual `pause_sandbox` remains non-blocking.
pub(crate) struct ActiveStreamGuard {
    record: Arc<SandboxRecord>,
}

impl Drop for ActiveStreamGuard {
    fn drop(&mut self) {
        self.record.touch_active();
        self.record.active_streams.fetch_sub(1, Ordering::AcqRel);
    }
}

/// RAII guard for the internal `pausing` barrier.
pub(crate) struct PausingGuard {
    record: Arc<SandboxRecord>,
    armed: bool,
}

impl PausingGuard {
    pub(crate) fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for PausingGuard {
    fn drop(&mut self) {
        if self.armed {
            self.record.clear_pausing_flag();
        }
    }
}
