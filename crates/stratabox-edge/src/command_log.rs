//! Ordered idempotent command-log replay store and per-key singleflight locks.

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use stratabox_proto::{now_epoch_ms, ExecRequest, ExecResponse};

/// Single entry in the per-sandbox ordered idempotent command log.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandLogEntry {
    pub seq_index: usize,
    pub replay_key: String,
    pub rollout_id: Option<String>,
    pub step_seq: Option<u64>,
    pub idempotency_key: Option<String>,
    pub session_id: String,
    pub cmd: String,
    pub response: ExecResponse,
    pub recorded_at_ms: u64,
}

#[derive(Default)]
struct CommandLogStore {
    entries: Vec<CommandLogEntry>,
    by_key: HashMap<String, usize>,
    inflight_locks: HashMap<String, Arc<tokio::sync::Mutex<()>>>,
}

/// Ordered per-sandbox command log with `singleflight`-style per-key deduplication.
#[derive(Default)]
pub struct CommandLog {
    store: Mutex<CommandLogStore>,
}

impl CommandLog {
    /// Compute the canonical composite replay key for an `ExecRequest`.
    pub fn key_for(req: &ExecRequest) -> Option<String> {
        if let Some(key) = req.replay_key() {
            return Some(key);
        }
        match (&req.rollout_id, req.step_seq, &req.idempotency_key) {
            (Some(r), None, Some(k)) => Some(format!("{r}:_:{k}")),
            (None, Some(seq), Some(k)) => Some(format!("_:{seq}:{k}")),
            _ => None,
        }
    }

    /// Look up a previously completed `ExecResponse` and mark `replayed_from_log = true`.
    pub fn get_replayed(&self, replay_key: &str) -> Option<ExecResponse> {
        let store = self.store.lock();
        let &idx = store.by_key.get(replay_key)?;
        let mut resp = store.entries.get(idx)?.response.clone();
        resp.replayed_from_log = true;
        resp.auto_resumed = false;
        resp.auto_resume_ms = 0;
        Some(resp)
    }

    /// Return the per-key async mutex used to serialize concurrent duplicate step submissions.
    pub(crate) fn key_lock(&self, replay_key: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut store = self.store.lock();
        Arc::clone(
            store
                .inflight_locks
                .entry(replay_key.to_string())
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
        )
    }

    /// Append a newly completed step execution to the ordered log (if not already present).
    pub fn record(&self, replay_key: String, req: &ExecRequest, response: &ExecResponse) {
        let mut store = self.store.lock();
        if store.by_key.contains_key(&replay_key) {
            return;
        }
        let seq_index = store.entries.len();
        let mut stored_resp = response.clone();
        stored_resp.replayed_from_log = false;
        stored_resp.auto_resumed = false;
        stored_resp.auto_resume_ms = 0;
        store.entries.push(CommandLogEntry {
            seq_index,
            replay_key: replay_key.clone(),
            rollout_id: req.rollout_id.clone(),
            step_seq: req.step_seq,
            idempotency_key: req.idempotency_key.clone(),
            session_id: req.session_id.clone(),
            cmd: req.cmd.clone(),
            response: stored_resp,
            recorded_at_ms: now_epoch_ms(),
        });
        store.by_key.insert(replay_key, seq_index);
    }

    /// Prune unreferenced per-key singleflight locks (`Arc::strong_count == 1`).
    ///
    /// Safe because holding `self.store.lock()` prevents concurrent callers from cloning
    /// an entry out of `inflight_locks` while its strong count is inspected.
    pub fn prune_unreferenced_locks(&self) -> usize {
        let mut store = self.store.lock();
        let before = store.inflight_locks.len();
        store
            .inflight_locks
            .retain(|_, lock| Arc::strong_count(lock) > 1);
        before.saturating_sub(store.inflight_locks.len())
    }

    /// Release all recorded command-log entries and unreferenced singleflight locks.
    pub fn clear(&self) {
        let mut store = self.store.lock();
        store.entries.clear();
        store.entries.shrink_to_fit();
        store.by_key.clear();
        store.by_key.shrink_to_fit();
        store
            .inflight_locks
            .retain(|_, lock| Arc::strong_count(lock) > 1);
        store.inflight_locks.shrink_to_fit();
    }

    /// Number of recorded command-log entries.
    pub fn len(&self) -> usize {
        self.store.lock().entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Number of tracked per-key singleflight mutex entries currently in `inflight_locks`.
    pub fn inflight_lock_count(&self) -> usize {
        self.store.lock().inflight_locks.len()
    }

    /// Snapshot all recorded entries in strict execution order.
    pub fn entries_snapshot(&self) -> Vec<CommandLogEntry> {
        self.store.lock().entries.clone()
    }
}
