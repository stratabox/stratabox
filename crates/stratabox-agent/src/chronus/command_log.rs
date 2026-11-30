//! Bounded FIFO command idempotency log and replay-key derivation.

use std::collections::{HashMap, VecDeque};
use stratabox_proto::{ExecRequest, ExecResponse};

pub(crate) const MAX_SESSION_COMMAND_LOG_ENTRIES: usize = 1024;

/// Bounded FIFO idempotency log preventing unbounded heap growth across long-lived sessions.
pub(crate) struct BoundedCommandLog {
    max_entries: usize,
    order: VecDeque<String>,
    entries: HashMap<String, ExecResponse>,
}

impl BoundedCommandLog {
    pub(crate) fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            order: VecDeque::new(),
            entries: HashMap::new(),
        }
    }

    pub(crate) fn get(&self, key: &str) -> Option<ExecResponse> {
        self.entries.get(key).cloned()
    }

    pub(crate) fn insert(&mut self, key: String, resp: ExecResponse) {
        if let std::collections::hash_map::Entry::Occupied(mut occ) = self.entries.entry(key.clone())
        {
            occ.insert(resp);
            return;
        }
        while self.entries.len() >= self.max_entries {
            if let Some(oldest) = self.order.pop_front() {
                self.entries.remove(&oldest);
            } else {
                break;
            }
        }
        self.order.push_back(key.clone());
        self.entries.insert(key, resp);
    }

    pub(crate) fn clear(&mut self) {
        self.order.clear();
        self.entries.clear();
    }
}

/// Composite idempotency key for command-log replay.
pub fn effective_replay_key(req: &ExecRequest) -> Option<String> {
    req.replay_key()
        .or_else(|| match (&req.rollout_id, req.step_seq, &req.idempotency_key) {
            (Some(r), None, Some(k)) => Some(format!("{r}:_:{k}")),
            (Some(r), Some(seq), None) => Some(format!("{r}:{seq}:_")),
            _ => None,
        })
}
