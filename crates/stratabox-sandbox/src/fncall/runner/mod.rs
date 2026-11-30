//! Slot checkout/rebuild guards and top-level `FnCallPool::invoke` scheduling.

mod slot_exec;

use super::env::{clamp_fncall_pids_max, sanitize_fncall_tenant_env};
use super::slot::ContainerWorkerSlot;
use super::FnCallPool;
use std::sync::atomic::Ordering;
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::models::{FnCallInvokeRequest, FnCallInvokeResponse};

/// RAII checkout guard ensuring that if an `FnCallPool::invoke` future is cancelled across an
/// `.await` point, the checked-out slot is torn down and queued in `missing_slots` for respawn.
struct CheckedOutSlotGuard<'a> {
    pool: &'a FnCallPool,
    slot: Option<ContainerWorkerSlot>,
}

impl<'a> CheckedOutSlotGuard<'a> {
    fn new(pool: &'a FnCallPool, slot: ContainerWorkerSlot) -> Self {
        Self {
            pool,
            slot: Some(slot),
        }
    }

    fn slot_mut(&mut self) -> &mut ContainerWorkerSlot {
        self.slot.as_mut().expect("CheckedOutSlotGuard active")
    }

    fn release(mut self) {
        if let Some(slot) = self.slot.take() {
            self.pool.return_slot(slot);
        }
    }
}

impl Drop for CheckedOutSlotGuard<'_> {
    fn drop(&mut self) {
        if let Some(mut slot) = self.slot.take() {
            slot.teardown();
            self.pool.return_slot(slot);
        }
    }
}

struct PendingRebuildGuard<'a> {
    pool: &'a FnCallPool,
    idx: Option<usize>,
}

impl<'a> PendingRebuildGuard<'a> {
    fn new(pool: &'a FnCallPool, idx: usize) -> Self {
        Self {
            pool,
            idx: Some(idx),
        }
    }

    fn commit(mut self) {
        self.idx = None;
    }
}

impl Drop for PendingRebuildGuard<'_> {
    fn drop(&mut self) {
        if let Some(idx) = self.idx.take() {
            let remaining = self.pool.in_flight_slots.fetch_sub(1, Ordering::AcqRel) - 1;
            if !self.pool.shutting_down.load(Ordering::Acquire) {
                self.pool.missing_slots.lock().push(idx);
            }
            if remaining == 0 && self.pool.slots.lock().is_empty() {
                self.pool.slot_notify.notify_waiters();
            } else {
                self.pool.slot_notify.notify_one();
            }
        }
    }
}

impl FnCallPool {
    /// Pre-warm persistent Python 3 worker processes inside up to `count` idle container slots.
    pub async fn prewarm_python(&self, count: usize) -> ApiResult<usize> {
        let mut checkout = Vec::new();
        {
            let mut guard = self.slots.lock();
            while checkout.len() < count {
                if let Some(slot) = guard.pop() {
                    self.in_flight_slots.fetch_add(1, Ordering::AcqRel);
                    checkout.push(slot);
                } else {
                    break;
                }
            }
        }

        let mut warmed = 0usize;
        for slot in checkout {
            let mut slot_guard = CheckedOutSlotGuard::new(self, slot);
            if slot_guard.slot_mut().ensure_warm_python().await.is_ok() {
                warmed += 1;
            }
            slot_guard.release();
        }
        Ok(warmed)
    }

    pub(in crate::fncall) async fn spawn_replacement_slot(
        &self,
        idx: usize,
    ) -> ApiResult<ContainerWorkerSlot> {
        self.spawner.spawn_slot_async(idx).await
    }

    async fn acquire_slot(&self, prefer_warm_py: bool) -> ApiResult<ContainerWorkerSlot> {
        loop {
            if self.shutting_down.load(Ordering::Acquire) {
                return Err(ApiError::sandbox_failed("FnCallPool is shut down"));
            }

            let notified = self.slot_notify.notified();
            let mut rebuild_idx = None;
            {
                let mut guard = self.slots.lock();
                if !guard.is_empty() {
                    let chosen = if prefer_warm_py {
                        if let Some(idx) = guard.iter().position(|s| s.warm_py.is_some()) {
                            guard.swap_remove(idx)
                        } else {
                            guard.pop().expect("non-empty checked")
                        }
                    } else {
                        guard.pop().expect("non-empty checked")
                    };
                    self.in_flight_slots.fetch_add(1, Ordering::AcqRel);
                    return Ok(chosen);
                }
                let mut missing = self.missing_slots.lock();
                if let Some(idx) = missing.pop() {
                    rebuild_idx = Some(idx);
                }
            }

            if let Some(idx) = rebuild_idx {
                self.in_flight_slots.fetch_add(1, Ordering::AcqRel);
                let rebuild_guard = PendingRebuildGuard::new(self, idx);
                match self.spawn_replacement_slot(idx).await {
                    Ok(mut fresh) => {
                        if self.shutting_down.load(Ordering::Acquire) {
                            fresh.teardown();
                            drop(rebuild_guard);
                            return Err(ApiError::sandbox_failed("FnCallPool is shut down"));
                        }
                        rebuild_guard.commit();
                        return Ok(fresh);
                    }
                    Err(e) => {
                        drop(rebuild_guard);
                        if self.slots.lock().is_empty()
                            && self.in_flight_slots.load(Ordering::Acquire) == 0
                        {
                            self.slot_notify.notify_waiters();
                            return Err(e);
                        }
                    }
                }
            }

            notified.await;
        }
    }

    fn return_slot(&self, mut slot: ContainerWorkerSlot) {
        self.in_flight_slots.fetch_sub(1, Ordering::AcqRel);
        if self.shutting_down.load(Ordering::Acquire) {
            slot.teardown();
            self.slot_notify.notify_waiters();
            return;
        }
        if slot.is_broken() {
            let idx = slot.slot_idx;
            slot.teardown();
            self.missing_slots.lock().push(idx);
        } else {
            self.slots.lock().push(slot);
        }
        self.slot_notify.notify_one();
    }

    pub(in crate::fncall) async fn rebuild_broken_slot(
        &self,
        old: &mut ContainerWorkerSlot,
    ) -> bool {
        let idx = old.slot_idx;
        old.teardown();
        match self.spawn_replacement_slot(idx).await {
            Ok(mut fresh) => {
                if self.shutting_down.load(Ordering::Acquire) {
                    fresh.teardown();
                    return false;
                }
                *old = fresh;
                true
            }
            Err(_) => false,
        }
    }

    pub async fn invoke(&self, req: &FnCallInvokeRequest) -> ApiResult<FnCallInvokeResponse> {
        let gpu_lease = self.gpu_allocator.acquire(req.gpu_mode).await?;

        let is_py = matches!(
            req.language.trim().to_ascii_lowercase().as_str(),
            "python" | "python3" | "py"
        );
        let eligible_warm_py =
            req.use_warm_python && is_py && req.compile_cmd.is_none() && req.run_cmd.is_none();

        let slot = self.acquire_slot(eligible_warm_py).await?;
        let mut slot_guard = CheckedOutSlotGuard::new(self, slot);
        slot_guard.slot_mut().reset_scratch();

        let base_slot_pids = slot_guard.slot_mut().slot_pids_max;
        let effective_pids = clamp_fncall_pids_max(&req.env, base_slot_pids);
        let lowered_pids = effective_pids != base_slot_pids;
        let lowered_slot_pids = if lowered_pids {
            let _ = slot_guard.slot_mut().set_pids_max(effective_pids);
            Some(effective_pids)
        } else {
            None
        };

        let sanitized_env = sanitize_fncall_tenant_env(&req.env);
        let result = self
            .execute_in_slot(
                slot_guard.slot_mut(),
                req,
                &sanitized_env,
                eligible_warm_py,
                &gpu_lease,
                lowered_slot_pids,
            )
            .await;

        if lowered_pids && !slot_guard.slot_mut().is_broken() {
            let restore_max = slot_guard.slot_mut().slot_pids_max;
            let _ = slot_guard.slot_mut().set_pids_max(restore_max);
        }

        self.total_invocations.fetch_add(1, Ordering::Relaxed);
        if let Ok(ref resp) = result {
            if resp.warm_hit {
                self.warm_hits.fetch_add(1, Ordering::Relaxed);
            }
        }

        if !slot_guard.slot_mut().is_broken() {
            slot_guard.slot_mut().reset_scratch();
        }
        slot_guard.release();
        drop(gpu_lease);
        result
    }
}
