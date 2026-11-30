//! Dedicated OS thread owning all `ContainerWorkerSlot` `SYS_clone` operations.

use super::slot::ContainerWorkerSlot;
use crate::cgroup::CgroupManager;
use crate::seccomp::AppArmorProfileLease;
use parking_lot::Mutex;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use stratabox_proto::error::{ApiError, ApiResult};

enum SlotSpawnReply {
    Sync(std::sync::mpsc::SyncSender<ApiResult<ContainerWorkerSlot>>),
    Async(tokio::sync::oneshot::Sender<ApiResult<ContainerWorkerSlot>>),
}

struct SlotSpawnRequest {
    slot_idx: usize,
    reply: SlotSpawnReply,
}

#[derive(Clone)]
pub(super) enum SlotSpawnMode {
    Container {
        etc_template_dir: PathBuf,
        cgroup_mgr: CgroupManager,
        gpu_dev_nodes: Vec<PathBuf>,
        apparmor_lease: AppArmorProfileLease,
    },
    #[cfg(test)]
    UnprivilegedTest { fail_from_slot_idx: Option<usize> },
}

pub(super) struct SpawnerWorkerConfig {
    pub(super) pool_uid_short: String,
    pub(super) base_dir: PathBuf,
    pub(super) slot_pids_max: u32,
    pub(super) ccache_dir: PathBuf,
    pub(super) ccache_wrappers_dir: PathBuf,
    pub(super) sccache_binary: Option<PathBuf>,
    pub(super) mode: SlotSpawnMode,
}

struct SlotSpawnerState {
    tx: Option<std::sync::mpsc::Sender<SlotSpawnRequest>>,
    join_handle: Option<std::thread::JoinHandle<()>>,
}

/// Persistent pool-owned OS thread executing all `ContainerWorkerSlot` `SYS_clone` calls across
/// initial pool creation, broken-slot rebuilds, and lazy `missing_slots` respawns.
///
/// In Linux (`kernel/fork.c` and `kernel/exit.c: forget_original_parent`),
/// `prctl(PR_SET_PDEATHSIG, SIGKILL)` tracks the creator OS thread (`TID`) rather than the thread
/// group (`TGID`). Pinning slot `SYS_clone` calls to this long-lived thread prevents short-lived
/// `tokio::task::spawn_blocking` caller threads from killing idle slots when Tokio reaps idle
/// blocking threads, while still delivering `SIGKILL` to every slot PID-1 if the daemon crashes.
pub(super) struct SlotSpawner {
    pub(super) spawner_tid: Arc<AtomicU64>,
    state: Mutex<SlotSpawnerState>,
}

impl SlotSpawner {
    pub(super) fn start(cfg: SpawnerWorkerConfig) -> ApiResult<Self> {
        let (tx, rx) = std::sync::mpsc::channel::<SlotSpawnRequest>();
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<u64>(1);
        let spawner_tid = Arc::new(AtomicU64::new(0));
        let spawner_tid_worker = Arc::clone(&spawner_tid);
        let thread_name = format!("sbx-fncall-spawner-{}", cfg.pool_uid_short);

        let join_handle = std::thread::Builder::new()
            .name(thread_name)
            .spawn(move || {
                // SAFETY: `SYS_gettid` takes no arguments and always returns the calling kernel TID.
                let tid = unsafe { libc::syscall(libc::SYS_gettid) as u64 };
                spawner_tid_worker.store(tid, Ordering::Release);
                let _ = ready_tx.send(tid);

                while let Ok(req) = rx.recv() {
                    let slot_dir = cfg.base_dir.join(format!("slot-{}", req.slot_idx));
                    let res = match &cfg.mode {
                        SlotSpawnMode::Container {
                            etc_template_dir,
                            cgroup_mgr,
                            gpu_dev_nodes,
                            apparmor_lease,
                        } => {
                            let leaf_name =
                                format!("fncall-{}-slot-{}", cfg.pool_uid_short, req.slot_idx);
                            ContainerWorkerSlot::spawn(
                                req.slot_idx,
                                &slot_dir,
                                etc_template_dir,
                                cgroup_mgr,
                                &leaf_name,
                                gpu_dev_nodes,
                                apparmor_lease,
                                cfg.slot_pids_max,
                                &cfg.ccache_dir,
                                &cfg.ccache_wrappers_dir,
                                cfg.sccache_binary.as_deref(),
                            )
                        }
                        #[cfg(test)]
                        SlotSpawnMode::UnprivilegedTest { fail_from_slot_idx } => {
                            if fail_from_slot_idx.is_some_and(|f| req.slot_idx >= f) {
                                Err(ApiError::sandbox_failed(format!(
                                    "injected test spawn failure at slot {}",
                                    req.slot_idx
                                )))
                            } else {
                                ContainerWorkerSlot::spawn_unprivileged_for_test(
                                    req.slot_idx,
                                    &slot_dir,
                                    cfg.slot_pids_max,
                                    &cfg.ccache_dir,
                                    &cfg.ccache_wrappers_dir,
                                    cfg.sccache_binary.as_deref(),
                                )
                            }
                        }
                    };

                    match req.reply {
                        SlotSpawnReply::Sync(sync_tx) => {
                            let _ = sync_tx.send(res);
                        }
                        SlotSpawnReply::Async(async_tx) => {
                            // If the awaiting future was cancelled, `send(res)` returns `Err(Ok(slot))`,
                            // dropping `slot` here and running `slot.teardown()`.
                            let _ = async_tx.send(res);
                        }
                    }
                }
            })
            .map_err(|e| {
                ApiError::internal(format!("failed spawning FnCall spawner OS thread: {e}"))
            })?;

        let _ = ready_rx.recv();

        Ok(Self {
            spawner_tid,
            state: Mutex::new(SlotSpawnerState {
                tx: Some(tx),
                join_handle: Some(join_handle),
            }),
        })
    }

    pub(super) fn spawn_slot_blocking(&self, slot_idx: usize) -> ApiResult<ContainerWorkerSlot> {
        let (reply_tx, reply_rx) = std::sync::mpsc::sync_channel(1);
        {
            let guard = self.state.lock();
            let Some(ref tx) = guard.tx else {
                return Err(ApiError::sandbox_failed("FnCallPool spawner is shut down"));
            };
            tx.send(SlotSpawnRequest {
                slot_idx,
                reply: SlotSpawnReply::Sync(reply_tx),
            })
            .map_err(|_| ApiError::sandbox_failed("FnCallPool spawner thread terminated"))?;
        }
        reply_rx.recv().map_err(|_| {
            ApiError::sandbox_failed("FnCallPool spawner thread closed before replying")
        })?
    }

    pub(super) async fn spawn_slot_async(&self, slot_idx: usize) -> ApiResult<ContainerWorkerSlot> {
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        {
            let guard = self.state.lock();
            let Some(ref tx) = guard.tx else {
                return Err(ApiError::sandbox_failed("FnCallPool spawner is shut down"));
            };
            tx.send(SlotSpawnRequest {
                slot_idx,
                reply: SlotSpawnReply::Async(reply_tx),
            })
            .map_err(|_| ApiError::sandbox_failed("FnCallPool spawner thread terminated"))?;
        }
        reply_rx.await.map_err(|_| {
            ApiError::sandbox_failed("FnCallPool spawner thread closed before replying")
        })?
    }

    pub(super) fn shutdown_and_join(&self) {
        let (tx, join_handle) = {
            let mut guard = self.state.lock();
            (guard.tx.take(), guard.join_handle.take())
        };
        drop(tx);
        if let Some(handle) = join_handle {
            if handle.thread().id() != std::thread::current().id() {
                let _ = handle.join();
            }
        }
    }
}

impl Drop for SlotSpawner {
    fn drop(&mut self) {
        self.shutdown_and_join();
    }
}
