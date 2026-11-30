//! VM snapshot template lifecycle (`create_sandbox_snapshot`, `list_snapshots`, `get_snapshot`,
//! `delete_snapshot`), cold-node UFFD + background materialization, `fork_sandbox`, and remote
//! chunk stores.

mod clone_restore;
mod fork;
mod remote_artifacts;
mod s3_push;

use super::EdgeDaemon;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Instant;
use stratabox_proto::{
    CreateSnapshotRequest, CreateSnapshotResponse, DeleteSnapshotResponse, ErrorCode,
    ListSnapshotsResponse, SandboxState, SnapshotInfo,
};

impl EdgeDaemon {
    pub(super) fn validate_snapshot_id<'a>(&self, raw: &'a str) -> ApiResult<&'a str> {
        stratabox_proto::id::validate_snapshot_id(raw)
            .map_err(|e| e.with_edge_id(&self.inner.config.edge_id))
    }

    /// Capture a reusable VM snapshot template (`Full` or incremental `Diff`) from an existing
    /// `Running` or `Paused` sandbox hosted on this edge node, publishing 256 KiB chunks to any
    /// configured shared/S3 snapshot store.
    pub async fn create_sandbox_snapshot(
        &self,
        raw_id: &str,
        mut req: CreateSnapshotRequest,
    ) -> ApiResult<CreateSnapshotResponse> {
        if let Some(ref custom_id) = req.snapshot_id {
            let valid = self.validate_snapshot_id(custom_id)?.to_string();
            req.snapshot_id = Some(valid);
        }

        let record = self.lookup_record(raw_id)?;
        // Acquire `lifecycle_lock` before any drain/barrier (never holding `ActiveOpGuard`
        // across `lifecycle_lock.lock().await`) to guarantee an acyclic global lock order.
        let _guard = record.lifecycle_lock.lock().await;

        let prev_state = record.state();
        match prev_state {
            SandboxState::Running | SandboxState::Paused => {}
            other => return Err(self.reject_non_live_state(&record, other)),
        }

        record.touch_active();
        let pausing_guard = if prev_state == SandboxState::Running {
            let guard = record.begin_pausing_locked();
            record.wait_ops_drained().await;
            Some(guard)
        } else {
            None
        };

        record.clear_idle_streams();
        let _io_permit = self.acquire_snapshot_io_permit("create_snapshot").await?;
        let started = Instant::now();
        match self
            .inner
            .runtime
            .create_snapshot(&record.sandbox_id, &req)
            .await
        {
            Ok(mut snapshot) => {
                snapshot.edge_id = self.inner.config.edge_id.clone();
                if snapshot.project_id.is_none() {
                    snapshot.project_id = Some(record.project_id.clone());
                }
                if let Err(pub_err) = self
                    .publish_snapshot_to_configured_stores(
                        &snapshot.snapshot_id,
                        snapshot.project_id.as_deref(),
                    )
                    .await
                {
                    tracing::warn!(
                        edge_id = %self.inner.config.edge_id,
                        snapshot_id = %snapshot.snapshot_id,
                        error = %pub_err,
                        "failed publishing snapshot chunks to remote store"
                    );
                    return Err(self.tag_err(pub_err));
                }
                drop(_io_permit);

                self.record_cached_snapshot(&snapshot.snapshot_id);
                if let Some(guard) = pausing_guard {
                    if !req.keep_running {
                        self.record_pause_entered_from_pausing(&record, guard, 0, false);
                    } else {
                        if let Some(new_pid) =
                            self.inner.runtime.sandbox_pid(&record.sandbox_id).await
                        {
                            record.set_pid(Some(new_pid));
                        }
                        drop(guard);
                        record.touch_active();
                        let rec_for_persist = Arc::clone(&record);
                        let _ = tokio::task::spawn_blocking(move || {
                            rec_for_persist.persist_state_blocking()
                        })
                        .await;
                    }
                } else {
                    record.touch_active();
                }
                Ok(CreateSnapshotResponse {
                    snapshot,
                    duration_ms: started.elapsed().as_millis() as u64,
                })
            }
            Err(err) => {
                if err.code == ErrorCode::SandboxFailed {
                    self.mark_failed_locked(&record, &err.message).await;
                    if let Some(guard) = pausing_guard {
                        guard.disarm();
                    }
                }
                Err(self.tag_err(err))
            }
        }
    }

    /// List all VM snapshot templates stored on this edge node (newest first).
    pub async fn list_snapshots(&self) -> ApiResult<ListSnapshotsResponse> {
        let gen_before = self.inner.snapshot_cache_gen.load(Ordering::Acquire);
        let mut snapshots = self
            .inner
            .runtime
            .list_snapshots()
            .await
            .map_err(|e| self.tag_err(e))?;
        self.replace_cached_snapshots_if_unchanged(gen_before, &snapshots);
        for snap in &mut snapshots {
            if snap.edge_id.is_empty() {
                snap.edge_id = self.inner.config.edge_id.clone();
            }
        }
        snapshots.sort_by(|a, b| {
            b.created_at_ms
                .cmp(&a.created_at_ms)
                .then_with(|| a.snapshot_id.cmp(&b.snapshot_id))
        });
        Ok(ListSnapshotsResponse { snapshots })
    }

    /// Fetch metadata for a single snapshot template stored on this edge node.
    pub async fn get_snapshot(&self, snapshot_id: &str) -> ApiResult<SnapshotInfo> {
        let valid_id = self.validate_snapshot_id(snapshot_id)?;
        let mut info = match self.inner.runtime.get_snapshot(valid_id).await {
            Ok(info) => {
                self.record_cached_snapshot(&info.snapshot_id);
                info
            }
            Err(err) => {
                if err.code == ErrorCode::NotFound {
                    self.remove_cached_snapshot(valid_id);
                }
                return Err(self.tag_err(err));
            }
        };
        if info.edge_id.is_empty() {
            info.edge_id = self.inner.config.edge_id.clone();
        }
        Ok(info)
    }

    /// Delete a stored snapshot template from this edge node.
    pub async fn delete_snapshot(&self, snapshot_id: &str) -> ApiResult<DeleteSnapshotResponse> {
        let valid_id = self.validate_snapshot_id(snapshot_id)?;
        self.inner
            .runtime
            .delete_snapshot(valid_id)
            .await
            .map_err(|e| self.tag_err(e))?;
        self.remove_cached_snapshot(valid_id);
        Ok(DeleteSnapshotResponse {
            snapshot_id: valid_id.to_string(),
            deleted: true,
        })
    }
}

use stratabox_proto::ApiResult;
