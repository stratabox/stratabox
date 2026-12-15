//! Firecracker incremental `Full` + `Diff` snapshots (`pause()`), `UffdServer` / `File`
//! demand-paged restore (`resume()`), reusable template export (`create_snapshot_template`),
//! and cross-sandbox CoW cloning (`clone_firecracker_from_snapshot`).

mod clone;
mod disk_sparse;
mod restore;
mod template;

pub use clone::{clone_firecracker_from_remote_chunks, clone_firecracker_from_snapshot};
pub(crate) use clone::{
    clone_firecracker_from_remote_chunks_with_telemetry,
    clone_firecracker_from_snapshot_with_telemetry,
};
#[allow(unused_imports)]
pub use disk_sparse::{
    discover_overlaybd_sidecar, register_overlaybd_sidecar_path, snapshot_block_device_sparse,
    snapshot_block_device_sparse_with_hints, snapshot_block_device_with_dirty_ranges,
    unregister_overlaybd_sidecar_path,
};
pub(crate) use disk_sparse::snapshot_disk_to_template;

use super::api::fc_expect_2xx;
use super::{
    ActiveSnapshot, FirecrackerInstance, FirecrackerSnapshotConfig, PauseCaptureMode, RunningFc,
};
use crate::common::proc_fs::read_proc_rss_bytes;
use crate::uffd::{
    clone_file_cow_sparse, measure_sparse_mem_file, probe_uffd_support, DiffSnapshotChain,
    SnapshotTemplateManifest, UffdCapability, UffdServer, SNAPSHOT_KIND_DIFF, SNAPSHOT_KIND_FULL,
};
use serde_json::json;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::OnceLock;
use std::time::Instant;
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::id::SandboxId;
use stratabox_proto::models::{SnapshotInfo, SnapshotKind, SnapshotRestoreMode};
use stratabox_proto::traits::{PauseMetrics, ResumeMetrics};

fn cached_uffd_capability() -> &'static UffdCapability {
    static CAP: OnceLock<UffdCapability> = OnceLock::new();
    CAP.get_or_init(probe_uffd_support)
}

fn should_attempt_uffd(
    restore_mode: SnapshotRestoreMode,
    snapshot_cfg: &FirecrackerSnapshotConfig,
    use_jailer: bool,
) -> bool {
    match restore_mode {
        SnapshotRestoreMode::Uffd => true,
        SnapshotRestoreMode::File => false,
        SnapshotRestoreMode::Auto => {
            if !snapshot_cfg.enable_uffd_restore {
                return false;
            }
            let cap = cached_uffd_capability();
            if use_jailer {
                cap.supported_for_jailed_firecracker()
            } else {
                cap.supported_for_uid(unsafe { libc::geteuid() })
            }
        }
    }
}

/// Convert a persisted [`SnapshotTemplateManifest`] into a protocol [`SnapshotInfo`].
pub fn manifest_to_snapshot_info(
    manifest: &SnapshotTemplateManifest,
    edge_id: &str,
) -> SnapshotInfo {
    let source_sandbox_id = SandboxId::parse(&manifest.source_sandbox_id).unwrap_or_else(|_| {
        SandboxId::generate(edge_id, manifest.backend).expect("fallback SandboxId generation")
    });
    let snapshot_kind = if manifest.snapshot_kind == SNAPSHOT_KIND_DIFF {
        SnapshotKind::Diff
    } else {
        SnapshotKind::Full
    };
    SnapshotInfo {
        snapshot_id: manifest.snapshot_id.clone(),
        source_sandbox_id,
        edge_id: edge_id.to_string(),
        project_id: manifest.project_id.clone(),
        backend: manifest.backend,
        snapshot_kind,
        parent_snapshot_id: manifest.parent_snapshot_id.clone(),
        mem_size_bytes: manifest.mem_size_bytes,
        dirty_bytes: manifest.dirty_bytes,
        memory_limit_mb: manifest.memory_limit_mb,
        cpu_cores_limit: manifest.vcpus,
        created_at_ms: manifest.created_at_ms,
        labels: manifest.labels.clone(),
    }
}

impl FirecrackerInstance {
    /// Pause Firecracker MicroVM, taking an incremental `Diff` or `Full` snapshot and
    /// terminating the VMM process to reclaim host RAM.
    pub async fn pause(&self) -> ApiResult<PauseMetrics> {
        let _lifecycle = self.lifecycle_lock.lock().await;
        self.pause_locked(PauseCaptureMode::Auto).await
    }

    pub(crate) async fn pause_locked(&self, mode: PauseCaptureMode) -> ApiResult<PauseMetrics> {
        let mut run_guard = self.running.lock().await;
        let Some(fc) = run_guard.take() else {
            if let Some(existing) = self.snapshot.lock().await.as_ref() {
                return Ok(PauseMetrics {
                    snapshot_kind: Some(existing.last_kind.clone()),
                    snapshot_bytes: existing.mem_size_bytes,
                    dirty_bytes: existing.last_dirty_bytes,
                    ..Default::default()
                });
            }
            return Err(ApiError::sandbox_failed(
                "Firecracker MicroVM is not running",
            ));
        };

        let cg_before = self.cgroup_leaf.memory_current().unwrap_or(0);
        let rss_before = read_proc_rss_bytes(fc.pid);

        let gen = self.snap_seq.fetch_add(1, Ordering::Relaxed) + 1;
        let host_snap_path = self.host_runtime_dir.join(format!("fc.snap.{gen}"));
        let host_mem_path = self.host_runtime_dir.join(format!("fc.mem.{gen}"));

        let take_diff = match mode {
            PauseCaptureMode::ForceFull => false,
            PauseCaptureMode::Auto => {
                if !self.snapshot_cfg.enable_diff_snapshots {
                    false
                } else {
                    let snap_guard = self.snapshot.lock().await;
                    snap_guard.as_ref().is_some_and(|prev| {
                        prev.chain.depth() < self.snapshot_cfg.max_diff_chain_depth
                            && prev.chain.validate().is_ok()
                    })
                }
            }
        };
        let fc_snap_type = if take_diff { "Diff" } else { "Full" };
        let kind_str = if take_diff {
            SNAPSHOT_KIND_DIFF
        } else {
            SNAPSHOT_KIND_FULL
        };

        let api_sock = self.current_api_sock_path();
        let vsock_uds = self.current_vsock_uds_path();

        let (fc_write_snap_host, fc_write_mem_host, fc_req_snap_path, fc_req_mem_path) =
            if let Some(ref jail) = fc.jail_root {
                let rel_dir = format!("snap-save-{gen}");
                match jail.prepare_snapshot_dir(&rel_dir) {
                    Ok((host_dir, jail_dir)) => (
                        host_dir.join("vm.snap"),
                        host_dir.join("vm.mem"),
                        jail_dir.join("vm.snap"),
                        jail_dir.join("vm.mem"),
                    ),
                    Err(e) => {
                        fc.shutdown_cleanly().await;
                        return Err(e);
                    }
                }
            } else {
                (
                    host_snap_path.clone(),
                    host_mem_path.clone(),
                    host_snap_path.clone(),
                    host_mem_path.clone(),
                )
            };

        let is_jailed = fc.jail_root.is_some();
        let snap_res: ApiResult<(u64, u64)> = async {
            fc_expect_2xx(&api_sock, "PATCH", "/vm", json!({ "state": "Paused" })).await?;

            fc_expect_2xx(
                &api_sock,
                "PUT",
                "/snapshot/create",
                json!({
                    "snapshot_type": fc_snap_type,
                    "snapshot_path": fc_req_snap_path,
                    "mem_file_path": fc_req_mem_path,
                    "sync_snapshot_files": false
                }),
            )
            .await?;

            let w_snap = fc_write_snap_host.clone();
            let w_mem = fc_write_mem_host.clone();
            let h_snap = host_snap_path.clone();
            let h_mem = host_mem_path.clone();
            tokio::task::spawn_blocking(move || -> ApiResult<(u64, u64)> {
                if is_jailed {
                    persist_file_from_jail(&w_snap, &h_snap)?;
                    persist_file_from_jail(&w_mem, &h_mem)?;
                }
                let _ = fs::set_permissions(&h_snap, fs::Permissions::from_mode(0o644));
                let _ = fs::set_permissions(&h_mem, fs::Permissions::from_mode(0o644));

                let sparse_stats = measure_sparse_mem_file(&h_mem).unwrap_or_default();
                let logical_bytes = sparse_stats
                    .logical_bytes
                    .max(fs::metadata(&h_mem).map(|m| m.len()).unwrap_or(0));
                let dirty_bytes = if take_diff {
                    sparse_stats.data_bytes
                } else {
                    sparse_stats.data_bytes.min(logical_bytes)
                };
                Ok((logical_bytes, dirty_bytes))
            })
            .await
            .map_err(|e| ApiError::internal(format!("snapshot persist task panicked: {e}")))?
        }
        .await;

        fc.shutdown_cleanly().await;
        if !self.use_jailer {
            let _ = fs::remove_file(&api_sock);
            let _ = fs::remove_file(&vsock_uds);
        }

        let (logical_bytes, dirty_bytes) = match snap_res {
            Ok(v) => v,
            Err(e) => {
                let _ = fs::remove_file(&host_snap_path);
                let _ = fs::remove_file(&host_mem_path);
                return Err(e);
            }
        };

        let mut snap_guard = self.snapshot.lock().await;
        if take_diff {
            if let Some(prev) = snap_guard.as_mut() {
                let old_snap_state = std::mem::replace(&mut prev.snap_path, host_snap_path);
                let _ = fs::remove_file(old_snap_state);
                if let Some(stale_merged) = prev.merged_file_cache.take() {
                    let _ = fs::remove_file(stale_merged);
                }
                prev.chain.push_diff(host_mem_path);
                prev.last_kind = kind_str.to_string();
                prev.mem_size_bytes = logical_bytes;
                prev.last_dirty_bytes = dirty_bytes;
            } else {
                let full_epoch = self.full_epoch_seq.fetch_add(1, Ordering::Relaxed) + 1;
                *snap_guard = Some(ActiveSnapshot {
                    full_epoch,
                    snap_path: host_snap_path,
                    chain: DiffSnapshotChain::new(host_mem_path, Vec::new()),
                    last_kind: SNAPSHOT_KIND_FULL.to_string(),
                    mem_size_bytes: logical_bytes,
                    last_dirty_bytes: dirty_bytes,
                    merged_file_cache: None,
                });
            }
        } else {
            let full_epoch = self.full_epoch_seq.fetch_add(1, Ordering::Relaxed) + 1;
            let new_active = ActiveSnapshot {
                full_epoch,
                snap_path: host_snap_path,
                chain: DiffSnapshotChain::new(host_mem_path, Vec::new()),
                last_kind: SNAPSHOT_KIND_FULL.to_string(),
                mem_size_bytes: logical_bytes,
                last_dirty_bytes: dirty_bytes,
                merged_file_cache: None,
            };
            if let Some(prev) = snap_guard.replace(new_active) {
                let _ = tokio::task::spawn_blocking(move || prev.remove_local_files()).await;
            }
        }

        let cg_after = self.cgroup_leaf.memory_current().unwrap_or(0);
        let reclaimed = cg_before.saturating_sub(cg_after).max(rss_before);

        Ok(PauseMetrics {
            reclaimed_bytes: reclaimed,
            cgroup_reclaimed_bytes: reclaimed,
            advised_vma_bytes: 0,
            snapshot_kind: Some(kind_str.to_string()),
            snapshot_bytes: logical_bytes,
            dirty_bytes,
        })
    }

    /// Resume Firecracker MicroVM using automatic restore mode (`Uffd` with `File` fallback).
    pub async fn resume(&self, firecracker_bin: &Path) -> ApiResult<ResumeMetrics> {
        self.resume_with_mode(firecracker_bin, SnapshotRestoreMode::Auto)
            .await
    }

    /// Resume Firecracker MicroVM with an explicit [`SnapshotRestoreMode`] (`Auto`, `Uffd`, or `File`).
    pub async fn resume_with_mode(
        &self,
        firecracker_bin: &Path,
        restore_mode: SnapshotRestoreMode,
    ) -> ApiResult<ResumeMetrics> {
        let _lifecycle = self.lifecycle_lock.lock().await;
        self.resume_locked(firecracker_bin, restore_mode).await
    }

    pub(crate) async fn resume_locked(
        &self,
        firecracker_bin: &Path,
        restore_mode: SnapshotRestoreMode,
    ) -> ApiResult<ResumeMetrics> {
        let started = Instant::now();
        let mut run_guard = self.running.lock().await;
        if run_guard.is_some() {
            return Ok(ResumeMetrics::default());
        }

        let snap =
            self.snapshot.lock().await.clone().ok_or_else(|| {
                ApiError::sandbox_failed("cannot resume MicroVM: no saved snapshot")
            })?;
        snap.chain.validate()?;

        let want_uffd = should_attempt_uffd(restore_mode, &self.snapshot_cfg, self.use_jailer);
        let mut used_uffd = false;
        let mut running_opt: Option<RunningFc> = None;

        if want_uffd {
            match self
                .launch_and_load_snapshot(
                    firecracker_bin,
                    &snap.snap_path,
                    &snap.chain,
                    true,
                    false,
                    None,
                    10_000,
                )
                .await
            {
                Ok(fc) => {
                    used_uffd = true;
                    running_opt = Some(fc);
                }
                Err(uffd_err) => {
                    if restore_mode == SnapshotRestoreMode::Uffd {
                        return Err(uffd_err);
                    }
                    tracing::warn!(
                        sandbox_id = %self.sandbox_id,
                        jailed = self.use_jailer,
                        error = %uffd_err,
                        "UFFD snapshot restore failed in Auto mode; falling back to File backend"
                    );
                }
            }
        }

        let fc = match running_opt {
            Some(fc) => fc,
            None => {
                let file_chain = self.materialize_file_chain_if_needed(&snap).await?;
                self.launch_and_load_snapshot(
                    firecracker_bin,
                    &snap.snap_path,
                    &file_chain,
                    false,
                    false,
                    None,
                    10_000,
                )
                .await?
            }
        };

        let (prefetched_bytes, uffd_faults_served, restore_mode_label) = if used_uffd {
            let m = fc
                .uffd_server
                .as_ref()
                .map(UffdServer::metrics_snapshot)
                .unwrap_or_default();
            let served_bytes = m
                .bytes_copied
                .saturating_add(m.zero_pages_served.saturating_mul(4096))
                .max(if m.faults_served > 0 { 4096 } else { 0 });
            (
                served_bytes.max(1),
                m.faults_served,
                Some("uffd".to_string()),
            )
        } else {
            (snap.mem_size_bytes.max(1), 0, Some("file".to_string()))
        };

        *run_guard = Some(fc);
        Ok(ResumeMetrics {
            prefetched_bytes,
            duration_ms: started.elapsed().as_millis() as u64,
            restore_mode: restore_mode_label,
            uffd_faults_served,
        })
    }

    async fn materialize_file_chain_if_needed(
        &self,
        snap: &ActiveSnapshot,
    ) -> ApiResult<DiffSnapshotChain> {
        if snap.chain.diff_mems.is_empty() {
            return Ok(snap.chain.clone());
        }
        if let Some(ref existing_merged) = snap.merged_file_cache {
            if existing_merged.is_file() {
                return Ok(DiffSnapshotChain::new(existing_merged.clone(), Vec::new()));
            }
        }
        let gen = self.snap_seq.fetch_add(1, Ordering::Relaxed) + 1;
        let merged_path = self.host_runtime_dir.join(format!("fc.merged.{gen}.mem"));
        let chain_clone = snap.chain.clone();
        let merged_clone = merged_path.clone();
        tokio::task::spawn_blocking(move || -> ApiResult<()> {
            chain_clone.merge_into(&merged_clone)?;
            let _ = fs::set_permissions(&merged_clone, fs::Permissions::from_mode(0o644));
            Ok(())
        })
        .await
        .map_err(|e| ApiError::internal(format!("DiffChain merge task panicked: {e}")))??;

        if let Some(active) = self.snapshot.lock().await.as_mut() {
            if active.full_epoch == snap.full_epoch {
                active.merged_file_cache = Some(merged_path.clone());
            }
        }
        Ok(DiffSnapshotChain::new(merged_path, Vec::new()))
    }
}

fn persist_file_from_jail(src: &Path, dst: &Path) -> ApiResult<()> {
    if let Some(parent) = dst.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| {
                ApiError::internal(format!("failed creating {}: {e}", parent.display()))
            })?;
        }
    }
    match fs::rename(src, dst) {
        Ok(()) => Ok(()),
        Err(err) if err.raw_os_error() == Some(libc::EXDEV) => {
            clone_file_cow_sparse(src, dst).map_err(|e| {
                ApiError::internal(format!(
                    "failed cross-FS persisting jail snapshot {} -> {}: {e}",
                    src.display(),
                    dst.display()
                ))
            })?;
            let _ = fs::remove_file(src);
            Ok(())
        }
        Err(err) => Err(ApiError::internal(format!(
            "failed moving jail snapshot {} -> {}: {err}",
            src.display(),
            dst.display()
        ))),
    }
}
