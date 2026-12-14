//! Reusable cross-sandbox snapshot template export (`create_snapshot_template`) and
//! sparse writable disk snapshotting.

use super::super::{FirecrackerInstance, PauseCaptureMode, SavedTemplateAnchor, StagedBackingFile};
use super::disk_sparse::snapshot_disk_to_template_with_hints;
use super::manifest_to_snapshot_info;
use crate::uffd::{
    clone_file_cow_sparse, measure_sparse_mem_file, validate_snapshot_id, SnapshotTemplateManifest,
    SnapshotTemplateStore, SNAPSHOT_KIND_DIFF, SNAPSHOT_KIND_FULL,
};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::models::{
    BackendKind, CreateSnapshotRequest, SnapshotInfo, SnapshotKind, SnapshotRestoreMode,
    SnapshotStagedBacking,
};
use stratabox_proto::now_epoch_ms;
use uuid::Uuid;

impl FirecrackerInstance {
    /// Capture a reusable cross-sandbox snapshot template (`Full` or incremental `Diff`) into
    /// `store`, serialized under `lifecycle_lock` so concurrent `pause`/`resume`/`stop` calls
    /// cannot interleave mid-export.
    pub async fn create_snapshot_template(
        &self,
        edge_id: &str,
        firecracker_bin: &Path,
        store: &SnapshotTemplateStore,
        req: &CreateSnapshotRequest,
    ) -> ApiResult<SnapshotInfo> {
        let _lifecycle = self.lifecycle_lock.lock().await;

        let snapshot_id = match req.snapshot_id.as_deref() {
            Some(custom) => {
                let trimmed = custom.trim();
                validate_snapshot_id(trimmed)?;
                if store.manifest_path(trimmed)?.exists() {
                    return Err(ApiError::already_exists(format!(
                        "snapshot '{trimmed}' already exists"
                    )));
                }
                trimmed.to_string()
            }
            None => format!("snap-{}", &Uuid::new_v4().simple().to_string()[..12]),
        };

        let was_running = self.is_running_process().await;

        let valid_anchor: Option<SavedTemplateAnchor> = if req.snapshot_kind == SnapshotKind::Diff {
            let anchor_opt = self.template_anchor.lock().await.clone();
            match anchor_opt {
                Some(anchor) if store.get_manifest(&anchor.template_id).is_ok() => {
                    let cur_snap = self.snapshot.lock().await;
                    let chain_matches = cur_snap.as_ref().is_some_and(|s| {
                        s.full_epoch == anchor.full_epoch
                            && s.chain.depth() >= anchor.source_diff_count
                            && s.chain.depth() < self.snapshot_cfg.max_diff_chain_depth
                    });
                    if chain_matches && self.snapshot_cfg.enable_diff_snapshots {
                        Some(anchor)
                    } else {
                        None
                    }
                }
                _ => None,
            }
        } else {
            None
        };

        let capture_diff = req.snapshot_kind == SnapshotKind::Diff && valid_anchor.is_some();

        if was_running {
            let pause_mode = if capture_diff {
                PauseCaptureMode::Auto
            } else {
                PauseCaptureMode::ForceFull
            };
            self.pause_locked(pause_mode).await?;
        }

        let active =
            self.snapshot.lock().await.clone().ok_or_else(|| {
                ApiError::sandbox_failed("MicroVM has no snapshot state to export")
            })?;
        active.chain.validate()?;

        let template_dir = store.prepare_template_dir(&snapshot_id)?;
        let template_dir_c = template_dir.clone();
        let store_c = store.clone();
        let snapshot_id_c = snapshot_id.clone();
        let source_sandbox_id = self.sandbox_id.to_string();
        let project_id = self.project_id.clone().filter(|s| !s.is_empty());
        let memory_limit_mb = self.memory_limit_mb;
        let vcpus = self.vcpus;
        let pmem_layer_files: Vec<PathBuf> = self
            .pmem_backings
            .iter()
            .map(|p| p.host_path.clone())
            .collect();
        let pmem_layer_blobs: Vec<Option<PathBuf>> = self.pmem_layer_blobs.clone();
        let staged_pmem_backings: Vec<SnapshotStagedBacking> = self
            .pmem_backings
            .iter()
            .map(|b| SnapshotStagedBacking {
                jail_rel: b.jail_rel.clone(),
                host_path: b.host_path.to_string_lossy().into_owned(),
            })
            .collect();
        let staged_ro_drive_backings: Vec<SnapshotStagedBacking> = self
            .ro_drive_backings
            .iter()
            .map(|b| SnapshotStagedBacking {
                jail_rel: b.jail_rel.clone(),
                host_path: b.host_path.to_string_lossy().into_owned(),
            })
            .collect();
        let rw_disk_src = self.rw_disk_host_path.clone();
        let docker_disk_src = self.docker_disk_host_path.clone();
        let sidecar_search_dirs = collect_sidecar_search_dirs(
            &self.host_runtime_dir,
            docker_disk_src.as_deref(),
            &pmem_layer_files,
            &self.ro_drive_backings,
        );
        let has_tap = self.tap.is_some();
        let guest_mac = self.tap.as_ref().map(|t| t.guest_mac.clone());
        let guest_ip = self.tap.as_ref().map(|t| t.guest_ip.to_string());
        let host_ip = self.tap.as_ref().map(|t| t.host_ip.to_string());
        let vsock_port = self.vsock_port;
        let labels = req.labels.clone();

        let export_res: ApiResult<(SnapshotTemplateManifest, SavedTemplateAnchor)> =
            tokio::task::spawn_blocking(move || {
                let dst_snap_state = template_dir_c.join("vm.snap");
                clone_file_cow_sparse(&active.snap_path, &dst_snap_state).map_err(|e| {
                    ApiError::internal(format!(
                        "failed copying snapshot state to {}: {e}",
                        dst_snap_state.display()
                    ))
                })?;
                let _ = fs::set_permissions(&dst_snap_state, fs::Permissions::from_mode(0o444));

                let (
                    effective_kind,
                    parent_snapshot_id,
                    base_mem_file,
                    diff_mem_files,
                    dirty_bytes,
                ) = if let Some(anchor) = valid_anchor.as_ref().filter(|a| {
                    active.full_epoch == a.full_epoch && active.chain.depth() > a.source_diff_count
                }) {
                    let mut all_diffs = anchor.diff_mem_files.clone();
                    let mut new_dirty_bytes = 0u64;
                    for (idx, src_diff) in active.chain.diff_mems[anchor.source_diff_count..]
                        .iter()
                        .enumerate()
                    {
                        let dst_diff = template_dir_c.join(format!("diff-{idx}.mem"));
                        clone_file_cow_sparse(src_diff, &dst_diff).map_err(|e| {
                            ApiError::internal(format!(
                                "failed copying diff memory layer to {}: {e}",
                                dst_diff.display()
                            ))
                        })?;
                        let _ = fs::set_permissions(&dst_diff, fs::Permissions::from_mode(0o444));
                        let st = measure_sparse_mem_file(&dst_diff).unwrap_or_default();
                        new_dirty_bytes = new_dirty_bytes.saturating_add(st.data_bytes);
                        all_diffs.push(dst_diff);
                    }
                    (
                        SnapshotKind::Diff,
                        Some(anchor.template_id.clone()),
                        anchor.base_mem_file.clone(),
                        all_diffs,
                        new_dirty_bytes,
                    )
                } else {
                    let dst_base_mem = template_dir_c.join("base.mem");
                    if active.chain.diff_mems.is_empty() {
                        clone_file_cow_sparse(&active.chain.base_mem, &dst_base_mem).map_err(
                            |e| {
                                ApiError::internal(format!(
                                    "failed copying base memory file to {}: {e}",
                                    dst_base_mem.display()
                                ))
                            },
                        )?;
                    } else {
                        active.chain.merge_into(&dst_base_mem)?;
                    }
                    let _ = fs::set_permissions(&dst_base_mem, fs::Permissions::from_mode(0o444));
                    let st = measure_sparse_mem_file(&dst_base_mem).unwrap_or_default();
                    (
                        SnapshotKind::Full,
                        None,
                        dst_base_mem,
                        Vec::new(),
                        st.data_bytes,
                    )
                };

                let rw_disk_template = match &rw_disk_src {
                    Some(src_rw) if src_rw.exists() => {
                        let dst_rw = template_dir_c.join("rwdisk.ext4");
                        snapshot_disk_to_template_with_hints(
                            src_rw,
                            &dst_rw,
                            &sidecar_search_dirs,
                        )?;
                        Some(dst_rw)
                    }
                    _ => None,
                };
                let docker_disk_template = match &docker_disk_src {
                    Some(src_dk) if src_dk.exists() => {
                        let dst_dk = template_dir_c.join("dockerdisk.ext4");
                        snapshot_disk_to_template_with_hints(
                            src_dk,
                            &dst_dk,
                            &sidecar_search_dirs,
                        )?;
                        Some(dst_dk)
                    }
                    _ => None,
                };

                let created_at_ms = now_epoch_ms();
                let manifest = SnapshotTemplateManifest {
                    snapshot_id: snapshot_id_c.clone(),
                    source_sandbox_id,
                    project_id,
                    backend: BackendKind::MicroVm,
                    snapshot_kind: match effective_kind {
                        SnapshotKind::Full => SNAPSHOT_KIND_FULL.to_string(),
                        SnapshotKind::Diff => SNAPSHOT_KIND_DIFF.to_string(),
                    },
                    parent_snapshot_id,
                    snap_state_file: dst_snap_state,
                    base_mem_file: base_mem_file.clone(),
                    diff_mem_files: diff_mem_files.clone(),
                    memory_limit_mb,
                    vcpus,
                    mem_size_bytes: active.mem_size_bytes,
                    dirty_bytes,
                    pmem_layer_files,
                    pmem_layer_blobs,
                    staged_pmem_backings,
                    staged_ro_drive_backings,
                    rw_disk_template,
                    docker_disk_template,
                    has_tap,
                    guest_mac,
                    guest_ip,
                    host_ip,
                    vsock_port,
                    created_at_ms,
                    labels,
                };

                store_c.save_manifest(&manifest)?;

                let new_anchor = SavedTemplateAnchor {
                    template_id: snapshot_id_c,
                    base_mem_file,
                    diff_mem_files,
                    full_epoch: active.full_epoch,
                    source_diff_count: active.chain.depth(),
                };
                Ok((manifest, new_anchor))
            })
            .await
            .map_err(|e| ApiError::internal(format!("snapshot template export panicked: {e}")))?;

        let (manifest, new_anchor) = match export_res {
            Ok(v) => v,
            Err(e) => {
                let _ = tokio::task::spawn_blocking(move || {
                    let _ = fs::remove_dir_all(&template_dir);
                })
                .await;
                if was_running && req.keep_running {
                    let _ = self
                        .resume_locked(firecracker_bin, SnapshotRestoreMode::Auto)
                        .await;
                }
                return Err(e);
            }
        };

        *self.template_anchor.lock().await = Some(new_anchor);

        if was_running && req.keep_running {
            self.resume_locked(firecracker_bin, SnapshotRestoreMode::Auto)
                .await?;
        }

        Ok(manifest_to_snapshot_info(&manifest, edge_id))
    }
}

fn collect_sidecar_search_dirs(
    host_runtime_dir: &Path,
    docker_disk_src: Option<&Path>,
    pmem_layer_files: &[PathBuf],
    ro_drive_backings: &[StagedBackingFile],
) -> Vec<PathBuf> {
    let mut dirs = vec![host_runtime_dir.to_path_buf()];
    if let Some(dk_parent) = docker_disk_src.and_then(Path::parent) {
        if !dirs.iter().any(|d| d == dk_parent) {
            dirs.push(dk_parent.to_path_buf());
        }
    }
    let all_paths = pmem_layer_files
        .iter()
        .chain(ro_drive_backings.iter().map(|b| &b.host_path));
    for backing in all_paths {
        for anc in backing.ancestors().skip(1).take(3) {
            for cand in [anc.join("mounts/sandboxes"), anc.join("sandboxes")] {
                if cand.is_dir() && !dirs.iter().any(|d| d == &cand) {
                    dirs.push(cand);
                }
            }
        }
    }
    dirs
}
