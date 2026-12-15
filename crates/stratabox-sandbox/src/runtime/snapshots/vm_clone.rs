//! `MicroVm` & `FullVm` snapshot capture, CoW disk clone, and cold-node UFFD restore helpers.

use super::{
    materialize_remote_into_store, resolve_new_snapshot_id, write_upper_files_b64,
    ContainerSnapshotSidecar,
};
use crate::firecracker::{
    clone_firecracker_from_remote_chunks_with_telemetry, manifest_to_snapshot_info,
    snapshot_disk_to_template,
};
use crate::runtime::{LinuxSandboxRuntime, ManagedQemuVm, ManagedSandbox};
use crate::uffd::{
    clone_disk_cow, clone_file_cow_sparse, SnapshotTemplateManifest, SnapshotTemplateStore,
    SNAPSHOT_KIND_FULL,
};
use crate::vm::spawn_kvm_vm_sandbox_with_allowlist;
use parking_lot::Mutex;
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::models::{
    BackendKind, CreateSnapshotRequest, SnapshotChunkManifest, SnapshotInfo,
};
use stratabox_proto::now_epoch_ms;
use stratabox_proto::traits::{
    MountedRootfs, RemoteChunkFetcher, SandboxSpawnSpec, SpawnedSandbox,
};

impl LinuxSandboxRuntime {
    pub(in crate::runtime) async fn create_fullvm_snapshot(
        &self,
        mv: &Arc<ManagedQemuVm>,
        store: &SnapshotTemplateStore,
        req: &CreateSnapshotRequest,
    ) -> ApiResult<SnapshotInfo> {
        let snapshot_id = resolve_new_snapshot_id(store, req.snapshot_id.as_deref())?;
        if !mv.instance.is_alive().await {
            return Err(ApiError::sandbox_failed("cannot snapshot dead FullVm"));
        }

        let was_running = mv.instance.current_pid().is_some();
        if was_running {
            mv.instance.pause().await?;
        }

        let template_dir = store.prepare_template_dir(&snapshot_id)?;
        let state_src = mv.instance.state_snapshot_path.clone();
        let rw_src = mv
            .instance
            .disk_overlay_path
            .clone()
            .or_else(|| mv.rootfs.writable_block_dev.clone());
        let dk_src = mv.rootfs.docker_block_dev.clone();
        let pmem_files = mv.rootfs.pmem_layer_files.clone();
        let pmem_blobs = mv.rootfs.pmem_layer_blobs.clone();
        let sbx_id_str = mv.spec.sandbox_id.to_string();
        let project_id = mv.spec.request.project_id.clone().filter(|s| !s.is_empty());
        let mem_mb = mv.spec.request.memory_limit_mb;
        let vcpus = mv.spec.request.effective_cpu_cores_ceil();
        let vsock_port = mv.instance.vsock_port;
        let labels = req.labels.clone();
        let store_c = store.clone();
        let snap_id_c = snapshot_id.clone();

        let export_res =
            tokio::task::spawn_blocking(move || -> ApiResult<SnapshotTemplateManifest> {
                let dst_state = template_dir.join("qemu.state");
                if state_src.is_file() {
                    clone_file_cow_sparse(&state_src, &dst_state)
                        .map_err(|e| ApiError::internal(e.to_string()))?;
                } else {
                    fs::write(&dst_state, b"qemu-disk-snap")
                        .map_err(|e| ApiError::internal(e.to_string()))?;
                }
                let rw_tpl = match rw_src {
                    Some(ref src) if src.exists() => {
                        let dst = template_dir.join("rwdisk.ext4");
                        snapshot_disk_to_template(src, &dst)?;
                        Some(dst)
                    }
                    _ => None,
                };
                let dk_tpl = match dk_src {
                    Some(ref src) if src.exists() => {
                        let dst = template_dir.join("dockerdisk.ext4");
                        snapshot_disk_to_template(src, &dst)?;
                        Some(dst)
                    }
                    _ => None,
                };

                let manifest = SnapshotTemplateManifest {
                    snapshot_id: snap_id_c,
                    source_sandbox_id: sbx_id_str,
                    project_id,
                    backend: BackendKind::FullVm,
                    snapshot_kind: SNAPSHOT_KIND_FULL.to_string(),
                    parent_snapshot_id: None,
                    snap_state_file: dst_state.clone(),
                    base_mem_file: dst_state,
                    diff_mem_files: Vec::new(),
                    memory_limit_mb: mem_mb,
                    vcpus,
                    mem_size_bytes: mem_mb.saturating_mul(1024 * 1024),
                    dirty_bytes: mem_mb.saturating_mul(1024 * 1024),
                    pmem_layer_files: pmem_files,
                    pmem_layer_blobs: pmem_blobs,
                    staged_pmem_backings: Vec::new(),
                    staged_ro_drive_backings: Vec::new(),
                    rw_disk_template: rw_tpl,
                    docker_disk_template: dk_tpl,
                    has_tap: true,
                    guest_mac: None,
                    guest_ip: None,
                    host_ip: None,
                    vsock_port,
                    created_at_ms: now_epoch_ms(),
                    labels,
                };
                store_c.save_manifest(&manifest)?;
                Ok(manifest)
            })
            .await
            .map_err(|e| ApiError::internal(e.to_string()));

        if was_running && req.keep_running {
            let _ = mv.instance.resume(&self.config.qemu_binary_path).await;
            Self::refresh_qemu_runtime_meta(
                &mv.instance,
                &mv.rootfs,
                mv.restore_mode.as_deref(),
            );
        }

        let manifest = export_res??;
        *mv.last_snapshot_id.lock() = Some(snapshot_id);
        Ok(manifest_to_snapshot_info(&manifest, &self.config.edge_id))
    }

    pub(in crate::runtime) async fn clone_fullvm_from_manifest(
        &self,
        spec: &SandboxSpawnSpec,
        manifest: &SnapshotTemplateManifest,
        restore_mode_label: &str,
    ) -> ApiResult<SpawnedSandbox> {
        let agent_bin = self.resolve_agent_binary()?;
        let allowlist = self.effective_vm_image_allowlist_dirs();
        let host_rt = spec.host_runtime_dir.clone();
        let rw_tpl = manifest.rw_disk_template.clone();
        let dk_tpl = manifest.docker_disk_template.clone();
        let pmem_files = manifest.pmem_layer_files.clone();
        let pmem_blobs = manifest.pmem_layer_blobs.clone();
        let sid = spec.sandbox_id.clone();

        let rootfs = tokio::task::spawn_blocking(move || -> ApiResult<MountedRootfs> {
            fs::create_dir_all(&host_rt).map_err(|e| ApiError::internal(e.to_string()))?;
            let rw_dst = match rw_tpl {
                Some(ref src) if src.is_file() => {
                    let dst = host_rt.join("rwdisk.ext4");
                    clone_disk_cow(src, &dst).map_err(|e| ApiError::internal(e.to_string()))?;
                    Some(dst)
                }
                _ => None,
            };
            let dk_dst = match dk_tpl {
                Some(ref src) if src.is_file() => {
                    let dst = host_rt.join("dockerdisk.ext4");
                    clone_disk_cow(src, &dst).map_err(|e| ApiError::internal(e.to_string()))?;
                    Some(dst)
                }
                _ => None,
            };
            let empty_dir = host_rt.join("vm_rootfs");
            fs::create_dir_all(&empty_dir).map_err(|e| ApiError::internal(e.to_string()))?;
            Ok(MountedRootfs {
                sandbox_id: sid,
                merged_dir: empty_dir.clone(),
                upper_dir: empty_dir.clone(),
                work_dir: empty_dir,
                lower_dirs: Vec::new(),
                pmem_layer_files: pmem_files,
                pmem_layer_blobs: pmem_blobs,
                writable_block_dev: rw_dst,
                docker_block_dev: dk_dst,
            })
        })
        .await
        .map_err(|e| ApiError::internal(e.to_string()))??;

        let mut eff_spec = spec.clone();
        eff_spec.request.backend = BackendKind::FullVm;
        eff_spec.request.memory_limit_mb = manifest.memory_limit_mb;
        eff_spec.request.cpu_cores_limit = manifest.vcpus.max(1);

        let (spawned, vm_inst) = spawn_kvm_vm_sandbox_with_allowlist(
            &eff_spec,
            &rootfs,
            &self.cgroup_mgr,
            &self.config.service_registry,
            &self.config.qemu_binary_path,
            &self.config.vm_kernel_path,
            &agent_bin,
            self.config.vm_boot_timeout_ms,
            &allowlist,
        )
        .await?;
        Self::refresh_qemu_runtime_meta(&vm_inst, &rootfs, Some(restore_mode_label));

        self.sandboxes.insert(
            spec.sandbox_id.clone(),
            ManagedSandbox::QemuVm(Arc::new(ManagedQemuVm {
                instance: Arc::new(vm_inst),
                spec: eff_spec,
                rootfs,
                last_snapshot_id: Mutex::new(Some(manifest.snapshot_id.clone())),
                restore_mode: Some(restore_mode_label.to_string()),
            })),
        );
        Ok(spawned)
    }

    pub(in crate::runtime) async fn clone_from_remote_manifest_uffd_inner(
        &self,
        spec: &SandboxSpawnSpec,
        manifest: &SnapshotChunkManifest,
        chunk_fetcher: Arc<dyn RemoteChunkFetcher>,
    ) -> ApiResult<SpawnedSandbox> {
        match manifest.info.backend {
            BackendKind::MicroVm => {
                let cache_dir = self
                    .snapshot_store_dir
                    .join(".uffd-chunk-cache")
                    .join(&manifest.info.snapshot_id);
                let (spawned, fc_inst) = clone_firecracker_from_remote_chunks_with_telemetry(
                    spec,
                    manifest,
                    chunk_fetcher,
                    Some(cache_dir),
                    &self.cgroup_mgr,
                    &self.config.service_registry,
                    &self.config.firecracker_binary_path,
                    self.config.vm_boot_timeout_ms,
                    &self.config.firecracker_jailer,
                    &self.config.firecracker_snapshots,
                    Some(Arc::clone(&self.uffd_telemetry)),
                )
                .await?;
                Self::refresh_fc_runtime_meta(&fc_inst);
                self.sandboxes.insert(
                    spec.sandbox_id.clone(),
                    ManagedSandbox::Firecracker(Arc::new(fc_inst)),
                );
                Ok(spawned)
            }
            BackendKind::Container => {
                // Pull initial chunk to validate remote availability, decode upper_files_b64, and boot.
                if let Some(first) = manifest.chunks.first() {
                    let _ = chunk_fetcher
                        .fetch_range(
                            &manifest.info.snapshot_id,
                            "mem.blob",
                            first.blob_offset,
                            u64::from(first.len),
                        )
                        .await?;
                }
                let temp_upper = spec.host_runtime_dir.join("remote_upper_tpl");
                write_upper_files_b64(&manifest.upper_files_b64, &temp_upper)?;
                let sidecar = ContainerSnapshotSidecar {
                    upper_template_dir: temp_upper,
                    lower_dirs: manifest.lower_dirs.iter().map(PathBuf::from).collect(),
                    criu_images_dir: None,
                    init_user: None,
                    env: BTreeMap::new(),
                };
                self.clone_container_with_sidecar(
                    spec,
                    &manifest.info.snapshot_id,
                    &sidecar,
                    "uffd",
                )
                .await
            }
            BackendKind::FullVm => {
                let _ = materialize_remote_into_store(
                    &self.snapshot_store_dir,
                    manifest,
                    chunk_fetcher,
                )
                .await?;
                let store = SnapshotTemplateStore::new(&self.snapshot_store_dir)?;
                let local_m = store.get_manifest(&manifest.info.snapshot_id)?;
                self.clone_fullvm_from_manifest(spec, &local_m, "uffd")
                    .await
            }
            BackendKind::FnCall => Err(ApiError::invalid_argument(
                "FnCall does not support stateful snapshots",
            )),
        }
    }
}
