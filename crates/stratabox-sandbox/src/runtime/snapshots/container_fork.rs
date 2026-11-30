//! `Container` CoW snapshot capture, sidecar hydration, and forked container spawning.

use super::rootfs_cow::{
    copy_dir_cow_recursive, prepare_forked_container_rootfs, try_criu_checkpoint,
};
use super::{
    load_container_sidecar, resolve_new_snapshot_id, save_container_sidecar,
    ContainerSnapshotSidecar,
};
use crate::container::spawn_container_sandbox;
use crate::firecracker::manifest_to_snapshot_info;
use crate::runtime::reattach::{
    write_linux_runtime_meta_best_effort, PersistedLinuxRuntimeMeta, PersistedVethMeta,
    ReattachedContainer,
};
use crate::runtime::{LinuxSandboxRuntime, ManagedContainer, ManagedSandbox};
use crate::uffd::{
    SnapshotTemplateManifest, SnapshotTemplateStore, SNAPSHOT_KIND_DIFF, SNAPSHOT_KIND_FULL,
};
use parking_lot::Mutex;
use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::sync::Arc;
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::models::{BackendKind, CreateSnapshotRequest, SnapshotInfo, SnapshotKind};
use stratabox_proto::now_epoch_ms;
use stratabox_proto::traits::{MountedRootfs, SandboxSpawnSpec, SpawnedSandbox};

struct ContainerSnapshotInputs {
    snapshot_id: String,
    src_dir: PathBuf,
    is_standalone_merged: bool,
    lower_dirs: Vec<PathBuf>,
    container_pid: u32,
    parent_snap_id: Option<String>,
    effective_kind: &'static str,
    sbx_id_str: String,
    mem_mb: u64,
    vcpus: u32,
    init_user: String,
    env_map: BTreeMap<String, String>,
    labels: BTreeMap<String, String>,
}

fn persist_container_snapshot_blocking(
    store: SnapshotTemplateStore,
    template_dir: PathBuf,
    inputs: ContainerSnapshotInputs,
) -> ApiResult<SnapshotTemplateManifest> {
    let upper_tpl_dir = template_dir.join("upper_template");
    let criu_dir = template_dir.join("criu");
    let copied_bytes =
        copy_dir_cow_recursive(&inputs.src_dir, &upper_tpl_dir, inputs.is_standalone_merged)?;
    let criu_images_dir = try_criu_checkpoint(inputs.container_pid, &criu_dir);

    let dummy_state = template_dir.join("container.snap");
    fs::write(&dummy_state, b"container-v1").map_err(|e| ApiError::internal(e.to_string()))?;
    let dummy_mem = template_dir.join("container.mem");
    fs::write(&dummy_mem, b"container-cow").map_err(|e| ApiError::internal(e.to_string()))?;

    save_container_sidecar(
        &template_dir,
        &ContainerSnapshotSidecar {
            upper_template_dir: upper_tpl_dir,
            lower_dirs: inputs.lower_dirs,
            criu_images_dir,
            init_user: Some(inputs.init_user),
            env: inputs.env_map,
        },
    )?;

    let manifest = SnapshotTemplateManifest {
        snapshot_id: inputs.snapshot_id,
        source_sandbox_id: inputs.sbx_id_str,
        project_id: None,
        backend: BackendKind::Container,
        snapshot_kind: inputs.effective_kind.to_string(),
        parent_snapshot_id: inputs.parent_snap_id,
        snap_state_file: dummy_state,
        base_mem_file: dummy_mem,
        diff_mem_files: Vec::new(),
        memory_limit_mb: inputs.mem_mb,
        vcpus: inputs.vcpus,
        mem_size_bytes: inputs.mem_mb.saturating_mul(1024 * 1024),
        dirty_bytes: copied_bytes,
        pmem_layer_files: Vec::new(),
        pmem_layer_blobs: Vec::new(),
        staged_pmem_backings: Vec::new(),
        staged_ro_drive_backings: Vec::new(),
        rw_disk_template: None,
        docker_disk_template: None,
        has_tap: false,
        guest_mac: None,
        guest_ip: None,
        host_ip: None,
        vsock_port: 0,
        created_at_ms: now_epoch_ms(),
        labels: inputs.labels,
    };
    store.save_manifest(&manifest)?;
    Ok(manifest)
}

impl LinuxSandboxRuntime {
    pub(in crate::runtime) async fn create_container_snapshot(
        &self,
        mc: &Arc<ManagedContainer>,
        store: &SnapshotTemplateStore,
        req: &CreateSnapshotRequest,
    ) -> ApiResult<SnapshotInfo> {
        let snapshot_id = resolve_new_snapshot_id(store, req.snapshot_id.as_deref())?;
        if !mc.instance.is_alive() {
            return Err(ApiError::sandbox_failed("cannot snapshot dead container"));
        }

        let was_paused = mc.instance.paused_state.lock().is_some();
        if !was_paused {
            let c_pause = Arc::clone(&mc.instance);
            tokio::task::spawn_blocking(move || c_pause.pause())
                .await
                .map_err(|e| ApiError::internal(e.to_string()))??;
        }

        let template_dir = store.prepare_template_dir(&snapshot_id)?;
        let parent_snap_id = if req.snapshot_kind == SnapshotKind::Diff {
            mc.last_snapshot_id.lock().clone()
        } else {
            None
        };
        let effective_kind = if req.snapshot_kind == SnapshotKind::Diff && parent_snap_id.is_some()
        {
            SNAPSHOT_KIND_DIFF
        } else {
            SNAPSHOT_KIND_FULL
        };
        let inputs = ContainerSnapshotInputs {
            snapshot_id: snapshot_id.clone(),
            src_dir: if !mc.rootfs.lower_dirs.is_empty() {
                mc.rootfs.upper_dir.clone()
            } else {
                mc.rootfs.merged_dir.clone()
            },
            is_standalone_merged: mc.rootfs.lower_dirs.is_empty(),
            lower_dirs: mc.rootfs.lower_dirs.clone(),
            container_pid: mc.instance.pid,
            parent_snap_id,
            effective_kind,
            sbx_id_str: mc.spec.sandbox_id.to_string(),
            mem_mb: mc.spec.request.memory_limit_mb,
            vcpus: mc.spec.request.effective_cpu_cores_ceil(),
            init_user: mc.spec.request.init_user.clone(),
            env_map: mc.spec.request.env.clone(),
            labels: req.labels.clone(),
        };
        let store_c = store.clone();

        let copy_res = tokio::task::spawn_blocking(move || {
            persist_container_snapshot_blocking(store_c, template_dir, inputs)
        })
        .await
        .map_err(|e| ApiError::internal(e.to_string()));

        if !was_paused && req.keep_running {
            let c_res = Arc::clone(&mc.instance);
            let _ = tokio::task::spawn_blocking(move || c_res.resume()).await;
        }

        let manifest = match copy_res {
            Ok(Ok(m)) => m,
            Ok(Err(e)) | Err(e) => {
                let _ = fs::remove_dir_all(store.template_dir(&snapshot_id).unwrap_or_default());
                return Err(e);
            }
        };

        *mc.last_snapshot_id.lock() = Some(snapshot_id);
        Ok(manifest_to_snapshot_info(&manifest, &self.config.edge_id))
    }

    pub(in crate::runtime) async fn create_reattached_container_snapshot(
        &self,
        rc: &Arc<ReattachedContainer>,
        store: &SnapshotTemplateStore,
        req: &CreateSnapshotRequest,
    ) -> ApiResult<SnapshotInfo> {
        let snapshot_id = resolve_new_snapshot_id(store, req.snapshot_id.as_deref())?;
        if !rc.is_alive() {
            return Err(ApiError::sandbox_failed(
                "cannot snapshot dead reattached container",
            ));
        }

        let was_paused = rc.paused_state.lock().is_some();
        if !was_paused {
            let c_pause = Arc::clone(rc);
            tokio::task::spawn_blocking(move || c_pause.pause())
                .await
                .map_err(|e| ApiError::internal(e.to_string()))??;
        }

        let template_dir = store.prepare_template_dir(&snapshot_id)?;
        let parent_snap_id = if req.snapshot_kind == SnapshotKind::Diff {
            rc.last_snapshot_id.lock().clone()
        } else {
            None
        };
        let effective_kind = if req.snapshot_kind == SnapshotKind::Diff && parent_snap_id.is_some()
        {
            SNAPSHOT_KIND_DIFF
        } else {
            SNAPSHOT_KIND_FULL
        };
        let inputs = ContainerSnapshotInputs {
            snapshot_id: snapshot_id.clone(),
            src_dir: if !rc.rootfs.lower_dirs.is_empty() {
                rc.rootfs.upper_dir.clone()
            } else {
                rc.rootfs.merged_dir.clone()
            },
            is_standalone_merged: rc.rootfs.lower_dirs.is_empty(),
            lower_dirs: rc.rootfs.lower_dirs.clone(),
            container_pid: rc.pid,
            parent_snap_id,
            effective_kind,
            sbx_id_str: rc.spec.sandbox_id.to_string(),
            mem_mb: rc.spec.request.memory_limit_mb,
            vcpus: rc.spec.request.effective_cpu_cores_ceil(),
            init_user: rc.spec.request.init_user.clone(),
            env_map: rc.spec.request.env.clone(),
            labels: req.labels.clone(),
        };
        let store_c = store.clone();

        let copy_res = tokio::task::spawn_blocking(move || {
            persist_container_snapshot_blocking(store_c, template_dir, inputs)
        })
        .await
        .map_err(|e| ApiError::internal(e.to_string()));

        if !was_paused && req.keep_running {
            let c_res = Arc::clone(rc);
            let _ = tokio::task::spawn_blocking(move || c_res.resume()).await;
        }

        let manifest = match copy_res {
            Ok(Ok(m)) => m,
            Ok(Err(e)) | Err(e) => {
                let _ = fs::remove_dir_all(store.template_dir(&snapshot_id).unwrap_or_default());
                return Err(e);
            }
        };

        *rc.last_snapshot_id.lock() = Some(snapshot_id);
        Ok(manifest_to_snapshot_info(&manifest, &self.config.edge_id))
    }

    pub(in crate::runtime) async fn clone_container_from_manifest(
        &self,
        spec: &SandboxSpawnSpec,
        manifest: &SnapshotTemplateManifest,
        restore_mode_label: &str,
    ) -> ApiResult<SpawnedSandbox> {
        let tpl_dir = self.snapshot_store_dir.join(&manifest.snapshot_id);
        let sidecar = load_container_sidecar(&tpl_dir)?;
        self.clone_container_with_sidecar(spec, &manifest.snapshot_id, &sidecar, restore_mode_label)
            .await
    }

    pub(in crate::runtime) async fn clone_container_with_sidecar(
        &self,
        spec: &SandboxSpawnSpec,
        snapshot_id: &str,
        sidecar: &ContainerSnapshotSidecar,
        restore_mode_label: &str,
    ) -> ApiResult<SpawnedSandbox> {
        let agent_bin = self.resolve_agent_binary()?;
        let upper_tpl = sidecar.upper_template_dir.clone();
        let lower_dirs = sidecar.lower_dirs.clone();
        let host_rt = spec.host_runtime_dir.clone();
        let sandbox_id = spec.sandbox_id.clone();

        let (rootfs, overlay_mp, fork_dir) = tokio::task::spawn_blocking(
            move || -> ApiResult<(MountedRootfs, Option<PathBuf>, PathBuf)> {
                prepare_forked_container_rootfs(&sandbox_id, &host_rt, &upper_tpl, &lower_dirs)
            },
        )
        .await
        .map_err(|e| ApiError::internal(e.to_string()))??;

        let mut eff_spec = spec.clone();
        eff_spec.request.backend = BackendKind::Container;
        if let Some(ref user) = sidecar.init_user {
            if eff_spec.request.init_user == "root" && user != "root" {
                eff_spec.request.init_user = user.clone();
            }
        }
        const L7_MANAGED_ENV_KEYS: &[&str] = &[
            "PIP_INDEX_URL",
            "UV_INDEX_URL",
            "NPM_CONFIG_REGISTRY",
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "http_proxy",
            "https_proxy",
            "NO_PROXY",
            "no_proxy",
        ];
        let parent_had_l7_token = sidecar.env.iter().any(|(k, v)| {
            L7_MANAGED_ENV_KEYS.contains(&k.as_str())
                && (v.contains("/l7/") || v.contains("://sbx:"))
        });
        for (k, v) in &sidecar.env {
            // Never copy a parent's L7 capability token env into a cloned/forked child:
            // if the child has L7 policy, `EdgeDaemon` has already injected the child's own
            // independent capability token into `eff_spec.request.env`; otherwise, copying the
            // parent's token would break once the parent sandbox stops.
            if parent_had_l7_token && L7_MANAGED_ENV_KEYS.contains(&k.as_str()) {
                continue;
            }
            eff_spec
                .request
                .env
                .entry(k.clone())
                .or_insert_with(|| v.clone());
        }

        let spawn_res = spawn_container_sandbox(
            &eff_spec,
            &rootfs,
            &self.cgroup_mgr,
            &self.config.service_registry,
            &agent_bin,
            self.config.default_pids_max,
            self.config.shm_size_mb,
            self.config.enable_container_veth,
            Some(&self.gpu_allocator),
        )
        .await;

        let (spawned, instance) = match spawn_res {
            Ok(pair) => pair,
            Err(e) => {
                if let Some(ref mp) = overlay_mp {
                    if let Ok(c_mp) = CString::new(mp.as_os_str().as_bytes()) {
                        unsafe {
                            let _ = libc::umount2(c_mp.as_ptr(), libc::MNT_DETACH);
                        }
                    }
                }
                let _ = fs::remove_dir_all(&fork_dir);
                return Err(e);
            }
        };

        write_linux_runtime_meta_best_effort(
            &spec.host_runtime_dir,
            &PersistedLinuxRuntimeMeta {
                veth: instance.veth.as_ref().map(PersistedVethMeta::from),
                fork_overlay_mount: overlay_mp.clone(),
                fork_rootfs_dir: Some(fork_dir.clone()),
                ..Default::default()
            },
        );
        self.sandboxes.insert(
            spec.sandbox_id.clone(),
            ManagedSandbox::Container(Arc::new(ManagedContainer {
                instance: Arc::new(instance),
                spec: eff_spec,
                rootfs,
                fork_overlay_mount: overlay_mp,
                fork_rootfs_dir: Some(fork_dir),
                last_snapshot_id: Mutex::new(Some(snapshot_id.to_string())),
                restore_mode: Some(restore_mode_label.to_string()),
            })),
        );
        Ok(spawned)
    }
}
