//! Cross-sandbox CoW cloning of Firecracker `MicroVm` instances from saved snapshot templates.

mod remote;

pub use self::remote::clone_firecracker_from_remote_chunks;

use super::super::{
    FirecrackerInstance, FirecrackerSnapshotConfig, RunningFc, StagedBackingFile,
    FIRECRACKER_GUEST_CID,
};
use crate::cgroup::{CgroupLeafGuard, CgroupLimits, CgroupManager};
use crate::common::owner_lock::DirOwnerLock;
use crate::jailer::FirecrackerJailerConfig;
use crate::network::{
    resolve_default_dns_servers, SandboxTapLink, ServiceEndpointRegistry, TapLeaseGuard,
};
use crate::uffd::{clone_disk_cow, DiffSnapshotChain, SnapshotTemplateManifest};
use crate::vm::DEFAULT_GUEST_VSOCK_PORT;
use parking_lot::RwLock;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64};
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::models::{BackendKind, SnapshotRestoreMode};
use stratabox_proto::traits::{AetherEndpoint, SandboxSpawnSpec, SpawnedSandbox};

/// Clone an independent Firecracker `MicroVm` from a saved [`SnapshotTemplateManifest`].
#[allow(clippy::too_many_arguments)]
pub async fn clone_firecracker_from_snapshot(
    spec: &SandboxSpawnSpec,
    manifest: &SnapshotTemplateManifest,
    restore_mode: SnapshotRestoreMode,
    cgroup_mgr: &CgroupManager,
    registry: &ServiceEndpointRegistry,
    firecracker_bin: &Path,
    default_boot_timeout_ms: u64,
    jailer_cfg: &FirecrackerJailerConfig,
    snapshot_cfg: &FirecrackerSnapshotConfig,
) -> ApiResult<(SpawnedSandbox, FirecrackerInstance)> {
    let spec_c = spec.clone();
    let manifest_c = manifest.clone();
    let cg_c = cgroup_mgr.clone();
    let reg_c = registry.clone();
    let fc_bin_c = firecracker_bin.to_path_buf();
    let jailer_c = jailer_cfg.clone();
    let snap_c = snapshot_cfg.clone();

    let (instance, template_chain, vsock_port) = tokio::task::spawn_blocking(
        move || -> ApiResult<(FirecrackerInstance, DiffSnapshotChain, u32)> {
            if !Path::new("/dev/kvm").exists() {
                return Err(ApiError::resource_exhausted(
                    "/dev/kvm is not available on this host",
                ));
            }
            if !fc_bin_c.is_file() {
                return Err(ApiError::internal(format!(
                    "Firecracker binary {} not found",
                    fc_bin_c.display()
                )));
            }
            if manifest_c.backend != BackendKind::MicroVm {
                return Err(ApiError::invalid_argument(format!(
                    "snapshot '{}' has backend {:?}; only MicroVm snapshot clones are supported",
                    manifest_c.snapshot_id, manifest_c.backend
                )));
            }
            if !manifest_c.snap_state_file.is_file() {
                return Err(ApiError::not_found(format!(
                    "snapshot '{}' state file missing: {}",
                    manifest_c.snapshot_id,
                    manifest_c.snap_state_file.display()
                )));
            }
            let template_chain = manifest_c.diff_chain();
            template_chain.validate()?;

            let use_jailer = jailer_c.should_use_jailer()?;
            let (tap_uid, tap_gid) = jailer_c.tap_owner()?;

            fs::create_dir_all(&spec_c.host_runtime_dir).map_err(|e| {
                ApiError::internal(format!(
                    "failed creating cloned MicroVM host_runtime_dir {}: {e}",
                    spec_c.host_runtime_dir.display()
                ))
            })?;

            let sock_dir =
                std::env::temp_dir().join(format!("stratabox-fc-{}", spec_c.sandbox_id.uid()));
            let sock_dir_lock = if !use_jailer {
                let _ = fs::remove_dir_all(&sock_dir);
                fs::create_dir_all(&sock_dir).map_err(|e| {
                    ApiError::internal(format!("failed creating {}: {e}", sock_dir.display()))
                })?;
                match DirOwnerLock::acquire_in(&sock_dir, "Firecracker workdir") {
                    Ok(lock) => Some(lock),
                    Err(e) => {
                        let _ = fs::remove_dir_all(&sock_dir);
                        return Err(e);
                    }
                }
            } else {
                None
            };

            let cleanup_sock_dir = || {
                if !use_jailer {
                    let _ = fs::remove_dir_all(&sock_dir);
                }
            };

            let rw_disk_host_path = if let Some(ref rw_tpl) = manifest_c.rw_disk_template {
                if !rw_tpl.is_file() {
                    cleanup_sock_dir();
                    return Err(ApiError::not_found(format!(
                        "snapshot '{}' rw_disk_template missing: {}",
                        manifest_c.snapshot_id,
                        rw_tpl.display()
                    )));
                }
                let dst_rw = spec_c.host_runtime_dir.join("rwdisk.ext4");
                if let Err(e) = clone_disk_cow(rw_tpl, &dst_rw) {
                    cleanup_sock_dir();
                    return Err(ApiError::internal(format!(
                        "failed CoW-cloning rw_disk_template {} -> {}: {e}",
                        rw_tpl.display(),
                        dst_rw.display()
                    )));
                }
                Some(dst_rw)
            } else {
                None
            };

            let docker_disk_host_path = if let Some(ref dk_tpl) = manifest_c.docker_disk_template {
                if !dk_tpl.is_file() {
                    if let Some(ref rw) = rw_disk_host_path {
                        let _ = fs::remove_file(rw);
                    }
                    cleanup_sock_dir();
                    return Err(ApiError::not_found(format!(
                        "snapshot '{}' docker_disk_template missing: {}",
                        manifest_c.snapshot_id,
                        dk_tpl.display()
                    )));
                }
                let dst_dk = spec_c.host_runtime_dir.join("dockerdisk.ext4");
                if let Err(e) = clone_disk_cow(dk_tpl, &dst_dk) {
                    if let Some(ref rw) = rw_disk_host_path {
                        let _ = fs::remove_file(rw);
                    }
                    cleanup_sock_dir();
                    return Err(ApiError::internal(format!(
                        "failed CoW-cloning docker_disk_template {} -> {}: {e}",
                        dk_tpl.display(),
                        dst_dk.display()
                    )));
                }
                Some(dst_dk)
            } else {
                None
            };

            let dns_servers = resolve_default_dns_servers(&spec_c.request.dns_servers);
            let tap = if manifest_c.has_tap && Path::new("/dev/net/tun").exists() {
                match SandboxTapLink::setup_with_owner(
                    &spec_c.request.network_rules,
                    &spec_c.request.custom_network_allowlist,
                    &reg_c,
                    &dns_servers,
                    tap_uid,
                    tap_gid,
                ) {
                    Ok(t) => Some(t),
                    Err(e) => {
                        if let Some(ref rw) = rw_disk_host_path {
                            let _ = fs::remove_file(rw);
                        }
                        if let Some(ref dk) = docker_disk_host_path {
                            let _ = fs::remove_file(dk);
                        }
                        cleanup_sock_dir();
                        return Err(e);
                    }
                }
            } else {
                None
            };
            let tap_guard = TapLeaseGuard::new(tap);

            let mut pmem_backings = Vec::new();
            let mut pmem_layer_blobs = manifest_c.pmem_layer_blobs.clone();
            let mut ro_drive_backings = Vec::new();
            if !manifest_c.staged_pmem_backings.is_empty()
                || !manifest_c.staged_ro_drive_backings.is_empty()
            {
                for entry in &manifest_c.staged_pmem_backings {
                    let host_p = PathBuf::from(&entry.host_path);
                    if !host_p.exists() {
                        if let Some(ref rw) = rw_disk_host_path {
                            let _ = fs::remove_file(rw);
                        }
                        if let Some(ref dk) = docker_disk_host_path {
                            let _ = fs::remove_file(dk);
                        }
                        cleanup_sock_dir();
                        return Err(ApiError::not_found(format!(
                            "snapshot '{}' pmem layer missing: {}",
                            manifest_c.snapshot_id,
                            host_p.display()
                        )));
                    }
                    pmem_backings.push(StagedBackingFile {
                        jail_rel: entry.jail_rel.clone(),
                        host_path: host_p,
                    });
                }
                for entry in &manifest_c.staged_ro_drive_backings {
                    let host_p = PathBuf::from(&entry.host_path);
                    if !host_p.exists() {
                        if let Some(ref rw) = rw_disk_host_path {
                            let _ = fs::remove_file(rw);
                        }
                        if let Some(ref dk) = docker_disk_host_path {
                            let _ = fs::remove_file(dk);
                        }
                        cleanup_sock_dir();
                        return Err(ApiError::not_found(format!(
                            "snapshot '{}' read-only drive backing missing: {}",
                            manifest_c.snapshot_id,
                            host_p.display()
                        )));
                    }
                    ro_drive_backings.push(StagedBackingFile {
                        jail_rel: entry.jail_rel.clone(),
                        host_path: host_p,
                    });
                }
            } else {
                pmem_layer_blobs.clear();
                for (idx, layer_path) in manifest_c.pmem_layer_files.iter().enumerate() {
                    if !layer_path.exists() {
                        if let Some(ref rw) = rw_disk_host_path {
                            let _ = fs::remove_file(rw);
                        }
                        if let Some(ref dk) = docker_disk_host_path {
                            let _ = fs::remove_file(dk);
                        }
                        cleanup_sock_dir();
                        return Err(ApiError::not_found(format!(
                            "snapshot '{}' pmem layer missing: {}",
                            manifest_c.snapshot_id,
                            layer_path.display()
                        )));
                    }
                    pmem_backings.push(StagedBackingFile {
                        jail_rel: format!("layers/pmem{idx}.erofs"),
                        host_path: layer_path.clone(),
                    });

                    let blob_opt = manifest_c.pmem_layer_blobs.get(idx).and_then(|b| b.as_ref());
                    if let Some(blob_path) = blob_opt {
                        if !blob_path.exists() {
                            if let Some(ref rw) = rw_disk_host_path {
                                let _ = fs::remove_file(rw);
                            }
                            if let Some(ref dk) = docker_disk_host_path {
                                let _ = fs::remove_file(dk);
                            }
                            cleanup_sock_dir();
                            return Err(ApiError::not_found(format!(
                                "snapshot '{}' layer blob missing: {}",
                                manifest_c.snapshot_id,
                                blob_path.display()
                            )));
                        }
                        ro_drive_backings.push(StagedBackingFile {
                            jail_rel: format!("layers/layerblob{idx}.img"),
                            host_path: blob_path.clone(),
                        });
                    }
                    pmem_layer_blobs.push(blob_opt.cloned());
                }
            }

            let guest_mem_mb = manifest_c.memory_limit_mb.clamp(128, 16_384);
            let vcpus = manifest_c.vcpus.clamp(1, 32);

            let leaf = match cg_c.create_leaf(
                spec_c.sandbox_id.as_str(),
                &CgroupLimits {
                    memory_limit_mb: guest_mem_mb.saturating_add(256),
                    cpu_cores_limit: vcpus,
                    cpu_millicores: Some(spec_c.request.effective_cpu_millicores()),
                    pids_max: 256,
                    qos_class: spec_c.request.qos_class,
                },
            ) {
                Ok(l) => l,
                Err(e) => {
                    if let Some(ref rw) = rw_disk_host_path {
                        let _ = fs::remove_file(rw);
                    }
                    if let Some(ref dk) = docker_disk_host_path {
                        let _ = fs::remove_file(dk);
                    }
                    cleanup_sock_dir();
                    return Err(e);
                }
            };
            let cgroup_guard = CgroupLeafGuard::new(leaf);

            let vsock_port = if manifest_c.vsock_port == 0 {
                DEFAULT_GUEST_VSOCK_PORT
            } else {
                manifest_c.vsock_port
            };

            let instance = FirecrackerInstance {
                sandbox_id: spec_c.sandbox_id,
                project_id: spec_c.request.project_id.clone(),
                vsock_port,
                memory_limit_mb: guest_mem_mb,
                vcpus,
                sock_dir: sock_dir.clone(),
                api_sock_path: RwLock::new(sock_dir.join("api.sock")),
                vsock_uds_path: RwLock::new(sock_dir.join("vsock.sock")),
                host_runtime_dir: spec_c.host_runtime_dir,
                initrd_path: None,
                config_json_path: None,
                cgroup_leaf: cgroup_guard.commit(),
                qos_class: spec_c.request.qos_class,
                tap: tap_guard.commit(),
                dns_servers,
                use_jailer,
                jailer_cfg: jailer_c,
                snapshot_cfg: snap_c,
                pmem_backings,
                pmem_layer_blobs,
                ro_drive_backings,
                rw_disk_host_path,
                owns_rw_disk: true,
                docker_disk_host_path,
                owns_docker_disk: true,
                jail_gen: AtomicU64::new(0),
                snap_seq: AtomicU64::new(0),
                full_epoch_seq: AtomicU64::new(0),
                lifecycle_lock: tokio::sync::Mutex::new(()),
                cleaned_up: AtomicBool::new(false),
                snapshot: tokio::sync::Mutex::new(None),
                template_anchor: tokio::sync::Mutex::new(None),
                running: tokio::sync::Mutex::new(None),
                _sock_dir_lock: sock_dir_lock,
            };

            Ok((instance, template_chain, vsock_port))
        },
    )
    .await
    .map_err(|e| ApiError::internal(format!("snapshot clone prep panicked: {e}")))??;

    let ready_timeout = spec
        .request
        .create_timeout_ms
        .unwrap_or(default_boot_timeout_ms)
        .max(2_000);
    let net_override = instance.tap.as_ref().map(|t| t.host_ifname.clone());
    let want_uffd = matches!(restore_mode, SnapshotRestoreMode::Uffd);

    let mut running_opt: Option<RunningFc> = None;
    if want_uffd {
        match instance
            .launch_and_load_snapshot(
                firecracker_bin,
                &manifest.snap_state_file,
                &template_chain,
                true,
                true,
                net_override.as_deref(),
                ready_timeout,
            )
            .await
        {
            Ok(fc) => running_opt = Some(fc),
            Err(uffd_err) => {
                if restore_mode == SnapshotRestoreMode::Uffd {
                    let _ = instance.stop().await;
                    return Err(uffd_err);
                }
                tracing::warn!(
                    sandbox_id = %spec.sandbox_id,
                    snapshot_id = %manifest.snapshot_id,
                    jailed = instance.use_jailer,
                    error = %uffd_err,
                    "UFFD clone restore failed in Auto mode; falling back to File backend"
                );
            }
        }
    }

    let mut temp_merged_path: Option<PathBuf> = None;
    let fc = match running_opt {
        Some(fc) => fc,
        None => {
            let file_chain = if template_chain.diff_mems.is_empty() {
                template_chain.clone()
            } else {
                let merged = spec.host_runtime_dir.join("fc.clone.merged.mem");
                let tc = template_chain.clone();
                let mc = merged.clone();
                let merge_res = tokio::task::spawn_blocking(move || -> ApiResult<()> {
                    tc.merge_into(&mc)?;
                    let _ = fs::set_permissions(&mc, fs::Permissions::from_mode(0o644));
                    Ok(())
                })
                .await
                .map_err(|e| ApiError::internal(e.to_string()))?;
                if let Err(e) = merge_res {
                    let _ = instance.stop().await;
                    return Err(e);
                }
                temp_merged_path = Some(merged.clone());
                DiffSnapshotChain::new(merged, Vec::new())
            };

            match instance
                .launch_and_load_snapshot(
                    firecracker_bin,
                    &manifest.snap_state_file,
                    &file_chain,
                    false,
                    true,
                    net_override.as_deref(),
                    ready_timeout,
                )
                .await
            {
                Ok(fc) => fc,
                Err(e) => {
                    if let Some(ref merged) = temp_merged_path {
                        let _ = fs::remove_file(merged);
                    }
                    let _ = instance.stop().await;
                    return Err(e);
                }
            }
        }
    };

    if let Some(ref merged) = temp_merged_path {
        let _ = fs::remove_file(merged);
    }

    let pid = fc.pid;
    let cgroup_path = instance.cgroup_leaf.path().to_path_buf();
    *instance.running.lock().await = Some(fc);

    let spawned = SpawnedSandbox {
        sandbox_id: spec.sandbox_id.clone(),
        pid: Some(pid),
        aether_endpoint: AetherEndpoint::Vsock {
            cid: FIRECRACKER_GUEST_CID,
            port: vsock_port,
        },
        cgroup_path: Some(cgroup_path),
        rootfs: None,
    };

    Ok((spawned, instance))
}
