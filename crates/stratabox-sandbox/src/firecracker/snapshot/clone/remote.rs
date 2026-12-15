//! Cold-node instant UFFD demand-paging Firecracker clone backed by [`RemoteChunkedBacking`].

use crate::cgroup::{CgroupLeafGuard, CgroupLimits, CgroupManager};
use crate::common::owner_lock::DirOwnerLock;
use crate::firecracker::{
    FirecrackerInstance, FirecrackerSnapshotConfig, StagedBackingFile, FIRECRACKER_GUEST_CID,
};
use crate::jailer::FirecrackerJailerConfig;
use crate::network::{
    resolve_default_dns_servers, SandboxTapLink, ServiceEndpointRegistry, TapLeaseGuard,
};
use crate::uffd::{
    materialize_sparse_file_from_chunks, DiffSnapshotChain, RemoteChunkedBacking, UffdBacking,
    UffdTelemetryAggregator,
};
use crate::vm::DEFAULT_GUEST_VSOCK_PORT;
use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine as _;
use parking_lot::RwLock;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::Arc;
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::models::{BackendKind, SnapshotChunkManifest};
use stratabox_proto::traits::{
    AetherEndpoint, RemoteChunkFetcher, SandboxSpawnSpec, SpawnedSandbox,
};

/// Cold-node 1st clone: immediately boot a Firecracker `MicroVm` in `UFFD` mode backed by
/// [`RemoteChunkedBacking`] (lazily fetching missing 256 KiB chunks over S3 / SharedDir / Peer HTTP)
/// before the background local sparse-file materialization task finishes.
#[allow(clippy::too_many_arguments)]
pub async fn clone_firecracker_from_remote_chunks(
    spec: &SandboxSpawnSpec,
    manifest: &SnapshotChunkManifest,
    chunk_fetcher: Arc<dyn RemoteChunkFetcher>,
    chunk_cache_dir: Option<PathBuf>,
    cgroup_mgr: &CgroupManager,
    registry: &ServiceEndpointRegistry,
    firecracker_bin: &Path,
    default_boot_timeout_ms: u64,
    jailer_cfg: &FirecrackerJailerConfig,
    snapshot_cfg: &FirecrackerSnapshotConfig,
) -> ApiResult<(SpawnedSandbox, FirecrackerInstance)> {
    clone_firecracker_from_remote_chunks_with_telemetry(
        spec,
        manifest,
        chunk_fetcher,
        chunk_cache_dir,
        cgroup_mgr,
        registry,
        firecracker_bin,
        default_boot_timeout_ms,
        jailer_cfg,
        snapshot_cfg,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn clone_firecracker_from_remote_chunks_with_telemetry(
    spec: &SandboxSpawnSpec,
    manifest: &SnapshotChunkManifest,
    chunk_fetcher: Arc<dyn RemoteChunkFetcher>,
    chunk_cache_dir: Option<PathBuf>,
    cgroup_mgr: &CgroupManager,
    registry: &ServiceEndpointRegistry,
    firecracker_bin: &Path,
    default_boot_timeout_ms: u64,
    jailer_cfg: &FirecrackerJailerConfig,
    snapshot_cfg: &FirecrackerSnapshotConfig,
    uffd_telemetry: Option<Arc<UffdTelemetryAggregator>>,
) -> ApiResult<(SpawnedSandbox, FirecrackerInstance)> {
    if manifest.info.backend != BackendKind::MicroVm {
        return Err(ApiError::invalid_argument(format!(
            "remote UFFD Firecracker clone requires MicroVm backend (got {:?})",
            manifest.info.backend
        )));
    }

    tokio::fs::create_dir_all(&spec.host_runtime_dir)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;

    let vmstate_bytes = if !manifest.vmstate_b64.is_empty() {
        B64_STD
            .decode(&manifest.vmstate_b64)
            .map_err(|e| ApiError::internal(format!("invalid vmstate_b64 in manifest: {e}")))?
    } else {
        chunk_fetcher
            .fetch_range(&manifest.info.snapshot_id, "vmstate.bin", 0, 16 * 1024 * 1024)
            .await?
    };

    let snap_state_path = spec.host_runtime_dir.join("cold-vm.snap");
    tokio::fs::write(&snap_state_path, &vmstate_bytes)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let _ = fs::set_permissions(&snap_state_path, fs::Permissions::from_mode(0o644));

    let rw_disk_host_path = if let Some(ref rw) = manifest.rw_disk {
        let dst = spec.host_runtime_dir.join("rwdisk.ext4");
        materialize_sparse_file_from_chunks(
            &manifest.info.snapshot_id,
            &rw.artifact_name,
            rw.logical_bytes,
            &rw.chunks,
            0o644,
            true,
            Arc::clone(&chunk_fetcher),
            &dst,
        )
        .await?;
        Some(dst)
    } else {
        None
    };

    let docker_disk_host_path = if let Some(ref dk) = manifest.docker_disk {
        let dst = spec.host_runtime_dir.join("dockerdisk.ext4");
        materialize_sparse_file_from_chunks(
            &manifest.info.snapshot_id,
            &dk.artifact_name,
            dk.logical_bytes,
            &dk.chunks,
            0o644,
            true,
            Arc::clone(&chunk_fetcher),
            &dst,
        )
        .await?;
        Some(dst)
    } else {
        None
    };

    let spec_c = spec.clone();
    let manifest_c = manifest.clone();
    let cg_c = cgroup_mgr.clone();
    let reg_c = registry.clone();
    let fc_bin_c = firecracker_bin.to_path_buf();
    let jailer_c = jailer_cfg.clone();
    let snap_c = snapshot_cfg.clone();
    let fetcher_c = Arc::clone(&chunk_fetcher);
    let cache_dir_c = chunk_cache_dir;

    let (instance, remote_backing, vsock_port) = tokio::task::spawn_blocking(
        move || -> ApiResult<(FirecrackerInstance, Arc<RemoteChunkedBacking>, u32)> {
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

            let remote_backing = Arc::new(RemoteChunkedBacking::new(
                &manifest_c,
                fetcher_c,
                cache_dir_c,
                true,
            )?);

            let use_jailer = jailer_c.should_use_jailer()?;
            let (tap_uid, tap_gid) = jailer_c.tap_owner()?;

            let sock_dir =
                std::env::temp_dir().join(format!("stratabox-fc-{}", spec_c.sandbox_id.uid()));
            let sock_dir_lock = if !use_jailer {
                let _ = fs::remove_dir_all(&sock_dir);
                fs::create_dir_all(&sock_dir).map_err(|e| {
                    ApiError::internal(format!("failed creating {}: {e}", sock_dir.display()))
                })?;
                Some(DirOwnerLock::acquire_in(&sock_dir, "Firecracker workdir")?)
            } else {
                None
            };

            let dns_servers = resolve_default_dns_servers(&spec_c.request.dns_servers);
            let tap = if manifest_c.has_tap && Path::new("/dev/net/tun").exists() {
                Some(SandboxTapLink::setup_with_owner(
                    &spec_c.request.network_rules,
                    &spec_c.request.custom_network_allowlist,
                    &reg_c,
                    &dns_servers,
                    tap_uid,
                    tap_gid,
                )?)
            } else {
                None
            };
            let tap_guard = TapLeaseGuard::new(tap);

            let mut pmem_backings = Vec::new();
            let mut pmem_layer_blobs: Vec<Option<PathBuf>> = manifest_c
                .pmem_layer_blobs
                .iter()
                .map(|b| b.as_deref().map(PathBuf::from))
                .collect();
            let mut ro_drive_backings = Vec::new();
            if !manifest_c.staged_pmem_backings.is_empty()
                || !manifest_c.staged_ro_drive_backings.is_empty()
            {
                for entry in &manifest_c.staged_pmem_backings {
                    let p = PathBuf::from(&entry.host_path);
                    if !p.exists() {
                        return Err(ApiError::not_found(format!(
                            "snapshot '{}' pmem layer missing on target node: {}",
                            manifest_c.info.snapshot_id,
                            p.display()
                        )));
                    }
                    pmem_backings.push(StagedBackingFile {
                        jail_rel: entry.jail_rel.clone(),
                        host_path: p,
                    });
                }
                for entry in &manifest_c.staged_ro_drive_backings {
                    let p = PathBuf::from(&entry.host_path);
                    if !p.exists() {
                        return Err(ApiError::not_found(format!(
                            "snapshot '{}' read-only drive backing missing on target node: {}",
                            manifest_c.info.snapshot_id,
                            p.display()
                        )));
                    }
                    ro_drive_backings.push(StagedBackingFile {
                        jail_rel: entry.jail_rel.clone(),
                        host_path: p,
                    });
                }
            } else {
                pmem_layer_blobs.clear();
                for (idx, raw_p) in manifest_c.pmem_layer_files.iter().enumerate() {
                    let p = PathBuf::from(raw_p);
                    if !p.exists() {
                        return Err(ApiError::not_found(format!(
                            "snapshot '{}' pmem layer missing on target node: {}",
                            manifest_c.info.snapshot_id,
                            p.display()
                        )));
                    }
                    pmem_backings.push(StagedBackingFile {
                        jail_rel: format!("layers/pmem{idx}.erofs"),
                        host_path: p,
                    });

                    let blob_opt = manifest_c
                        .pmem_layer_blobs
                        .get(idx)
                        .and_then(|b| b.as_deref())
                        .map(PathBuf::from);
                    if let Some(ref blob_path) = blob_opt {
                        if !blob_path.exists() {
                            return Err(ApiError::not_found(format!(
                                "snapshot '{}' layer blob missing on target node: {}",
                                manifest_c.info.snapshot_id,
                                blob_path.display()
                            )));
                        }
                        ro_drive_backings.push(StagedBackingFile {
                            jail_rel: format!("layers/layerblob{idx}.img"),
                            host_path: blob_path.clone(),
                        });
                    }
                    pmem_layer_blobs.push(blob_opt);
                }
            }

            let guest_mem_mb = manifest_c.info.memory_limit_mb.clamp(128, 16_384);
            let vcpus = manifest_c.info.cpu_cores_limit.clamp(1, 32);
            let leaf = cg_c.create_leaf(
                spec_c.sandbox_id.as_str(),
                &CgroupLimits {
                    memory_limit_mb: guest_mem_mb.saturating_add(256),
                    cpu_cores_limit: vcpus,
                    cpu_millicores: Some(spec_c.request.effective_cpu_millicores()),
                    pids_max: 256,
                    qos_class: spec_c.request.qos_class,
                },
            )?;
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
                uffd_telemetry: RwLock::new(uffd_telemetry),
                _sock_dir_lock: sock_dir_lock,
            };

            Ok((instance, remote_backing, vsock_port))
        },
    )
    .await
    .map_err(|e| ApiError::internal(format!("cold UFFD clone prep panicked: {e}")))??;

    let ready_timeout = spec
        .request
        .create_timeout_ms
        .unwrap_or(default_boot_timeout_ms)
        .max(2_000);
    let net_override = instance.tap.as_ref().map(|t| t.host_ifname.clone());
    let dummy_chain = DiffSnapshotChain::new(PathBuf::new(), Vec::new());

    let fc = match instance
        .launch_and_load_snapshot_with_backing(
            firecracker_bin,
            &snap_state_path,
            &dummy_chain,
            true,
            Some(UffdBacking::RemoteChunked(remote_backing)),
            true,
            net_override.as_deref(),
            ready_timeout,
        )
        .await
    {
        Ok(fc) => fc,
        Err(e) => {
            let _ = instance.stop().await;
            return Err(e);
        }
    };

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
