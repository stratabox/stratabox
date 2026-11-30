//! Sparse `SEEK_DATA`/`SEEK_HOLE` 256 KiB chunk exporter, remote publisher, and store materializer.

use super::{
    collect_upper_files_b64, load_container_sidecar, save_container_sidecar, write_upper_files_b64,
    ContainerSnapshotSidecar,
};
use crate::firecracker::manifest_to_snapshot_info;
use crate::runtime::LinuxSandboxRuntime;
use crate::uffd::{
    export_disk_to_chunk_manifest, export_sparse_file_to_blob,
    materialize_sparse_file_from_chunks, validate_snapshot_id, SnapshotTemplateManifest,
    SnapshotTemplateStore, SNAPSHOT_KIND_FULL,
};
use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine as _;
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use stratabox_proto::constants::ON_DEMAND_CHUNK_BYTES;
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::models::{BackendKind, SnapshotChunkManifest, SnapshotInfo};
use stratabox_proto::traits::RemoteChunkFetcher;
use uuid::Uuid;

impl LinuxSandboxRuntime {
    /// Export `<store>/<snapshot_id>` into `<store>/<snapshot_id>/remote/` (`chunk_manifest.json`,
    /// `vmstate.bin`, `mem.blob`, optional `rwdisk.blob` / `dockerdisk.blob`) idempotently.
    pub(in crate::runtime) async fn ensure_exported_chunk_manifest(
        &self,
        snapshot_id: &str,
    ) -> ApiResult<(PathBuf, SnapshotChunkManifest)> {
        validate_snapshot_id(snapshot_id)?;
        let store_dir = self.snapshot_store_dir.clone();
        let edge_id = self.config.edge_id.clone();
        let snap_id = snapshot_id.to_string();

        tokio::task::spawn_blocking(move || -> ApiResult<(PathBuf, SnapshotChunkManifest)> {
            let store = SnapshotTemplateStore::new(&store_dir)?;
            let tpl_manifest = store.get_manifest(&snap_id)?;
            let export_dir = store.template_dir(&snap_id)?.join("remote");
            let manifest_file = export_dir.join("chunk_manifest.json");
            if manifest_file.is_file() {
                if let Ok(bytes) = fs::read(&manifest_file) {
                    if let Ok(parsed) = serde_json::from_slice::<SnapshotChunkManifest>(&bytes) {
                        return Ok((export_dir, parsed));
                    }
                }
            }
            let exported = build_chunk_manifest_blocking(&tpl_manifest, &edge_id, &export_dir)?;
            Ok((export_dir, exported))
        })
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?
    }

    /// Export and publish a newly created local snapshot to `remote_snapshot_store` if configured.
    pub(in crate::runtime) async fn export_and_publish_snapshot_if_configured(
        &self,
        snapshot_id: &str,
    ) -> ApiResult<()> {
        let Some(remote) = self.remote_snapshot_store() else {
            return Ok(());
        };
        let (export_dir, chunk_manifest) = self.ensure_exported_chunk_manifest(snapshot_id).await?;
        remote.publish_bundle(&chunk_manifest, &export_dir).await
    }
}

fn build_chunk_manifest_blocking(
    tpl: &SnapshotTemplateManifest,
    edge_id: &str,
    export_dir: &Path,
) -> ApiResult<SnapshotChunkManifest> {
    fs::create_dir_all(export_dir).map_err(|e| ApiError::internal(e.to_string()))?;
    let info = manifest_to_snapshot_info(tpl, edge_id);

    let vmstate_bytes = if tpl.snap_state_file.is_file() {
        fs::read(&tpl.snap_state_file).map_err(|e| ApiError::internal(e.to_string()))?
    } else {
        Vec::new()
    };
    fs::write(export_dir.join("vmstate.bin"), &vmstate_bytes)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let vmstate_b64 = B64_STD.encode(&vmstate_bytes);

    let mem_blob_path = export_dir.join("mem.blob");
    let mut temp_merged: Option<PathBuf> = None;
    let src_mem_for_export = if tpl.diff_mem_files.is_empty() {
        tpl.base_mem_file.clone()
    } else {
        let merged = export_dir.join(".tmp_merged_export.mem");
        tpl.diff_chain().merge_into(&merged)?;
        temp_merged = Some(merged.clone());
        merged
    };

    let (_logical, mem_blob_bytes, extents, chunks) = if src_mem_for_export.is_file() {
        export_sparse_file_to_blob(&src_mem_for_export, &mem_blob_path, ON_DEMAND_CHUNK_BYTES)?
    } else {
        fs::write(&mem_blob_path, []).map_err(|e| ApiError::internal(e.to_string()))?;
        (0, 0, Vec::new(), Vec::new())
    };
    if let Some(m) = temp_merged {
        let _ = fs::remove_file(m);
    }

    let rw_disk = match tpl.rw_disk_template {
        Some(ref p) if p.is_file() => {
            Some(export_disk_to_chunk_manifest(p, export_dir, "rwdisk.blob")?)
        }
        _ => None,
    };
    let docker_disk = match tpl.docker_disk_template {
        Some(ref p) if p.is_file() => Some(export_disk_to_chunk_manifest(
            p,
            export_dir,
            "dockerdisk.blob",
        )?),
        _ => None,
    };

    let mut upper_files_b64 = BTreeMap::new();
    let mut lower_dirs_strings = Vec::new();
    if let Some(tpl_parent) = export_dir.parent() {
        if let Ok(sidecar) = load_container_sidecar(tpl_parent) {
            collect_upper_files_b64(&sidecar.upper_template_dir, &mut upper_files_b64);
            lower_dirs_strings = sidecar
                .lower_dirs
                .iter()
                .map(|p| p.to_string_lossy().into_owned())
                .collect();
        }
    }

    let chunk_manifest = SnapshotChunkManifest {
        info,
        chunk_size: ON_DEMAND_CHUNK_BYTES as u32,
        vmstate_b64,
        mem_blob_bytes,
        extents,
        chunks,
        rw_disk,
        docker_disk,
        pmem_layer_files: tpl
            .pmem_layer_files
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect(),
        pmem_layer_blobs: tpl
            .pmem_layer_blobs
            .iter()
            .map(|opt| opt.as_ref().map(|p| p.to_string_lossy().into_owned()))
            .collect(),
        staged_pmem_backings: tpl.staged_pmem_backings.clone(),
        staged_ro_drive_backings: tpl.staged_ro_drive_backings.clone(),
        has_tap: tpl.has_tap,
        guest_mac: tpl.guest_mac.clone(),
        guest_ip: tpl.guest_ip.clone(),
        host_ip: tpl.host_ip.clone(),
        vsock_port: tpl.vsock_port,
        upper_files_b64,
        lower_dirs: lower_dirs_strings,
    };

    let json_bytes = serde_json::to_vec_pretty(&chunk_manifest)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let target = export_dir.join("chunk_manifest.json");
    let tmp = export_dir.join(format!(".chunk_manifest.{}.tmp", Uuid::new_v4().simple()));
    let mut f = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&tmp)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    f.write_all(&json_bytes)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    f.sync_all()
        .map_err(|e| ApiError::internal(e.to_string()))?;
    drop(f);
    fs::rename(&tmp, &target).map_err(|e| ApiError::internal(e.to_string()))?;

    Ok(chunk_manifest)
}

pub(in crate::runtime) async fn materialize_remote_into_store(
    store_dir: &Path,
    manifest: &SnapshotChunkManifest,
    fetcher: Arc<dyn RemoteChunkFetcher>,
) -> ApiResult<SnapshotInfo> {
    let snap_id = manifest.info.snapshot_id.clone();
    validate_snapshot_id(&snap_id)?;

    let store_dir_c = store_dir.to_path_buf();
    let snap_id_c = snap_id.clone();
    let (store, tpl_dir) = tokio::task::spawn_blocking(
        move || -> ApiResult<(SnapshotTemplateStore, PathBuf)> {
            let store = SnapshotTemplateStore::new(store_dir_c)?;
            let dir = store.prepare_template_dir(&snap_id_c)?;
            Ok((store, dir))
        },
    )
    .await
    .map_err(|e| ApiError::internal(e.to_string()))??;

    // Already materialized by a previous call.
    if store.manifest_path(&snap_id)?.is_file() {
        return Ok(manifest.info.clone());
    }

    let vmstate_bytes = if !manifest.vmstate_b64.is_empty() {
        B64_STD
            .decode(&manifest.vmstate_b64)
            .map_err(|e| ApiError::internal(format!("invalid vmstate_b64: {e}")))?
    } else if manifest.info.backend == BackendKind::MicroVm {
        fetcher
            .fetch_range(&snap_id, "vmstate.bin", 0, 16 * 1024 * 1024)
            .await?
    } else {
        Vec::new()
    };

    let snap_state_path = tpl_dir.join("vm.snap");
    tokio::fs::write(&snap_state_path, &vmstate_bytes)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let _ = fs::set_permissions(&snap_state_path, fs::Permissions::from_mode(0o444));

    let base_mem_path = tpl_dir.join("base.mem");
    let verify_sha = manifest
        .chunks
        .first()
        .is_some_and(|c| c.sha256.len() == 64);
    materialize_sparse_file_from_chunks(
        &snap_id,
        "mem.blob",
        manifest.info.mem_size_bytes,
        &manifest.chunks,
        0o444,
        verify_sha,
        Arc::clone(&fetcher),
        &base_mem_path,
    )
    .await?;

    let rw_disk_template = if let Some(ref rw) = manifest.rw_disk {
        let dst = tpl_dir.join("rwdisk.ext4");
        materialize_sparse_file_from_chunks(
            &snap_id,
            &rw.artifact_name,
            rw.logical_bytes,
            &rw.chunks,
            0o444,
            true,
            Arc::clone(&fetcher),
            &dst,
        )
        .await?;
        Some(dst)
    } else {
        None
    };

    let docker_disk_template = if let Some(ref dk) = manifest.docker_disk {
        let dst = tpl_dir.join("dockerdisk.ext4");
        materialize_sparse_file_from_chunks(
            &snap_id,
            &dk.artifact_name,
            dk.logical_bytes,
            &dk.chunks,
            0o444,
            true,
            Arc::clone(&fetcher),
            &dst,
        )
        .await?;
        Some(dst)
    } else {
        None
    };

    if !manifest.upper_files_b64.is_empty() || manifest.info.backend == BackendKind::Container {
        let dir = tpl_dir.join("upper_template");
        write_upper_files_b64(&manifest.upper_files_b64, &dir)?;
        save_container_sidecar(
            &tpl_dir,
            &ContainerSnapshotSidecar {
                upper_template_dir: dir,
                lower_dirs: manifest.lower_dirs.iter().map(PathBuf::from).collect(),
                criu_images_dir: None,
                init_user: None,
                env: BTreeMap::new(),
            },
        )?;
    }

    let local_manifest = SnapshotTemplateManifest {
        snapshot_id: snap_id.clone(),
        source_sandbox_id: manifest.info.source_sandbox_id.to_string(),
        project_id: manifest.info.project_id.clone(),
        backend: manifest.info.backend,
        snapshot_kind: SNAPSHOT_KIND_FULL.to_string(),
        parent_snapshot_id: None,
        snap_state_file: snap_state_path,
        base_mem_file: base_mem_path,
        diff_mem_files: Vec::new(),
        memory_limit_mb: manifest.info.memory_limit_mb,
        vcpus: manifest.info.cpu_cores_limit.max(1),
        mem_size_bytes: manifest.info.mem_size_bytes,
        dirty_bytes: manifest.info.dirty_bytes,
        pmem_layer_files: manifest
            .pmem_layer_files
            .iter()
            .map(PathBuf::from)
            .collect(),
        pmem_layer_blobs: manifest
            .pmem_layer_blobs
            .iter()
            .map(|opt| opt.as_ref().map(PathBuf::from))
            .collect(),
        staged_pmem_backings: manifest.staged_pmem_backings.clone(),
        staged_ro_drive_backings: manifest.staged_ro_drive_backings.clone(),
        rw_disk_template,
        docker_disk_template,
        has_tap: manifest.has_tap,
        guest_mac: manifest.guest_mac.clone(),
        guest_ip: manifest.guest_ip.clone(),
        host_ip: manifest.host_ip.clone(),
        vsock_port: manifest.vsock_port,
        created_at_ms: manifest.info.created_at_ms,
        labels: manifest.info.labels.clone(),
    };

    tokio::task::spawn_blocking(move || store.save_manifest(&local_manifest))
        .await
        .map_err(|e| ApiError::internal(e.to_string()))??;

    Ok(manifest.info.clone())
}
