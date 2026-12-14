//! Layer archive upload, OCI image import, rootfs tarball import, and reference-safe layer deletion.

use super::{LayerBacking, LayerRecord, LinuxStorageProvider};
use crate::erofs::{unmount_clean, ErofsBuildOptions, ErofsBuilder};
use crate::fs_util::{
    extract_tarball_preserving_whiteouts, remove_any_entry, safe_layer_slug, with_keyed_lock,
};
use crate::oci::{normalize_oci_layer_id, stage_oci_source_to_rootfs};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::models::{ImportOciLayerRequest, LayerInfo, LayerKind, UploadLayerRequest};
use uuid::Uuid;

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = remove_any_entry(&self.0);
    }
}

impl LinuxStorageProvider {
    pub(super) fn import_oci_layer_blocking(
        &self,
        req: &ImportOciLayerRequest,
    ) -> ApiResult<LayerInfo> {
        let requested_id = req.layer_id.trim();
        if requested_id.is_empty() || requested_id.contains('\0') {
            return Err(ApiError::invalid_argument(
                "layer_id must be non-empty and contain no NUL bytes",
            ));
        }
        let source = req.source.trim();
        if source.is_empty() {
            return Err(ApiError::invalid_argument("source must not be empty"));
        }

        if !req.overwrite && self.inner.catalog.contains_key(requested_id) {
            return Err(ApiError::already_exists(format!(
                "layer '{requested_id}' already exists"
            )));
        }

        let (canonical_id, _) = normalize_oci_layer_id(requested_id);

        // When `overwrite == false`, check remote store (`S3RangeBackend` / `LocalDirBackend`) first:
        // if already converted by another node, pull only the lightweight manifest without re-converting.
        if !req.overwrite {
            if let Some(bs) = &self.inner.backing_store {
                if bs.has_layer(requested_id) {
                    let rec = self.register_on_demand_remote_layer_arc(requested_id)?;
                    return Ok(Self::record_to_layer_info(&rec));
                }
                if canonical_id != requested_id && bs.has_layer(canonical_id) {
                    let canon_rec = self.register_on_demand_remote_layer_arc(canonical_id)?;
                    let aliased = self.alias_catalog_layer(requested_id, &canon_rec);
                    return Ok(Self::record_to_layer_info(&aliased));
                }
            }
        }

        if !req.overwrite {
            let rec = self.auto_convert_and_cache_oci_layer(
                requested_id,
                canonical_id,
                source,
                LayerKind::Base,
                req.pull_if_missing,
            )?;
            return Ok(Self::record_to_layer_info(&rec));
        }

        // `overwrite == true`: stage OCI image and explicitly publish/overwrite in backing store or local catalog.
        with_keyed_lock(
            &self.inner.oci_convert_locks,
            canonical_id.to_string(),
            || {
                let stage_dir = self
                    .inner
                    .staging_dir
                    .join(format!("oci-import-{}", Uuid::new_v4().simple()));
                let _guard = TempDirGuard(stage_dir.clone());

                let oci_config = stage_oci_source_to_rootfs(
                    source,
                    req.image_ref.as_deref().or(Some(canonical_id)),
                    req.pull_if_missing,
                    &self.inner.staging_dir,
                    &stage_dir,
                )?;

                let canon_rec = if let Some(bs) = &self.inner.backing_store {
                    bs.publish_layer_with_oci_config(
                        canonical_id,
                        LayerKind::Base,
                        &stage_dir,
                        Some(oci_config),
                    )?;
                    self.inner.catalog.remove(canonical_id);
                    self.register_on_demand_remote_layer_arc(canonical_id)?
                } else {
                    let built = self.import_directory(canonical_id, LayerKind::Base, &stage_dir)?;
                    self.set_layer_oci_config(canonical_id, oci_config);
                    self.inner
                        .catalog
                        .get(canonical_id)
                        .map(|r| Arc::clone(r.value()))
                        .unwrap_or_else(|| Arc::new(built))
                };

                let final_rec = if requested_id != canonical_id {
                    self.alias_catalog_layer(requested_id, &canon_rec)
                } else {
                    canon_rec
                };
                Ok(Self::record_to_layer_info(&final_rec))
            },
        )
    }

    fn record_to_layer_info(rec: &LayerRecord) -> LayerInfo {
        LayerInfo {
            layer_id: rec.layer_id.clone(),
            kind: rec.kind,
            size_bytes: rec.size_bytes,
            sha256: rec.sha256.clone(),
            edge_ids: Vec::new(),
            oci_config: rec.oci_config.clone(),
        }
    }

    pub(super) fn upload_layer_archive_blocking(
        &self,
        req: &UploadLayerRequest,
    ) -> ApiResult<LayerInfo> {
        let layer_id = req.layer_id.trim();
        if layer_id.is_empty() || layer_id.contains('\0') {
            return Err(ApiError::invalid_argument(
                "layer_id must be non-empty and contain no NUL bytes",
            ));
        }
        let archive_bytes = req
            .decode_archive()
            .map_err(|e| ApiError::invalid_argument(format!("invalid archive_b64: {e}")))?;

        with_keyed_lock(&self.inner.catalog_reg_locks, layer_id.to_string(), || {
            if !req.overwrite && self.inner.catalog.contains_key(layer_id) {
                return Err(ApiError::already_exists(format!(
                    "layer '{layer_id}' already exists"
                )));
            }

            let ext =
                if archive_bytes.len() >= 2 && archive_bytes[0] == 0x1f && archive_bytes[1] == 0x8b
                {
                    "tar.gz"
                } else if archive_bytes.len() >= 4
                    && archive_bytes[0] == 0x28
                    && archive_bytes[1] == 0xb5
                    && archive_bytes[2] == 0x2f
                    && archive_bytes[3] == 0xfd
                {
                    "tar.zst"
                } else {
                    "tar"
                };

            let uid = Uuid::new_v4().simple();
            let tmp_archive = self.inner.staging_dir.join(format!("upload-{uid}.{ext}"));
            let stage_dir = self.inner.staging_dir.join(format!("upload-stage-{uid}"));

            fs::write(&tmp_archive, &archive_bytes).map_err(|e| {
                ApiError::internal(format!(
                    "failed staging uploaded archive {}: {e}",
                    tmp_archive.display()
                ))
            })?;

            let build_res = (|| -> ApiResult<LayerRecord> {
                extract_tarball_preserving_whiteouts(&tmp_archive, &stage_dir)?;
                let img_name = format!(
                    "{}-{}.erofs",
                    safe_layer_slug(layer_id),
                    &Uuid::new_v4().simple().to_string()[..8]
                );
                let img_path = self.inner.images_dir.join(img_name);
                let artifact = ErofsBuilder::build_from_dir(
                    &stage_dir,
                    &img_path,
                    &ErofsBuildOptions::default(),
                )?;
                self.inner
                    .metrics
                    .record_local_write(artifact.image_size_bytes);

                let record = LayerRecord {
                    layer_id: layer_id.to_string(),
                    kind: req.kind,
                    backing: LayerBacking::ErofsSingle {
                        image_path: artifact.image_path,
                    },
                    size_bytes: artifact.image_size_bytes,
                    sha256: artifact.sha256,
                    oci_config: None,
                };
                self.inner
                    .catalog
                    .insert(layer_id.to_string(), Arc::new(record.clone()));
                Ok(record)
            })();

            let _ = remove_any_entry(&tmp_archive);
            let _ = remove_any_entry(&stage_dir);

            let record = build_res?;
            Ok(Self::record_to_layer_info(&record))
        })
    }

    pub(super) fn import_rootfs_tar_file_blocking(
        &self,
        layer_id: &str,
        kind: LayerKind,
        tar_path: &Path,
        overwrite: bool,
    ) -> ApiResult<LayerInfo> {
        let layer_id = layer_id.trim();
        if layer_id.is_empty() || layer_id.contains('\0') {
            return Err(ApiError::invalid_argument(
                "layer_id must be non-empty and contain no NUL bytes",
            ));
        }
        if !tar_path.is_file() {
            return Err(ApiError::not_found(format!(
                "layer tarball does not exist: {}",
                tar_path.display()
            )));
        }

        with_keyed_lock(&self.inner.catalog_reg_locks, layer_id.to_string(), || {
            if !overwrite && self.inner.catalog.contains_key(layer_id) {
                return Err(ApiError::already_exists(format!(
                    "layer '{layer_id}' already exists"
                )));
            }

            let record = self.import_tarball(layer_id, kind, tar_path)?;
            Ok(Self::record_to_layer_info(&record))
        })
    }

    pub(super) fn import_oci_tar_file_blocking(
        &self,
        layer_id: &str,
        kind: LayerKind,
        tar_path: &Path,
        overwrite: bool,
    ) -> ApiResult<LayerInfo> {
        let layer_id = layer_id.trim();
        if layer_id.is_empty() || layer_id.contains('\0') {
            return Err(ApiError::invalid_argument(
                "layer_id must be non-empty and contain no NUL bytes",
            ));
        }
        if !tar_path.is_file() {
            return Err(ApiError::not_found(format!(
                "OCI tarball does not exist: {}",
                tar_path.display()
            )));
        }
        if !overwrite && self.inner.catalog.contains_key(layer_id) {
            return Err(ApiError::already_exists(format!(
                "layer '{layer_id}' already exists"
            )));
        }

        let (canonical_id, _) = normalize_oci_layer_id(layer_id);
        with_keyed_lock(
            &self.inner.oci_convert_locks,
            canonical_id.to_string(),
            || {
                let stage_dir = self
                    .inner
                    .staging_dir
                    .join(format!("oci-tar-{}", Uuid::new_v4().simple()));
                let _guard = TempDirGuard(stage_dir.clone());

                let oci_config = stage_oci_source_to_rootfs(
                    &tar_path.to_string_lossy(),
                    None,
                    false,
                    &self.inner.staging_dir,
                    &stage_dir,
                )?;

                let canon_rec = if let Some(bs) = &self.inner.backing_store {
                    if overwrite {
                        bs.publish_layer_with_oci_config(
                            canonical_id,
                            kind,
                            &stage_dir,
                            Some(oci_config),
                        )?;
                        self.inner.catalog.remove(canonical_id);
                    } else {
                        bs.publish_oci_layer_if_absent(
                            canonical_id,
                            kind,
                            &stage_dir,
                            Some(oci_config),
                        )?;
                    }
                    self.register_on_demand_remote_layer_arc(canonical_id)?
                } else {
                    let built = self.import_directory(canonical_id, kind, &stage_dir)?;
                    self.set_layer_oci_config(canonical_id, oci_config);
                    self.inner
                        .catalog
                        .get(canonical_id)
                        .map(|r| Arc::clone(r.value()))
                        .unwrap_or_else(|| Arc::new(built))
                };

                let final_rec = if layer_id != canonical_id {
                    self.alias_catalog_layer(layer_id, &canon_rec)
                } else {
                    canon_rec
                };
                Ok(Self::record_to_layer_info(&final_rec))
            },
        )
    }

    pub(super) fn delete_layer_blocking(&self, layer_id: &str) -> ApiResult<bool> {
        with_keyed_lock(&self.inner.catalog_reg_locks, layer_id.to_string(), || {
            let removed_vm = self.inner.vm_block_catalog.remove(layer_id).is_some()
                || self.inner.overlaybd_catalog.remove(layer_id).is_some();
            let Some((_, rec)) = self.inner.catalog.remove(layer_id) else {
                return Ok(removed_vm);
            };

            let mount_key = format!(
                "{}-{}",
                safe_layer_slug(&rec.layer_id),
                &rec.sha256[..rec.sha256.len().min(12)]
            );
            let still_mounted_by_alias = self.inner.catalog.iter().any(|entry| {
                let other = entry.value();
                format!(
                    "{}-{}",
                    safe_layer_slug(&other.layer_id),
                    &other.sha256[..other.sha256.len().min(12)]
                ) == mount_key
            });

            // Do not detach or unlink a layer mountpoint referenced by a live sandbox's OverlayFS
            // `lower_dirs`; retain it in `active_layer_mounts` so `Drop` tears it down on shutdown.
            let in_use_by_sandbox =
                self.inner
                    .active_layer_mounts
                    .get(&mount_key)
                    .is_some_and(|lm| {
                        self.inner
                            .active_sandbox_mounts
                            .iter()
                            .any(|sbx| sbx.value().lower_dirs.iter().any(|ld| ld == &lm.mount_dir))
                    });

            if !still_mounted_by_alias && !in_use_by_sandbox {
                if let Some((_, lm)) = self.inner.active_layer_mounts.remove(&mount_key) {
                    if lm.is_kernel_mount {
                        let _ = unmount_clean(&lm.mount_dir);
                        let _ = fs::remove_dir(&lm.mount_dir);
                    }
                }
                if let Some(bs) = &self.inner.backing_store {
                    bs.evict_prefetched_layer(layer_id);
                }
            }

            if !in_use_by_sandbox {
                match &rec.backing {
                    LayerBacking::ErofsSingle { image_path } => {
                        let referenced =
                            self.inner.catalog.iter().any(|e| match &e.value().backing {
                                LayerBacking::ErofsSingle { image_path: p } => p == image_path,
                                LayerBacking::ErofsMultiDev { meta_path, .. } => {
                                    meta_path == image_path
                                }
                                _ => false,
                            });
                        if !referenced && image_path.starts_with(&self.inner.images_dir) {
                            let _ = fs::remove_file(image_path);
                        }
                    }
                    LayerBacking::ErofsMultiDev {
                        meta_path,
                        blob_path,
                        ..
                    } => {
                        let meta_referenced =
                            self.inner.catalog.iter().any(|e| match &e.value().backing {
                                LayerBacking::ErofsSingle { image_path } => image_path == meta_path,
                                LayerBacking::ErofsMultiDev { meta_path: m, .. } => m == meta_path,
                                _ => false,
                            });
                        if !meta_referenced && meta_path.starts_with(&self.inner.images_dir) {
                            let _ = fs::remove_file(meta_path);
                        }

                        let blob_referenced =
                            self.inner.catalog.iter().any(|e| match &e.value().backing {
                                LayerBacking::ErofsMultiDev { blob_path: b, .. } => b == blob_path,
                                _ => false,
                            });
                        if !blob_referenced && blob_path.starts_with(&self.inner.images_dir) {
                            let _ = fs::remove_file(blob_path);
                        }
                    }
                    LayerBacking::Directory { .. } | LayerBacking::CompositeStack { .. } => {}
                }
            }

            Ok(true)
        })
    }
}
