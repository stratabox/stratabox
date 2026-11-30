//! Layer catalog registration, directory/tarball import, and offline compaction.

use super::{LayerBacking, LayerRecord, LinuxStorageProvider};
use crate::compactor::{compact_layers, CompactedLayer, CompactionInputLayer};
use crate::erofs::{ErofsBuildOptions, ErofsBuilder};
use crate::fs_util::{
    apply_layer_onto_stage, dir_logical_size_bytes, extract_tarball_preserving_whiteouts,
    is_on_tmpfs, remove_any_entry, safe_layer_slug, sha256_file, with_keyed_lock,
};
use sha2::Digest;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::models::{LayerKind, OciRuntimeConfig};
use uuid::Uuid;

impl LinuxStorageProvider {
    /// Look up a `LayerRecord` in the catalog by `layer_id`.
    pub fn get_layer(&self, layer_id: &str) -> Option<LayerRecord> {
        self.inner
            .catalog
            .get(layer_id)
            .map(|r| (**r.value()).clone())
    }

    /// Attach or update [`OciRuntimeConfig`] metadata (`Env`, `WorkingDir`, `User`, `Entrypoint`,
    /// `Cmd`) on an already-registered catalog layer. Returns `true` if `layer_id` existed.
    pub fn set_layer_oci_config(&self, layer_id: &str, oci_config: OciRuntimeConfig) -> bool {
        with_keyed_lock(&self.inner.catalog_reg_locks, layer_id.to_string(), || {
            let Some(existing) = self
                .inner
                .catalog
                .get(layer_id)
                .map(|r| (**r.value()).clone())
            else {
                return false;
            };
            let mut updated = existing;
            updated.oci_config = Some(oci_config);
            self.inner
                .catalog
                .insert(layer_id.to_string(), Arc::new(updated));
            true
        })
    }

    /// Import a local directory tree by building a 256 KiB-chunked EROFS image
    /// (`mkfs.erofs --chunksize=262144 --ovlfs-strip=0`) and registering it in the catalog.
    pub fn import_directory(
        &self,
        layer_id: impl Into<String>,
        kind: LayerKind,
        source_dir: &Path,
    ) -> ApiResult<LayerRecord> {
        let layer_id = layer_id.into();
        if !source_dir.exists() {
            return Err(ApiError::not_found(format!(
                "source directory does not exist: {}",
                source_dir.display()
            )));
        }

        let stage_dir = self
            .inner
            .staging_dir
            .join(format!("import-dir-{}", Uuid::new_v4().simple()));
        apply_layer_onto_stage(source_dir, &stage_dir, true)?;

        let img_name = format!(
            "{}-{}.erofs",
            safe_layer_slug(&layer_id),
            &Uuid::new_v4().simple().to_string()[..8]
        );
        let img_path = self.inner.images_dir.join(img_name);
        let build_res =
            ErofsBuilder::build_from_dir(&stage_dir, &img_path, &ErofsBuildOptions::default());
        let _ = remove_any_entry(&stage_dir);
        let artifact = build_res?;

        self.inner
            .metrics
            .record_local_write(artifact.image_size_bytes);

        let record = LayerRecord {
            layer_id: layer_id.clone(),
            kind,
            backing: LayerBacking::ErofsSingle {
                image_path: artifact.image_path,
            },
            size_bytes: artifact.image_size_bytes,
            sha256: artifact.sha256,
            oci_config: None,
        };
        self.inner
            .catalog
            .insert(layer_id, Arc::new(record.clone()));
        Ok(record)
    }

    /// Import a `.tar`, `.tar.gz`/`.tgz`, or `.tar.zst` archive into an immutable EROFS layer,
    /// preserving OCI whiteouts (`.wh.<name>` and `.wh..wh..opq`).
    pub fn import_tarball(
        &self,
        layer_id: impl Into<String>,
        kind: LayerKind,
        tar_path: &Path,
    ) -> ApiResult<LayerRecord> {
        let layer_id = layer_id.into();
        let stage_dir = self
            .inner
            .staging_dir
            .join(format!("import-tar-{}", Uuid::new_v4().simple()));
        extract_tarball_preserving_whiteouts(tar_path, &stage_dir)?;

        let img_name = format!(
            "{}-{}.erofs",
            safe_layer_slug(&layer_id),
            &Uuid::new_v4().simple().to_string()[..8]
        );
        let img_path = self.inner.images_dir.join(img_name);
        let build_res =
            ErofsBuilder::build_from_dir(&stage_dir, &img_path, &ErofsBuildOptions::default());
        let _ = remove_any_entry(&stage_dir);
        let artifact = build_res?;

        self.inner
            .metrics
            .record_local_write(artifact.image_size_bytes);

        let record = LayerRecord {
            layer_id: layer_id.clone(),
            kind,
            backing: LayerBacking::ErofsSingle {
                image_path: artifact.image_path,
            },
            size_bytes: artifact.image_size_bytes,
            sha256: artifact.sha256,
            oci_config: None,
        };
        self.inner
            .catalog
            .insert(layer_id, Arc::new(record.clone()));
        Ok(record)
    }

    /// Register a pre-built `.erofs` image (single-file or multi-device `--blobdev`) in the catalog.
    pub fn register_erofs_image(
        &self,
        layer_id: impl Into<String>,
        kind: LayerKind,
        erofs_path: &Path,
        blob_path: Option<&Path>,
    ) -> ApiResult<LayerRecord> {
        let layer_id = layer_id.into();
        if !erofs_path.exists() {
            return Err(ApiError::not_found(format!(
                "EROFS image does not exist: {}",
                erofs_path.display()
            )));
        }

        let final_erofs = if is_on_tmpfs(erofs_path) {
            let dst = self.inner.images_dir.join(format!(
                "{}-{}.erofs",
                safe_layer_slug(&layer_id),
                &Uuid::new_v4().simple().to_string()[..8]
            ));
            fs::copy(erofs_path, &dst).map_err(|e| ApiError::internal(e.to_string()))?;
            dst
        } else {
            erofs_path.to_path_buf()
        };

        let final_blob = match blob_path {
            Some(bp) => {
                if !bp.exists() {
                    return Err(ApiError::not_found(format!(
                        "EROFS blobdev does not exist: {}",
                        bp.display()
                    )));
                }
                if is_on_tmpfs(bp) {
                    let dst = self.inner.images_dir.join(format!(
                        "{}-{}.blob",
                        safe_layer_slug(&layer_id),
                        &Uuid::new_v4().simple().to_string()[..8]
                    ));
                    fs::copy(bp, &dst).map_err(|e| ApiError::internal(e.to_string()))?;
                    Some(dst)
                } else {
                    Some(bp.to_path_buf())
                }
            }
            None => None,
        };

        let mut size_bytes = fs::metadata(&final_erofs)
            .map_err(|e| ApiError::internal(e.to_string()))?
            .len();
        if let Some(fb) = &final_blob {
            size_bytes = size_bytes.saturating_add(fs::metadata(fb).map(|m| m.len()).unwrap_or(0));
        }
        let sha256 = sha256_file(&final_erofs)?;

        let backing = match final_blob {
            Some(blob_path) => LayerBacking::ErofsMultiDev {
                meta_path: final_erofs,
                blob_path,
                blob_id: None,
            },
            None => LayerBacking::ErofsSingle {
                image_path: final_erofs,
            },
        };

        let record = LayerRecord {
            layer_id: layer_id.clone(),
            kind,
            backing,
            size_bytes,
            sha256,
            oci_config: None,
        };
        self.inner
            .catalog
            .insert(layer_id, Arc::new(record.clone()));
        Ok(record)
    }

    /// Register a pre-unpacked read-only directory tree directly as a catalog layer.
    pub fn register_directory_layer(
        &self,
        layer_id: impl Into<String>,
        kind: LayerKind,
        dir_path: &Path,
    ) -> ApiResult<LayerRecord> {
        let layer_id = layer_id.into();
        if !dir_path.exists() {
            return Err(ApiError::not_found(format!(
                "directory layer path does not exist: {}",
                dir_path.display()
            )));
        }
        let size_bytes = dir_logical_size_bytes(dir_path);
        let mut h = sha2::Sha256::new();
        h.update(dir_path.to_string_lossy().as_bytes());
        h.update(size_bytes.to_le_bytes());
        let sha256 = hex::encode(h.finalize());

        let record = LayerRecord {
            layer_id: layer_id.clone(),
            kind,
            backing: LayerBacking::Directory {
                dir_path: dir_path.to_path_buf(),
            },
            size_bytes,
            sha256,
            oci_config: None,
        };
        self.inner
            .catalog
            .insert(layer_id, Arc::new(record.clone()));
        Ok(record)
    }

    /// Register a multi-layer `Base` image stack ordered from bottom (`base_bottom`) to top (`base_top`).
    pub fn register_composite_base(
        &self,
        base_id: impl Into<String>,
        bottom_to_top_ids: Vec<String>,
    ) -> ApiResult<LayerRecord> {
        self.register_composite_layer(base_id, LayerKind::Base, bottom_to_top_ids)
    }

    /// Register a multi-layer composite stack of any [`LayerKind`] ordered bottom -> top.
    pub fn register_composite_layer(
        &self,
        layer_id: impl Into<String>,
        kind: LayerKind,
        bottom_to_top_ids: Vec<String>,
    ) -> ApiResult<LayerRecord> {
        let layer_id = layer_id.into();
        if bottom_to_top_ids.is_empty() {
            return Err(ApiError::invalid_argument(
                "composite layer stack cannot be empty",
            ));
        }
        let mut total_size = 0u64;
        let mut h = sha2::Sha256::new();
        let mut merged_oci: Option<OciRuntimeConfig> = None;
        for member_id in &bottom_to_top_ids {
            let rec = self.inner.catalog.get(member_id).ok_or_else(|| {
                ApiError::not_found(format!(
                    "composite member layer {member_id:?} not found in catalog"
                ))
            })?;
            total_size = total_size.saturating_add(rec.size_bytes);
            h.update(rec.sha256.as_bytes());
            if let Some(ref cfg) = rec.oci_config {
                merge_oci_runtime_config(&mut merged_oci, cfg);
            }
        }
        let record = LayerRecord {
            layer_id: layer_id.clone(),
            kind,
            backing: LayerBacking::CompositeStack { bottom_to_top_ids },
            size_bytes: total_size,
            sha256: hex::encode(h.finalize()),
            oci_config: merged_oci,
        };
        self.inner
            .catalog
            .insert(layer_id, Arc::new(record.clone()));
        Ok(record)
    }

    /// Register a remote layer from `ChunkedBackingStore` by prefetching only its compact
    /// metadata (`meta.erofs` + live FUSE `--blobdev`).
    pub fn register_on_demand_remote_layer(&self, layer_id: &str) -> ApiResult<LayerRecord> {
        let arc_rec = self.register_on_demand_remote_layer_arc(layer_id)?;
        Ok((*arc_rec).clone())
    }

    pub(super) fn register_on_demand_remote_layer_arc(
        &self,
        layer_id: &str,
    ) -> ApiResult<Arc<LayerRecord>> {
        if let Some(existing) = self.inner.catalog.get(layer_id) {
            return Ok(Arc::clone(existing.value()));
        }

        with_keyed_lock(&self.inner.catalog_reg_locks, layer_id.to_string(), || {
            if let Some(existing) = self.inner.catalog.get(layer_id) {
                return Ok(Arc::clone(existing.value()));
            }

            let bs = self.inner.backing_store.as_ref().ok_or_else(|| {
                ApiError::invalid_argument(
                    "no ChunkedBackingStore configured on LinuxStorageProvider",
                )
            })?;
            let prefetched = bs.prefetch_metadata(layer_id)?;
            let sha256 = sha256_file(&prefetched.local_meta_erofs)?;
            let record = Arc::new(LayerRecord {
                layer_id: layer_id.to_string(),
                kind: prefetched.manifest.kind,
                backing: LayerBacking::ErofsMultiDev {
                    meta_path: prefetched.local_meta_erofs,
                    blob_path: prefetched.local_sparse_blob,
                    blob_id: Some(prefetched.manifest.blob_id),
                },
                size_bytes: prefetched
                    .manifest
                    .meta_erofs_bytes
                    .saturating_add(prefetched.manifest.blob_total_bytes),
                sha256,
                oci_config: prefetched.manifest.oci_config,
            });
            self.inner
                .catalog
                .insert(layer_id.to_string(), Arc::clone(&record));
            Ok(record)
        })
    }

    pub(super) fn alias_catalog_layer(
        &self,
        alias_id: &str,
        target: &LayerRecord,
    ) -> Arc<LayerRecord> {
        if alias_id == target.layer_id {
            if let Some(existing) = self.inner.catalog.get(alias_id) {
                return Arc::clone(existing.value());
            }
        }
        let aliased = Arc::new(LayerRecord {
            layer_id: alias_id.to_string(),
            ..target.clone()
        });
        if let LayerBacking::ErofsMultiDev {
            blob_id: Some(bid), ..
        } = &aliased.backing
        {
            self.inner
                .effective_block_store()
                .evictor()
                .register_layer_blob(alias_id, bid);
        }
        self.inner
            .catalog
            .insert(alias_id.to_string(), Arc::clone(&aliased));
        aliased
    }

    /// Run offline base-layer compaction (`<= threshold_bytes`) on `source_layers` (bottom -> top),
    /// register every compacted EROFS layer in the catalog, and bind `composite_base_id` to the
    /// resulting stack.
    pub fn compact_and_register_base(
        &self,
        composite_base_id: impl Into<String>,
        source_layers: &[CompactionInputLayer],
        threshold_bytes: Option<u64>,
    ) -> ApiResult<Vec<CompactedLayer>> {
        let composite_base_id = composite_base_id.into();
        let cap = threshold_bytes.unwrap_or(self.inner.config.compaction_threshold_bytes);
        let compacted = compact_layers(source_layers, &self.inner.images_dir, cap)?;
        self.inner.metrics.record_compaction();

        let mut member_ids = Vec::with_capacity(compacted.len());
        for c in &compacted {
            self.inner
                .metrics
                .record_local_write(c.artifact.image_size_bytes);
            self.register_erofs_image(
                &c.compacted_layer_id,
                LayerKind::Base,
                &c.artifact.image_path,
                c.artifact.blob_path.as_deref(),
            )?;
            member_ids.push(c.compacted_layer_id.clone());
        }

        let mut source_oci: Option<OciRuntimeConfig> = None;
        for src in source_layers {
            if let Some(rec) = self.inner.catalog.get(&src.layer_id) {
                if let Some(ref cfg) = rec.oci_config {
                    merge_oci_runtime_config(&mut source_oci, cfg);
                }
            }
        }

        if member_ids.len() == 1 {
            if let Some(single_rec) = self.get_layer(&member_ids[0]) {
                let aliased = LayerRecord {
                    layer_id: composite_base_id.clone(),
                    oci_config: source_oci.or(single_rec.oci_config.clone()),
                    ..single_rec
                };
                self.inner
                    .catalog
                    .insert(composite_base_id, Arc::new(aliased));
            }
        } else if !member_ids.is_empty() {
            self.register_composite_base(&composite_base_id, member_ids)?;
            if let Some(cfg) = source_oci {
                self.set_layer_oci_config(&composite_base_id, cfg);
            }
        }

        Ok(compacted)
    }
}

fn merge_oci_runtime_config(acc: &mut Option<OciRuntimeConfig>, layer: &OciRuntimeConfig) {
    let target = acc.get_or_insert_with(OciRuntimeConfig::default);
    for (k, v) in &layer.env {
        target.env.insert(k.clone(), v.clone());
    }
    if let Some(ref wd) = layer.working_dir {
        if !wd.is_empty() {
            target.working_dir = Some(wd.clone());
        }
    }
    if let Some(ref u) = layer.user {
        if !u.is_empty() {
            target.user = Some(u.clone());
        }
    }
    if !layer.entrypoint.is_empty() {
        target.entrypoint = layer.entrypoint.clone();
    }
    if !layer.cmd.is_empty() {
        target.cmd = layer.cmd.clone();
    }
    for (k, v) in &layer.labels {
        target.labels.insert(k.clone(), v.clone());
    }
    if layer.architecture.is_some() {
        target.architecture = layer.architecture.clone();
    }
    if layer.os.is_some() {
        target.os = layer.os.clone();
    }
}
