//! Shared 3FS metadata serialization, publication, and on-demand catalog discovery.

use super::Shared3fsStorageProvider;
use crate::fs_atomic::{atomic_copy_if_different, write_json_atomic};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::models::{LayerInfo, LayerKind, OciRuntimeConfig};
use stratabox_proto::traits::StorageProvider;
use stratabox_storage::fs_util::{safe_layer_slug, sha256_file};
use stratabox_storage::LayerBacking;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct Shared3fsCompositeComponent {
    pub(super) layer_id: String,
    pub(super) kind: LayerKind,
    pub(super) erofs_file: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) blob_file: Option<String>,
    #[serde(default)]
    pub(super) size_bytes: u64,
    #[serde(default)]
    pub(super) sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct Shared3fsLayerMeta {
    pub(super) layer_id: String,
    pub(super) kind: LayerKind,
    #[serde(default)]
    pub(super) erofs_file: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) blob_file: Option<String>,
    #[serde(default)]
    pub(super) size_bytes: u64,
    #[serde(default)]
    pub(super) sha256: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) composite_member_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) composite_components: Vec<Shared3fsCompositeComponent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) oci_config: Option<OciRuntimeConfig>,
}

fn write_meta_atomic(shared_dir: &Path, slug: &str, meta: &Shared3fsLayerMeta) -> ApiResult<()> {
    let dst = shared_dir.join(format!("{slug}.meta.json"));
    write_json_atomic(&dst, meta).map_err(|e| ApiError::internal(format!("{e:#}")))
}

impl Shared3fsStorageProvider {
    /// Publish an already-registered local EROFS layer (single-file, multi-device `--blobdev`, or
    /// multi-segment `CompositeStack`) and its optional [`OciRuntimeConfig`] into `shared_3fs_dir`
    /// so peer edges in the cluster can resolve and mount it on demand.
    pub fn publish_local_layer(&self, layer_id: &str) -> ApiResult<()> {
        let mut visited = HashSet::new();
        self.publish_local_layer_inner(layer_id, &mut visited)
    }

    fn publish_local_layer_inner(
        &self,
        layer_id: &str,
        visited: &mut HashSet<String>,
    ) -> ApiResult<()> {
        let Some(shared_dir) = &self.shared_3fs_dir else {
            return Ok(());
        };
        if !visited.insert(layer_id.to_string()) {
            return Ok(());
        }
        let Some(rec) = self.local.get_layer(layer_id) else {
            return Err(ApiError::not_found(format!(
                "local layer '{layer_id}' not found for 3FS publish"
            )));
        };

        let slug = safe_layer_slug(layer_id);
        match &rec.backing {
            LayerBacking::ErofsSingle { image_path } => {
                let erofs_name = format!("{slug}.erofs");
                atomic_copy_if_different(image_path, &shared_dir.join(&erofs_name))?;
                write_meta_atomic(
                    shared_dir,
                    &slug,
                    &Shared3fsLayerMeta {
                        layer_id: layer_id.to_string(),
                        kind: rec.kind,
                        erofs_file: erofs_name,
                        blob_file: None,
                        size_bytes: rec.size_bytes,
                        sha256: rec.sha256.clone(),
                        composite_member_ids: Vec::new(),
                        composite_components: Vec::new(),
                        oci_config: rec.oci_config.clone(),
                    },
                )?;
            }
            LayerBacking::ErofsMultiDev {
                meta_path,
                blob_path,
                ..
            } => {
                let erofs_name = format!("{slug}.meta.erofs");
                let blob_name = format!("{slug}.data.blob");
                atomic_copy_if_different(meta_path, &shared_dir.join(&erofs_name))?;
                atomic_copy_if_different(blob_path, &shared_dir.join(&blob_name))?;
                write_meta_atomic(
                    shared_dir,
                    &slug,
                    &Shared3fsLayerMeta {
                        layer_id: layer_id.to_string(),
                        kind: rec.kind,
                        erofs_file: erofs_name,
                        blob_file: Some(blob_name),
                        size_bytes: rec.size_bytes,
                        sha256: rec.sha256.clone(),
                        composite_member_ids: Vec::new(),
                        composite_components: Vec::new(),
                        oci_config: rec.oci_config.clone(),
                    },
                )?;
            }
            LayerBacking::CompositeStack { bottom_to_top_ids } => {
                let mut components = Vec::with_capacity(bottom_to_top_ids.len());
                for comp_id in bottom_to_top_ids {
                    self.publish_local_layer_inner(comp_id, visited)?;
                    if let Some(comp_rec) = self.local.get_layer(comp_id) {
                        let comp_slug = safe_layer_slug(comp_id);
                        match &comp_rec.backing {
                            LayerBacking::ErofsSingle { .. } => {
                                components.push(Shared3fsCompositeComponent {
                                    layer_id: comp_id.clone(),
                                    kind: comp_rec.kind,
                                    erofs_file: format!("{comp_slug}.erofs"),
                                    blob_file: None,
                                    size_bytes: comp_rec.size_bytes,
                                    sha256: comp_rec.sha256.clone(),
                                });
                            }
                            LayerBacking::ErofsMultiDev { .. } => {
                                components.push(Shared3fsCompositeComponent {
                                    layer_id: comp_id.clone(),
                                    kind: comp_rec.kind,
                                    erofs_file: format!("{comp_slug}.meta.erofs"),
                                    blob_file: Some(format!("{comp_slug}.data.blob")),
                                    size_bytes: comp_rec.size_bytes,
                                    sha256: comp_rec.sha256.clone(),
                                });
                            }
                            LayerBacking::CompositeStack { .. }
                            | LayerBacking::Directory { .. } => {}
                        }
                    }
                }
                write_meta_atomic(
                    shared_dir,
                    &slug,
                    &Shared3fsLayerMeta {
                        layer_id: layer_id.to_string(),
                        kind: rec.kind,
                        erofs_file: String::new(),
                        blob_file: None,
                        size_bytes: rec.size_bytes,
                        sha256: rec.sha256.clone(),
                        composite_member_ids: bottom_to_top_ids.clone(),
                        composite_components: components,
                        oci_config: rec.oci_config.clone(),
                    },
                )?;
            }
            LayerBacking::Directory { .. } => {}
        }
        Ok(())
    }

    /// Ensure `layer_id` (including all components of a `CompositeStack` and its persisted
    /// [`OciRuntimeConfig`]) is registered locally if it exists in `shared_3fs_dir`.
    pub fn ensure_synced_from_3fs(&self, layer_id: &str) -> ApiResult<bool> {
        let mut visited = HashSet::new();
        self.ensure_synced_from_3fs_inner(layer_id, &mut visited)
    }

    fn ensure_synced_from_3fs_inner(
        &self,
        layer_id: &str,
        visited: &mut HashSet<String>,
    ) -> ApiResult<bool> {
        if self.local.has_layer(layer_id) {
            return Ok(true);
        }
        let Some(shared_dir) = &self.shared_3fs_dir else {
            return Ok(false);
        };
        if !visited.insert(layer_id.to_string()) {
            return Err(ApiError::internal(format!(
                "cyclic CompositeStack metadata detected for layer '{layer_id}'"
            )));
        }
        let slug = safe_layer_slug(layer_id);
        let meta_path = shared_dir.join(format!("{slug}.meta.json"));
        if !meta_path.is_file() {
            return Ok(false);
        }

        let bytes = fs::read(&meta_path).map_err(|e| {
            ApiError::internal(format!(
                "failed reading 3FS meta {}: {e}",
                meta_path.display()
            ))
        })?;
        let meta: Shared3fsLayerMeta = serde_json::from_slice(&bytes).map_err(|e| {
            ApiError::internal(format!("invalid 3FS meta {}: {e}", meta_path.display()))
        })?;

        if !meta.composite_member_ids.is_empty() {
            let comp_by_id: HashMap<&str, &Shared3fsCompositeComponent> = meta
                .composite_components
                .iter()
                .map(|c| (c.layer_id.as_str(), c))
                .collect();

            for member_id in &meta.composite_member_ids {
                if self.local.has_layer(member_id) {
                    continue;
                }
                let synced = self.ensure_synced_from_3fs_inner(member_id, visited)?;
                if !synced {
                    if let Some(comp) = comp_by_id.get(member_id.as_str()) {
                        let erofs_path = shared_dir.join(&comp.erofs_file);
                        let blob_path = comp.blob_file.as_ref().map(|b| shared_dir.join(b));
                        self.local.register_erofs_image(
                            &comp.layer_id,
                            comp.kind,
                            &erofs_path,
                            blob_path.as_deref(),
                        )?;
                    } else {
                        return Err(ApiError::not_found(format!(
                            "composite component layer '{member_id}' missing in 3FS for '{}'",
                            meta.layer_id
                        )));
                    }
                }
            }

            self.local.register_composite_layer(
                &meta.layer_id,
                meta.kind,
                meta.composite_member_ids.clone(),
            )?;
            if let Some(oci_cfg) = meta.oci_config {
                self.local.set_layer_oci_config(&meta.layer_id, oci_cfg);
            }
            return Ok(true);
        }

        if meta.erofs_file.is_empty() {
            return Err(ApiError::internal(format!(
                "3FS meta {} has neither erofs_file nor composite_member_ids",
                meta_path.display()
            )));
        }

        let erofs_path = shared_dir.join(&meta.erofs_file);
        let blob_path = meta.blob_file.as_ref().map(|b| shared_dir.join(b));
        self.local.register_erofs_image(
            &meta.layer_id,
            meta.kind,
            &erofs_path,
            blob_path.as_deref(),
        )?;
        if let Some(oci_cfg) = meta.oci_config {
            self.local.set_layer_oci_config(&meta.layer_id, oci_cfg);
        }
        Ok(true)
    }

    fn is_meta_backing_present(meta: &Shared3fsLayerMeta, shared_dir: &Path) -> bool {
        if !meta.composite_member_ids.is_empty() {
            if !meta.composite_components.is_empty() {
                return meta.composite_components.iter().all(|comp| {
                    !comp.erofs_file.is_empty()
                        && shared_dir.join(&comp.erofs_file).is_file()
                        && comp
                            .blob_file
                            .as_ref()
                            .is_none_or(|b| shared_dir.join(b).is_file())
                });
            }
            return meta.composite_member_ids.iter().all(|id| {
                let slug = safe_layer_slug(id);
                shared_dir.join(format!("{slug}.meta.json")).is_file()
            });
        }

        !meta.erofs_file.is_empty()
            && shared_dir.join(&meta.erofs_file).is_file()
            && meta
                .blob_file
                .as_ref()
                .is_none_or(|b| shared_dir.join(b).is_file())
    }

    pub(super) fn list_shared_3fs_metas(&self) -> Vec<(Shared3fsLayerMeta, PathBuf)> {
        let Some(shared_dir) = &self.shared_3fs_dir else {
            return Vec::new();
        };
        let Ok(rd) = fs::read_dir(shared_dir) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for ent in rd.flatten() {
            let p = ent.path();
            if p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with(".meta.json"))
            {
                if let Ok(bytes) = fs::read(&p) {
                    if let Ok(meta) = serde_json::from_slice::<Shared3fsLayerMeta>(&bytes) {
                        if Self::is_meta_backing_present(&meta, shared_dir) {
                            out.push((meta, shared_dir.clone()));
                        }
                    }
                }
            }
        }
        out
    }

    pub(super) fn list_shared_3fs_layer_ids(&self) -> Vec<String> {
        self.list_shared_3fs_metas()
            .into_iter()
            .map(|(meta, _)| meta.layer_id)
            .collect()
    }

    pub(super) fn meta_to_layer_info(meta: Shared3fsLayerMeta, shared_dir: &Path) -> LayerInfo {
        let is_composite = !meta.composite_member_ids.is_empty();
        let size_bytes = if meta.size_bytes > 0 {
            meta.size_bytes
        } else if is_composite {
            meta.composite_components
                .iter()
                .map(|c| {
                    let e_len = fs::metadata(shared_dir.join(&c.erofs_file))
                        .map(|m| m.len())
                        .unwrap_or(0);
                    let b_len = c
                        .blob_file
                        .as_ref()
                        .and_then(|b| fs::metadata(shared_dir.join(b)).ok())
                        .map(|m| m.len())
                        .unwrap_or(0);
                    e_len.saturating_add(b_len)
                })
                .sum()
        } else {
            let erofs_path = shared_dir.join(&meta.erofs_file);
            let erofs_len = fs::metadata(&erofs_path).map(|m| m.len()).unwrap_or(0);
            let blob_len = meta
                .blob_file
                .as_ref()
                .and_then(|b| fs::metadata(shared_dir.join(b)).ok())
                .map(|m| m.len())
                .unwrap_or(0);
            erofs_len.saturating_add(blob_len)
        };
        let sha256 = if !meta.sha256.is_empty() {
            meta.sha256
        } else if !is_composite && !meta.erofs_file.is_empty() {
            sha256_file(&shared_dir.join(&meta.erofs_file)).unwrap_or_default()
        } else {
            String::new()
        };
        LayerInfo {
            layer_id: meta.layer_id,
            kind: meta.kind,
            size_bytes,
            sha256,
            edge_ids: Vec::new(),
            oci_config: meta.oci_config,
        }
    }

    pub(super) fn remove_shared_3fs_layer_files(&self, layer_id: &str) -> ApiResult<bool> {
        let Some(shared_dir) = &self.shared_3fs_dir else {
            return Ok(false);
        };
        let slug = safe_layer_slug(layer_id);
        let meta_path = shared_dir.join(format!("{slug}.meta.json"));

        // When deleting a composite layer, also remove its private `<layer_id>/part-*` segments.
        let mut child_ids: Vec<String> = Vec::new();
        if let Ok(bytes) = fs::read(&meta_path) {
            if let Ok(meta) = serde_json::from_slice::<Shared3fsLayerMeta>(&bytes) {
                let part_prefix = format!("{layer_id}/part-");
                for member_id in meta.composite_member_ids {
                    if member_id.starts_with(&part_prefix) {
                        child_ids.push(member_id);
                    }
                }
            }
        }

        let candidates = [
            shared_dir.join(format!("{slug}.erofs")),
            shared_dir.join(format!("{slug}.meta.erofs")),
            shared_dir.join(format!("{slug}.data.blob")),
            meta_path,
        ];
        let mut removed_any = false;
        for path in &candidates {
            match fs::remove_file(path) {
                Ok(()) => removed_any = true,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(ApiError::internal(format!(
                        "failed removing shared 3FS layer file {}: {e}",
                        path.display()
                    )));
                }
            }
        }
        for child_id in child_ids {
            if self.remove_shared_3fs_layer_files(&child_id)? {
                removed_any = true;
            }
        }
        Ok(removed_any)
    }

    pub(super) fn read_shared_oci_config(&self, layer_id: &str) -> Option<OciRuntimeConfig> {
        let shared_dir = self.shared_3fs_dir.as_ref()?;
        let slug = safe_layer_slug(layer_id);
        let meta_path = shared_dir.join(format!("{slug}.meta.json"));
        let bytes = fs::read(meta_path).ok()?;
        let meta: Shared3fsLayerMeta = serde_json::from_slice(&bytes).ok()?;
        meta.oci_config
    }
}
