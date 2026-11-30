//! Automatic singleflight OCI-to-EROFS remote cache conversion and source discovery.

use crate::fs_util::{remove_any_entry, with_keyed_lock};
use crate::oci::{
    find_in_oci_registry_dir, looks_like_oci_image_ref, normalize_oci_layer_id,
    stage_oci_source_to_rootfs,
};
use crate::provider::{LayerRecord, LinuxStorageProvider};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use stratabox_proto::error::ApiResult;
use stratabox_proto::models::LayerKind;
use uuid::Uuid;

struct StageCleanupGuard(PathBuf);

impl Drop for StageCleanupGuard {
    fn drop(&mut self) {
        let _ = remove_any_entry(&self.0);
    }
}

impl LinuxStorageProvider {
    /// Register a mapping from `layer_id` (e.g. `"python:3.12"`) to an OCI source path or
    /// `"docker:<ref>"` for on-demand OCI-to-EROFS remote cache conversion.
    pub fn register_oci_source(&self, layer_id: impl Into<String>, source: impl Into<String>) {
        let raw_id = layer_id.into();
        let src = source.into();
        let (canonical, _) = normalize_oci_layer_id(&raw_id);
        if canonical != raw_id {
            self.inner
                .oci_sources
                .insert(canonical.to_string(), src.clone());
        }
        self.inner.oci_sources.insert(raw_id, src);
    }

    pub(in crate::provider) fn resolve_auto_oci_source(
        &self,
        raw_id: &str,
        canonical_id: &str,
        had_scheme: bool,
    ) -> Option<String> {
        if let Some(s) = self.inner.oci_sources.get(raw_id) {
            return Some(s.value().clone());
        }
        if let Some(s) = self.inner.oci_sources.get(canonical_id) {
            return Some(s.value().clone());
        }
        if let Some(resolver) = &self.inner.config.oci_resolver {
            if let Some(p) = resolver(raw_id).or_else(|| resolver(canonical_id)) {
                return Some(p.to_string_lossy().to_string());
            }
        }
        if let Some(reg_dir) = &self.inner.config.oci_registry_dir {
            if let Some(p) = find_in_oci_registry_dir(reg_dir, canonical_id) {
                return Some(p.to_string_lossy().to_string());
            }
        }
        if let Ok(env_dir) = std::env::var("STRATABOX_OCI_REGISTRY_DIR") {
            let trimmed = env_dir.trim();
            if !trimmed.is_empty() {
                if let Some(p) = find_in_oci_registry_dir(Path::new(trimmed), canonical_id) {
                    return Some(p.to_string_lossy().to_string());
                }
            }
        }

        let as_path = Path::new(canonical_id);
        if as_path.exists() {
            let is_oci_dir =
                as_path.join("index.json").is_file() || as_path.join("manifest.json").is_file();
            let is_archive = as_path.is_file();
            if had_scheme || is_oci_dir || is_archive {
                return Some(canonical_id.to_string());
            }
        }

        if had_scheme {
            return Some(format!("docker:{canonical_id}"));
        }

        if looks_like_oci_image_ref(raw_id) {
            if self.inner.config.auto_pull_docker_oci {
                return Some(format!("docker:{canonical_id}"));
            }
            if Command::new("docker")
                .args(["image", "inspect", canonical_id])
                .output()
                .is_ok_and(|o| o.status.success())
            {
                return Some(format!("docker:{canonical_id}"));
            }
        }

        None
    }

    fn may_have_auto_oci_source(&self, raw_id: &str, canonical_id: &str, had_scheme: bool) -> bool {
        if had_scheme
            || self.inner.oci_sources.contains_key(raw_id)
            || self.inner.oci_sources.contains_key(canonical_id)
            || self.inner.config.oci_resolver.is_some()
            || self.inner.config.oci_registry_dir.is_some()
            || std::env::var_os("STRATABOX_OCI_REGISTRY_DIR").is_some()
        {
            return true;
        }
        looks_like_oci_image_ref(raw_id) || Path::new(canonical_id).exists()
    }

    pub(in crate::provider) fn try_auto_convert_oci_on_miss(
        &self,
        requested_id: &str,
        canonical_id: &str,
        had_scheme: bool,
    ) -> Option<ApiResult<Arc<LayerRecord>>> {
        if !self.may_have_auto_oci_source(requested_id, canonical_id, had_scheme) {
            return None;
        }

        let res = with_keyed_lock(
            &self.inner.oci_convert_locks,
            canonical_id.to_string(),
            || -> Option<ApiResult<Arc<LayerRecord>>> {
                if let Some(existing) = self.inner.catalog.get(canonical_id) {
                    return Some(Ok(Arc::clone(existing.value())));
                }
                if let Some(existing) = self.inner.catalog.get(requested_id) {
                    return Some(Ok(Arc::clone(existing.value())));
                }
                if let Some(bs) = &self.inner.backing_store {
                    if bs.has_layer(canonical_id) {
                        return Some(self.register_on_demand_remote_layer_arc(canonical_id));
                    }
                    if canonical_id != requested_id && bs.has_layer(requested_id) {
                        return Some(self.register_on_demand_remote_layer_arc(requested_id));
                    }
                }

                let source =
                    self.resolve_auto_oci_source(requested_id, canonical_id, had_scheme)?;
                Some(self.convert_and_publish_oci_locked(
                    canonical_id,
                    &source,
                    LayerKind::Base,
                    self.inner.config.auto_pull_docker_oci,
                ))
            },
        )?;

        Some(res.map(|canon_rec| {
            if requested_id != canonical_id {
                self.alias_catalog_layer(requested_id, &canon_rec)
            } else {
                canon_rec
            }
        }))
    }

    pub(in crate::provider) fn auto_convert_and_cache_oci_layer(
        &self,
        requested_id: &str,
        canonical_id: &str,
        source: &str,
        kind: LayerKind,
        pull_if_missing: bool,
    ) -> ApiResult<Arc<LayerRecord>> {
        let canon_rec = with_keyed_lock(
            &self.inner.oci_convert_locks,
            canonical_id.to_string(),
            || -> ApiResult<Arc<LayerRecord>> {
                if let Some(existing) = self.inner.catalog.get(canonical_id) {
                    return Ok(Arc::clone(existing.value()));
                }
                if let Some(existing) = self.inner.catalog.get(requested_id) {
                    return Ok(Arc::clone(existing.value()));
                }
                if let Some(bs) = &self.inner.backing_store {
                    if bs.has_layer(canonical_id) {
                        return self.register_on_demand_remote_layer_arc(canonical_id);
                    }
                    if canonical_id != requested_id && bs.has_layer(requested_id) {
                        return self.register_on_demand_remote_layer_arc(requested_id);
                    }
                }
                self.convert_and_publish_oci_locked(canonical_id, source, kind, pull_if_missing)
            },
        )?;

        if requested_id != canonical_id {
            Ok(self.alias_catalog_layer(requested_id, &canon_rec))
        } else {
            Ok(canon_rec)
        }
    }

    fn convert_and_publish_oci_locked(
        &self,
        canonical_id: &str,
        source: &str,
        kind: LayerKind,
        pull_if_missing: bool,
    ) -> ApiResult<Arc<LayerRecord>> {
        let stage_dir = self
            .inner
            .staging_dir
            .join(format!("oci-autoconvert-{}", Uuid::new_v4().simple()));
        let _stage_guard = StageCleanupGuard(stage_dir.clone());

        let oci_config = stage_oci_source_to_rootfs(
            source,
            Some(canonical_id),
            pull_if_missing,
            &self.inner.staging_dir,
            &stage_dir,
        )?;

        if let Some(bs) = &self.inner.backing_store {
            let (_manifest, _won) =
                bs.publish_oci_layer_if_absent(canonical_id, kind, &stage_dir, Some(oci_config))?;
            self.register_on_demand_remote_layer_arc(canonical_id)
        } else {
            let rec = self.import_directory(canonical_id, kind, &stage_dir)?;
            self.set_layer_oci_config(canonical_id, oci_config);
            Ok(self
                .inner
                .catalog
                .get(canonical_id)
                .map(|r| Arc::clone(r.value()))
                .unwrap_or_else(|| Arc::new(rec)))
        }
    }
}
