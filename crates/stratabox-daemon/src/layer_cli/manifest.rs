//! OCI import manifest types, catalog registration, and startup reload helpers.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use stratabox_proto::constants::{COMPACTION_THRESHOLD_BYTES, ON_DEMAND_CHUNK_BYTES};
use stratabox_proto::models::{CreateSandboxRequest, LayerKind, OciRuntimeConfig};
use stratabox_storage::{LayerRecord, LinuxStorageProvider};

/// One compacted EROFS layer entry recorded inside [`OciImportManifest`] (ordered bottom -> top).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OciCompactedLayerEntry {
    pub layer_id: String,
    pub merged_oci_digests: Vec<String>,
    pub input_bytes_sum: u64,
    pub erofs_path: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blob_path: Option<PathBuf>,
    pub erofs_size_bytes: u64,
    pub blob_size_bytes: u64,
    pub sha256: String,
}

fn default_base_layer_kind() -> LayerKind {
    LayerKind::Base
}

/// Persistent import manifest JSON emitted by [`super::import_oci_image`] (`stratabox-daemon layer import-oci`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OciImportManifest {
    pub schema_version: u32,
    pub base_layer_id: String,
    #[serde(default = "default_base_layer_kind")]
    pub kind: LayerKind,
    pub source: String,
    pub multi_device: bool,
    pub chunk_size_bytes: usize,
    pub compaction_threshold_bytes: u64,
    pub input_layer_count: usize,
    /// Ordered bottom -> top (`[base_bottom, ..., base_top]`).
    pub compacted_layers: Vec<OciCompactedLayerEntry>,
    pub config: OciRuntimeConfig,
    pub manifest_path: PathBuf,
}

impl OciImportManifest {
    /// Build a `CreateSandboxRequest` pre-configured with `base_layer = Some(self.base_layer_id)`
    /// and the imported OCI image's `Env`, `WorkingDir`, and `User` metadata.
    pub fn to_create_sandbox_request(&self) -> CreateSandboxRequest {
        let mut req = CreateSandboxRequest {
            base_layer: Some(self.base_layer_id.clone()),
            ..CreateSandboxRequest::default()
        };
        self.config.apply_to_sandbox_request(&mut req);
        req
    }
}

/// Combined result returned by [`super::import_oci_into_provider`] after compiling an OCI source and
/// registering its EROFS layer(s) + [`OciRuntimeConfig`] into a live [`LinuxStorageProvider`].
#[derive(Debug, Clone)]
pub struct ImportedOciLayer {
    pub manifest: OciImportManifest,
    pub record: LayerRecord,
    pub oci_config: OciRuntimeConfig,
}

/// Options controlling offline OCI / Docker image conversion into EROFS layers.
#[derive(Debug, Clone)]
pub struct OciImportOptions {
    /// Path to `docker save` archive, OCI Image Layout directory, or `"docker:<image_ref>"`.
    pub source: String,
    /// Output directory where `.erofs` / `meta.erofs` + `data.blob` and manifest JSON are written.
    pub output_dir: PathBuf,
    /// Canonical StrataBox base layer ID (e.g. `"oci/alpine:3.20"`).
    pub base_layer_id: String,
    /// Target StrataBox [`LayerKind`] (`LayerKind::Base` by default).
    pub kind: LayerKind,
    /// Optional image tag/reference selector for multi-image archives/layouts.
    pub image_ref: Option<String>,
    /// Build multi-device EROFS (`meta.erofs` + `--blobdev` `data.blob`) when `true`.
    pub multi_device: bool,
    /// EROFS chunk size in bytes (`ON_DEMAND_CHUNK_BYTES` = 256 KiB default).
    pub chunk_size_bytes: usize,
    /// Offline consecutive base-layer compaction threshold (`COMPACTION_THRESHOLD_BYTES` = 3 GiB default).
    pub compaction_threshold_bytes: u64,
    /// Optional explicit output file path for `OciImportManifest` JSON.
    pub manifest_out: Option<PathBuf>,
    /// Optional `LinuxStorageProvider` root directory for immediate catalog registration.
    pub storage_root: Option<PathBuf>,
    /// Optional shared 3FS directory for cluster-wide publication.
    pub shared_3fs_dir: Option<PathBuf>,
    /// When `source` is `"docker:<image_ref>"` and local `docker image inspect` fails, run `docker pull`.
    pub pull_if_missing: bool,
}

impl OciImportOptions {
    pub fn new(
        source: impl Into<String>,
        output_dir: impl Into<PathBuf>,
        base_layer_id: impl Into<String>,
    ) -> Self {
        Self {
            source: source.into(),
            output_dir: output_dir.into(),
            base_layer_id: base_layer_id.into(),
            kind: LayerKind::Base,
            image_ref: None,
            multi_device: false,
            chunk_size_bytes: ON_DEMAND_CHUNK_BYTES,
            compaction_threshold_bytes: COMPACTION_THRESHOLD_BYTES,
            manifest_out: None,
            storage_root: None,
            shared_3fs_dir: None,
            pull_if_missing: false,
        }
    }
}

/// Register all compacted single-file or multi-device (`meta.erofs` + `data.blob`) EROFS layers
/// from an [`OciImportManifest`] into `provider`, bind `manifest.base_layer_id`, and attach
/// `manifest.config` via [`LinuxStorageProvider::set_layer_oci_config`].
pub fn register_oci_import_manifest(
    provider: &LinuxStorageProvider,
    manifest: &OciImportManifest,
) -> Result<LayerRecord> {
    if manifest.compacted_layers.is_empty() {
        bail!(
            "OCI import manifest for '{}' has zero compacted layers",
            manifest.base_layer_id
        );
    }

    let mut member_ids = Vec::with_capacity(manifest.compacted_layers.len());
    let mut last_rec = None;

    for entry in &manifest.compacted_layers {
        let rec = provider
            .register_erofs_image(
                &entry.layer_id,
                manifest.kind,
                &entry.erofs_path,
                entry.blob_path.as_deref(),
            )
            .map_err(|e| {
                anyhow::anyhow!(
                    "failed registering compacted OCI layer '{}': {e}",
                    entry.layer_id
                )
            })?;
        member_ids.push(entry.layer_id.clone());
        last_rec = Some(rec);
    }

    let base_rec = if manifest.compacted_layers.len() == 1 {
        let only = &manifest.compacted_layers[0];
        if only.layer_id != manifest.base_layer_id {
            provider
                .register_erofs_image(
                    &manifest.base_layer_id,
                    manifest.kind,
                    &only.erofs_path,
                    only.blob_path.as_deref(),
                )
                .map_err(|e| {
                    anyhow::anyhow!(
                        "failed registering single OCI base '{}': {e}",
                        manifest.base_layer_id
                    )
                })?
        } else {
            last_rec.expect("compacted_layers non-empty")
        }
    } else {
        provider
            .register_composite_layer(&manifest.base_layer_id, manifest.kind, member_ids)
            .map_err(|e| {
                anyhow::anyhow!(
                    "failed registering composite OCI base '{}': {e}",
                    manifest.base_layer_id
                )
            })?
    };

    provider.set_layer_oci_config(&manifest.base_layer_id, manifest.config.clone());
    Ok(provider
        .get_layer(&manifest.base_layer_id)
        .unwrap_or(base_rec))
}

/// Load an [`OciImportManifest`] JSON file from disk and register its base stack in `provider`.
pub fn register_oci_import_manifest_file(
    provider: &LinuxStorageProvider,
    manifest_path: &Path,
) -> Result<(OciImportManifest, LayerRecord)> {
    let raw = fs::read(manifest_path).with_context(|| {
        format!(
            "failed reading OCI import manifest {}",
            manifest_path.display()
        )
    })?;
    let manifest: OciImportManifest = serde_json::from_slice(&raw).with_context(|| {
        format!(
            "invalid OCI import manifest JSON at {}",
            manifest_path.display()
        )
    })?;
    let rec = register_oci_import_manifest(provider, &manifest)?;
    Ok((manifest, rec))
}

/// Scan `search_dirs` for persisted `*.oci-manifest.json` sidecar files on startup, registering
/// any backed EROFS layers not yet in `provider` and restoring [`OciRuntimeConfig`] via
/// [`LinuxStorageProvider::set_layer_oci_config`]. Returns the restored `layer_id`s.
pub fn load_persisted_oci_manifests(
    provider: &LinuxStorageProvider,
    search_dirs: &[&Path],
) -> Vec<String> {
    let mut visited_dirs: Vec<PathBuf> = Vec::new();
    let mut restored_ids: Vec<String> = Vec::new();

    for dir in search_dirs {
        if !dir.is_dir() {
            continue;
        }
        let canon = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
        if visited_dirs.contains(&canon) {
            continue;
        }
        visited_dirs.push(canon);

        let Ok(rd) = fs::read_dir(dir) else {
            continue;
        };
        let mut manifest_files: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.is_file()
                    && p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.ends_with(".oci-manifest.json"))
            })
            .collect();
        manifest_files.sort();

        for manifest_path in manifest_files {
            let Ok(raw) = fs::read(&manifest_path) else {
                tracing::warn!(
                    path = %manifest_path.display(),
                    "failed reading persisted OCI manifest on startup"
                );
                continue;
            };
            let Ok(mut manifest) = serde_json::from_slice::<OciImportManifest>(&raw) else {
                tracing::warn!(
                    path = %manifest_path.display(),
                    "ignoring invalid OCI manifest JSON on startup"
                );
                continue;
            };

            if provider.get_layer(&manifest.base_layer_id).is_some() {
                if provider.set_layer_oci_config(&manifest.base_layer_id, manifest.config.clone()) {
                    restored_ids.push(manifest.base_layer_id);
                }
                continue;
            }

            let mut all_present = !manifest.compacted_layers.is_empty();
            for entry in &mut manifest.compacted_layers {
                if !entry.erofs_path.is_file() {
                    if let Some(fname) = entry.erofs_path.file_name() {
                        let cand = dir.join(fname);
                        if cand.is_file() {
                            entry.erofs_path = cand;
                        }
                    }
                }
                if !entry.erofs_path.is_file() {
                    all_present = false;
                    break;
                }
                if let Some(ref mut bp) = entry.blob_path {
                    if !bp.is_file() {
                        if let Some(fname) = bp.file_name() {
                            let cand = dir.join(fname);
                            if cand.is_file() {
                                *bp = cand;
                            }
                        }
                    }
                    if !bp.is_file() {
                        all_present = false;
                        break;
                    }
                }
            }

            if !all_present {
                tracing::debug!(
                    layer_id = %manifest.base_layer_id,
                    path = %manifest_path.display(),
                    "skipping persisted OCI manifest whose EROFS files are missing"
                );
                continue;
            }

            match register_oci_import_manifest(provider, &manifest) {
                Ok(_) => restored_ids.push(manifest.base_layer_id),
                Err(e) => {
                    tracing::warn!(
                        layer_id = %manifest.base_layer_id,
                        path = %manifest_path.display(),
                        error = %e,
                        "failed registering persisted OCI manifest on startup"
                    );
                }
            }
        }
    }

    restored_ids
}
