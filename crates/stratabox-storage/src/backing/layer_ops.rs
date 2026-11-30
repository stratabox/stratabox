//! Layer publishing, convergent remote OCI cache upload, metadata prefetch, on-demand chunk
//! hydration, and virtual blob reading.

mod reader;
pub use reader::ChunkedBlobReader;

use super::core::{ChunkedBlobManifest, ChunkedLayerManifest, LayerEntryMeta};
use super::fuse_blob::{ChunkedFuseBlob, PrefetchedMultiDevLayer};
use super::indexer::{build_layer_entry_map, index_4k_blocks_file, normalize_lookup_key};
use super::ChunkedBackingStore;
use crate::erofs::{ErofsBuildOptions, ErofsBuilder};
use crate::fs_util::{remove_any_entry, safe_layer_slug, with_keyed_lock};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use stratabox_proto::constants::ON_DEMAND_CHUNK_BYTES;
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::models::{LayerKind, OciRuntimeConfig};
use uuid::Uuid;

struct BuildDirGuard(PathBuf);

impl Drop for BuildDirGuard {
    fn drop(&mut self) {
        let _ = remove_any_entry(&self.0);
    }
}

impl ChunkedBackingStore {
    /// Publish a directory tree to remote storage as a multi-device 256 KiB chunked EROFS layer
    /// (`meta.erofs` + 256 KiB chunk-indexed `data.blob` + compact `ChunkedLayerManifest`).
    pub fn publish_layer(
        &self,
        layer_id: impl Into<String>,
        kind: LayerKind,
        source_dir: &Path,
    ) -> ApiResult<ChunkedLayerManifest> {
        self.publish_layer_with_oci_config(layer_id, kind, source_dir, None)
    }

    /// Publish a directory tree with optional [`OciRuntimeConfig`] metadata to remote storage.
    pub fn publish_layer_with_oci_config(
        &self,
        layer_id: impl Into<String>,
        kind: LayerKind,
        source_dir: &Path,
        oci_config: Option<OciRuntimeConfig>,
    ) -> ApiResult<ChunkedLayerManifest> {
        let layer_id = layer_id.into();
        if !source_dir.exists() {
            return Err(ApiError::not_found(format!(
                "publish_layer source dir not found: {}",
                source_dir.display()
            )));
        }

        let slug = safe_layer_slug(&layer_id);
        fs::create_dir_all(&self.core.ext4_mount_cache_dir).map_err(|e| {
            ApiError::internal(format!(
                "mkdir {}: {e}",
                self.core.ext4_mount_cache_dir.display()
            ))
        })?;
        let build_dir = self
            .core
            .ext4_mount_cache_dir
            .join(format!(".layer-build-{slug}-{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&build_dir)
            .map_err(|e| ApiError::internal(format!("mkdir {}: {e}", build_dir.display())))?;
        let _guard = BuildDirGuard(build_dir.clone());

        let build_blob = build_dir.join("tmp_data.blob");
        let build_meta = build_dir.join("meta.erofs");

        let artifact = ErofsBuilder::build_from_dir(
            source_dir,
            &build_meta,
            &ErofsBuildOptions {
                chunk_size_bytes: ON_DEMAND_CHUNK_BYTES,
                strip_overlayfs_meta: false,
                blobdev_path: Some(build_blob.clone()),
                compressor: None,
                fixed_timestamp: Some(1_700_000_000),
            },
        )?;

        if !build_blob.exists() {
            fs::write(&build_blob, []).map_err(|e| ApiError::internal(e.to_string()))?;
        }

        let blob_id = format!("blob:{layer_id}");
        let (blob_manifest, entries) = (|| -> ApiResult<(ChunkedBlobManifest, _)> {
            let blob_manifest = self.core.publish_raw_blob(&blob_id, &build_blob)?;
            let (blob_len, block_index) = index_4k_blocks_file(&build_blob)?;
            let entries = build_layer_entry_map(source_dir, &build_blob, blob_len, &block_index)?;
            Ok((blob_manifest, entries))
        })()?;

        let manifest = ChunkedLayerManifest {
            layer_id: layer_id.clone(),
            kind,
            blob_id: blob_id.clone(),
            meta_erofs_bytes: artifact.image_size_bytes,
            blob_total_bytes: blob_manifest.total_bytes,
            chunk_size_bytes: ON_DEMAND_CHUNK_BYTES,
            entries,
            oci_config,
        };

        // Upload `meta.erofs` before `layer_manifest.json` so remote readers never observe a
        // manifest whose `meta.erofs` or `data.blob` is not yet fully durable.
        self.core
            .remote
            .put_file(&format!("layers/{slug}/meta.erofs"), &build_meta)?;
        self.core
            .remote
            .put_object(&format!("layers/{slug}/layer_id.txt"), layer_id.as_bytes())?;

        let json = serde_json::to_vec_pretty(&manifest)
            .map_err(|e| ApiError::internal(format!("serialize layer manifest: {e}")))?;
        self.core
            .remote
            .put_object(&format!("layers/{slug}/layer_manifest.json"), &json)?;

        self.core.evictor.register_layer_blob(&layer_id, &blob_id);
        self.core
            .blob_sizes
            .insert(blob_id, blob_manifest.total_bytes);

        // Drop stale local manifest/prefetch entry if overwriting an existing layer ID.
        self.prefetched_layers.remove(&layer_id);
        let _ = remove_any_entry(&self.core.local_l2_dir.join("layers").join(&slug));
        let _ = fs::remove_file(
            self.core
                .ext4_mount_cache_dir
                .join(format!("{slug}.meta.erofs")),
        );

        Ok(manifest)
    }

    /// Convergent multi-node layer publisher for automatic OCI-to-EROFS remote cache population.
    ///
    /// Returns `(manifest, uploaded_by_this_node)`. Uses content-addressed blob keys and atomic
    /// `put_object_if_absent` on `layers/<slug>/layer_manifest.json` so racing cluster nodes never
    /// clobber an already-published blob or manifest.
    pub fn publish_oci_layer_if_absent(
        &self,
        layer_id: &str,
        kind: LayerKind,
        source_dir: &Path,
        oci_config: Option<OciRuntimeConfig>,
    ) -> ApiResult<(ChunkedLayerManifest, bool)> {
        let slug = safe_layer_slug(layer_id);
        let manifest_key = format!("layers/{slug}/layer_manifest.json");

        if self.core.remote.head_object(&manifest_key)?.is_some() {
            let bytes = self.core.remote.get_object(&manifest_key)?;
            let existing: ChunkedLayerManifest = serde_json::from_slice(&bytes)
                .map_err(|e| ApiError::internal(format!("invalid remote layer manifest: {e}")))?;
            self.core
                .evictor
                .register_layer_blob(layer_id, &existing.blob_id);
            self.core
                .blob_sizes
                .insert(existing.blob_id.clone(), existing.blob_total_bytes);
            return Ok((existing, false));
        }

        fs::create_dir_all(&self.core.ext4_mount_cache_dir).map_err(|e| {
            ApiError::internal(format!(
                "mkdir {}: {e}",
                self.core.ext4_mount_cache_dir.display()
            ))
        })?;
        let build_dir = self.core.ext4_mount_cache_dir.join(format!(
            ".oci-layer-build-{slug}-{}",
            Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&build_dir)
            .map_err(|e| ApiError::internal(format!("mkdir {}: {e}", build_dir.display())))?;
        let _guard = BuildDirGuard(build_dir.clone());

        let build_blob = build_dir.join("tmp_data.blob");
        let build_meta = build_dir.join("meta.erofs");

        let artifact = ErofsBuilder::build_from_dir(
            source_dir,
            &build_meta,
            &ErofsBuildOptions {
                chunk_size_bytes: ON_DEMAND_CHUNK_BYTES,
                strip_overlayfs_meta: false,
                blobdev_path: Some(build_blob.clone()),
                compressor: None,
                fixed_timestamp: Some(1_700_000_000),
            },
        )?;

        if !build_blob.exists() {
            fs::write(&build_blob, []).map_err(|e| ApiError::internal(e.to_string()))?;
        }

        let sha_tag = &artifact.sha256[..artifact.sha256.len().min(12)];
        let blob_id = format!("blob:{layer_id}:{sha_tag}");
        let blob_manifest = self.core.publish_raw_blob(&blob_id, &build_blob)?;
        let (blob_len, block_index) = index_4k_blocks_file(&build_blob)?;
        let entries = build_layer_entry_map(source_dir, &build_blob, blob_len, &block_index)?;

        let meta_bytes = fs::read(&build_meta)
            .map_err(|e| ApiError::internal(format!("read built meta.erofs: {e}")))?;
        let _ = self
            .core
            .remote
            .put_object_if_absent(&format!("layers/{slug}/meta.erofs"), &meta_bytes)?;
        let _ = self
            .core
            .remote
            .put_object_if_absent(&format!("layers/{slug}/layer_id.txt"), layer_id.as_bytes())?;

        let candidate_manifest = ChunkedLayerManifest {
            layer_id: layer_id.to_string(),
            kind,
            blob_id: blob_id.clone(),
            meta_erofs_bytes: artifact.image_size_bytes,
            blob_total_bytes: blob_manifest.total_bytes,
            chunk_size_bytes: ON_DEMAND_CHUNK_BYTES,
            entries,
            oci_config,
        };
        let manifest_json = serde_json::to_vec_pretty(&candidate_manifest)
            .map_err(|e| ApiError::internal(format!("serialize OCI layer manifest: {e}")))?;

        let won = self
            .core
            .remote
            .put_object_if_absent(&manifest_key, &manifest_json)?;

        if won {
            self.core.evictor.register_layer_blob(layer_id, &blob_id);
            self.core
                .blob_sizes
                .insert(blob_id, blob_manifest.total_bytes);
            Ok((candidate_manifest, true))
        } else {
            let winner_bytes = self.core.remote.get_object(&manifest_key)?;
            let winner: ChunkedLayerManifest = serde_json::from_slice(&winner_bytes)
                .map_err(|e| ApiError::internal(format!("invalid winner layer manifest: {e}")))?;
            self.core
                .evictor
                .register_layer_blob(layer_id, &winner.blob_id);
            self.core
                .blob_sizes
                .insert(winner.blob_id.clone(), winner.blob_total_bytes);
            Ok((winner, false))
        }
    }

    /// Returns `true` if `layer_id` exists in the remote store (`S3RangeBackend` or `LocalDirBackend`).
    pub fn has_remote_layer(&self, layer_id: &str) -> bool {
        let slug = safe_layer_slug(layer_id);
        self.core
            .remote
            .head_object(&format!("layers/{slug}/layer_manifest.json"))
            .ok()
            .flatten()
            .is_some()
    }

    /// Returns `true` if `layer_id` is published in remote storage or already prefetched locally.
    pub fn has_layer(&self, layer_id: &str) -> bool {
        if self.prefetched_layers.contains_key(layer_id) {
            return true;
        }
        let slug = safe_layer_slug(layer_id);
        if self
            .core
            .local_l2_dir
            .join("layers")
            .join(&slug)
            .join("layer_manifest.json")
            .exists()
        {
            return true;
        }
        self.has_remote_layer(layer_id)
    }

    /// Prefetch compact layer metadata (`meta.erofs` + `layer_manifest.json`) to local L2
    /// and register a live `/dev/fuse` virtual `--blobdev` file without reading remote data chunks.
    pub fn prefetch_metadata(&self, layer_id: &str) -> ApiResult<PrefetchedMultiDevLayer> {
        if let Some(existing) = self.prefetched_layers.get(layer_id) {
            if existing.local_sparse_blob.exists() {
                self.core.metrics.record_l2_cache_hit(1);
                return Ok(existing.clone());
            }
        }

        with_keyed_lock(&self.core.layer_locks, layer_id.to_string(), || {
            if let Some(existing) = self.prefetched_layers.get(layer_id) {
                if existing.local_sparse_blob.exists() {
                    self.core.metrics.record_l2_cache_hit(1);
                    return Ok(existing.clone());
                }
            }

            let slug = safe_layer_slug(layer_id);
            let local_layer_dir = self.core.local_l2_dir.join("layers").join(&slug);
            let local_manifest_path = local_layer_dir.join("layer_manifest.json");
            fs::create_dir_all(&self.core.ext4_mount_cache_dir).map_err(|e| {
                ApiError::internal(format!(
                    "mkdir {}: {e}",
                    self.core.ext4_mount_cache_dir.display()
                ))
            })?;
            let local_meta_erofs = self
                .core
                .ext4_mount_cache_dir
                .join(format!("{slug}.meta.erofs"));

            let manifest: ChunkedLayerManifest =
                if local_manifest_path.exists() && local_meta_erofs.exists() {
                    self.core.metrics.record_l2_cache_hit(1);
                    let bytes = fs::read(&local_manifest_path)
                        .map_err(|e| ApiError::internal(e.to_string()))?;
                    serde_json::from_slice(&bytes)
                        .map_err(|e| ApiError::internal(format!("corrupt local manifest: {e}")))?
                } else {
                    let remote_manifest_key = format!("layers/{slug}/layer_manifest.json");
                    let remote_meta_key = format!("layers/{slug}/meta.erofs");

                    let manifest_bytes = self
                        .core
                        .remote
                        .get_object(&remote_manifest_key)
                        .map_err(|e| {
                            if e.code == stratabox_proto::error::ErrorCode::NotFound {
                                ApiError::not_found(format!(
                                    "remote layer {layer_id:?} not found in backing store"
                                ))
                            } else {
                                e
                            }
                        })?;
                    let parsed: ChunkedLayerManifest = serde_json::from_slice(&manifest_bytes)
                        .map_err(|e| ApiError::internal(format!("invalid remote manifest: {e}")))?;

                    fs::create_dir_all(&local_layer_dir).map_err(|e| {
                        ApiError::internal(format!("mkdir {}: {e}", local_layer_dir.display()))
                    })?;

                    if !local_meta_erofs.exists() {
                        let meta_bytes =
                            self.core.remote.get_object(&remote_meta_key).map_err(|e| {
                                if e.code == stratabox_proto::error::ErrorCode::NotFound {
                                    ApiError::not_found(format!(
                                        "remote meta.erofs for layer {layer_id:?} not found"
                                    ))
                                } else {
                                    e
                                }
                            })?;
                        let tmp_meta = self.core.ext4_mount_cache_dir.join(format!(
                            ".{slug}.meta.erofs.tmp.{}",
                            Uuid::new_v4().simple()
                        ));
                        fs::write(&tmp_meta, &meta_bytes).map_err(|e| {
                            ApiError::internal(format!(
                                "failed writing meta.erofs to {}: {e}",
                                tmp_meta.display()
                            ))
                        })?;
                        fs::rename(&tmp_meta, &local_meta_erofs).map_err(|e| {
                            let _ = fs::remove_file(&tmp_meta);
                            ApiError::internal(format!(
                                "failed renaming {} -> {}: {e}",
                                tmp_meta.display(),
                                local_meta_erofs.display()
                            ))
                        })?;
                    }

                    let tmp_manifest = local_layer_dir.join(format!(
                        ".layer_manifest.json.tmp.{}",
                        Uuid::new_v4().simple()
                    ));
                    fs::write(&tmp_manifest, &manifest_bytes)
                        .map_err(|e| ApiError::internal(e.to_string()))?;
                    fs::rename(&tmp_manifest, &local_manifest_path).map_err(|e| {
                        let _ = fs::remove_file(&tmp_manifest);
                        ApiError::internal(e.to_string())
                    })?;

                    self.core
                        .metrics
                        .record_metadata_prefetch(parsed.meta_erofs_bytes);
                    parsed
                };

            self.core
                .evictor
                .register_layer_blob(layer_id, &manifest.blob_id);
            self.core
                .blob_sizes
                .insert(manifest.blob_id.clone(), manifest.blob_total_bytes);

            let fuse_srv = self.fuse_lifecycle.ensure_server()?;
            let virtual_blob_name = format!("{slug}.data.blob");
            let fuse_blob_path = fuse_srv.register_file(
                virtual_blob_name,
                Arc::new(ChunkedFuseBlob {
                    core: Arc::clone(&self.core),
                    blob_id: manifest.blob_id.clone(),
                    total_bytes: manifest.blob_total_bytes,
                }),
            );

            let prepared = PrefetchedMultiDevLayer {
                manifest,
                local_meta_erofs,
                local_sparse_blob: fuse_blob_path,
            };
            self.prefetched_layers
                .insert(layer_id.to_string(), prepared.clone());
            Ok(prepared)
        })
    }

    /// `stat()` a path inside `layer_id` using prefetched metadata without reading remote chunks.
    pub fn stat_entry(&self, layer_id: &str, path: &str) -> ApiResult<Option<LayerEntryMeta>> {
        let prepared = self.prefetch_metadata(layer_id)?;
        let norm = normalize_lookup_key(path)?;
        Ok(prepared.manifest.entries.get(&norm).cloned())
    }

    /// List immediate children of `dir_path` inside `layer_id` using prefetched metadata.
    pub fn list_dir_entries(
        &self,
        layer_id: &str,
        dir_path: &str,
    ) -> ApiResult<Vec<LayerEntryMeta>> {
        let prepared = self.prefetch_metadata(layer_id)?;
        let prefix = normalize_lookup_key(dir_path)?;
        let mut out = Vec::new();
        for (k, meta) in &prepared.manifest.entries {
            if k.is_empty() {
                continue;
            }
            let parent = Path::new(k)
                .parent()
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_default();
            if parent == prefix {
                out.push(meta.clone());
            }
        }
        Ok(out)
    }

    /// Fetch a single 256 KiB chunk `chunk_idx` of `blob_id`, serving from persistent node-local L2
    /// cache on hit or pulling from remote storage (`LocalDirBackend` or `S3RangeBackend`) on miss.
    pub fn fetch_chunk(&self, blob_id: &str, chunk_idx: u32) -> ApiResult<Vec<u8>> {
        self.core.fetch_chunk(blob_id, chunk_idx)
    }
}
