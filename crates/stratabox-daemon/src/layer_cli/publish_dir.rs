//! `stratabox layer publish-dir`: compile a local directory, tar archive, or OCI/`docker:` image
//! into a multi-device 256 KiB EROFS layer with a single contiguous `data.blob` per layer.

#[cfg(test)]
mod tests;

use super::oci_layout::{
    detect_archive_extension, ensure_tree_writable_best_effort, parse_oci_or_docker_layout,
};
use crate::bootstrap::stage_protected_static_shell;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use stratabox_proto::constants::ON_DEMAND_CHUNK_BYTES;
use stratabox_proto::models::{LayerKind, OciRuntimeConfig};
use stratabox_storage::fs_util::{
    extract_tarball_preserving_whiteouts, remove_any_entry, safe_layer_slug, sha256_file,
    writable_fallback_base_dir,
};
use stratabox_storage::{
    stage_oci_source_to_rootfs, ChunkedBackingStore, ChunkedBlobManifest, L2WatermarkConfig,
    LocalDirBackend, StorageMetrics,
};
use uuid::Uuid;

/// Options for [`publish_layer_dir`] (`stratabox layer publish-dir`).
#[derive(Debug, Clone)]
pub struct PublishLayerDirOptions {
    pub source: String,
    pub layer_id: String,
    pub kind: LayerKind,
    pub out_remote_dir: PathBuf,
    pub chunk_size_bytes: usize,
    pub image_ref: Option<String>,
    pub pull_if_missing: bool,
}

/// JSON summary emitted to stdout by `stratabox layer publish-dir`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublishedLayerDirSummary {
    pub layer_id: String,
    pub kind: LayerKind,
    pub slug: String,
    pub blob_slug: String,
    pub out_remote_dir: PathBuf,
    pub meta_size_bytes: u64,
    pub blob_size_bytes: u64,
    pub chunk_count: usize,
    pub sha256: String,
}

pub(super) struct Ext4StageGuard {
    path: PathBuf,
}

impl Ext4StageGuard {
    pub(super) fn new(prefix: &str) -> Result<Self> {
        let path =
            writable_fallback_base_dir().join(format!("{prefix}-{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&path)
            .with_context(|| format!("failed creating staging directory {}", path.display()))?;
        Ok(Self { path })
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for Ext4StageGuard {
    fn drop(&mut self) {
        ensure_tree_writable_best_effort(&self.path);
        let _ = remove_any_entry(&self.path);
    }
}

/// Compile a directory, `.tar`/`.tar.gz`/`.tar.tgz`/`.tar.zst` archive, or OCI/`docker:` image
/// into multi-device 256 KiB EROFS and publish it into `opts.out_remote_dir` using contiguous
/// single-file `data.blob` storage (`5` files per layer, zero `chunk_*.bin` files).
pub fn publish_layer_dir(opts: &PublishLayerDirOptions) -> Result<PublishedLayerDirSummary> {
    let layer_id = opts.layer_id.trim().to_string();
    if layer_id.is_empty() || layer_id.contains('\0') {
        bail!("--layer-id must be non-empty and contain no NUL bytes");
    }
    let raw_source = opts.source.trim();
    if raw_source.is_empty() {
        bail!("--source must not be empty");
    }
    if opts.out_remote_dir.as_os_str().is_empty() {
        bail!("--out-remote-dir must not be empty");
    }

    let chunk_size = if opts.chunk_size_bytes == 0 {
        ON_DEMAND_CHUNK_BYTES
    } else {
        opts.chunk_size_bytes
    };
    if chunk_size != ON_DEMAND_CHUNK_BYTES {
        bail!(
            "publish-dir requires --chunk-size={ON_DEMAND_CHUNK_BYTES} (256 KiB) for HTTP Range chunk alignment"
        );
    }

    let stage = Ext4StageGuard::new("stratabox-publish-dir")?;
    let (source_dir, oci_config) = resolve_publish_source(
        raw_source,
        opts.kind,
        opts.image_ref.as_deref(),
        opts.pull_if_missing,
        stage.path(),
    )?;

    fs::create_dir_all(&opts.out_remote_dir).with_context(|| {
        format!(
            "failed creating --out-remote-dir {}",
            opts.out_remote_dir.display()
        )
    })?;
    let had_archives = opts.out_remote_dir.join("archives").exists();
    let had_block_snapshots = opts.out_remote_dir.join("block_snapshots").exists();

    let backend = Arc::new(
        LocalDirBackend::new(&opts.out_remote_dir)
            .map_err(|e| anyhow::anyhow!("init LocalDirBackend: {e}"))?
            .with_contiguous_blobs(true),
    );
    let temp_l2 = stage.path().join("temp_l2");
    let store = ChunkedBackingStore::with_backend(
        backend,
        &temp_l2,
        L2WatermarkConfig::default(),
        Arc::new(StorageMetrics::new()),
    )
    .map_err(|e| anyhow::anyhow!("init ChunkedBackingStore: {e}"))?;

    let publish_res = store
        .publish_layer_with_oci_config(&layer_id, opts.kind, &source_dir, oci_config)
        .map_err(|e| anyhow::anyhow!("publish_layer_with_oci_config '{layer_id}' failed: {e}"));
    store.shutdown_blocking_cleanup();
    let layer_manifest = publish_res?;

    if !had_archives {
        let _ = fs::remove_dir(opts.out_remote_dir.join("archives"));
    }
    if !had_block_snapshots {
        let _ = fs::remove_dir(opts.out_remote_dir.join("block_snapshots"));
    }

    let slug = safe_layer_slug(&layer_id);
    let blob_slug = safe_layer_slug(&layer_manifest.blob_id);
    let blob_dir = opts.out_remote_dir.join("blobs").join(&blob_slug);
    let data_blob_path = blob_dir.join("data.blob");
    if !data_blob_path.exists() {
        fs::write(&data_blob_path, [])
            .with_context(|| format!("failed creating empty {}", data_blob_path.display()))?;
    }

    let blob_manifest_path = blob_dir.join("blob_manifest.json");
    let blob_manifest_bytes = fs::read(&blob_manifest_path)
        .with_context(|| format!("failed reading {}", blob_manifest_path.display()))?;
    let blob_manifest: ChunkedBlobManifest = serde_json::from_slice(&blob_manifest_bytes)
        .with_context(|| format!("invalid JSON in {}", blob_manifest_path.display()))?;

    let meta_path = opts
        .out_remote_dir
        .join("layers")
        .join(&slug)
        .join("meta.erofs");
    let meta_size_bytes = fs::metadata(&meta_path)
        .with_context(|| format!("failed statting {}", meta_path.display()))?
        .len();
    let blob_size_bytes = fs::metadata(&data_blob_path)
        .with_context(|| format!("failed statting {}", data_blob_path.display()))?
        .len();
    let sha256 = sha256_file(&meta_path)
        .map_err(|e| anyhow::anyhow!("sha256 {}: {e}", meta_path.display()))?;

    Ok(PublishedLayerDirSummary {
        layer_id,
        kind: opts.kind,
        slug,
        blob_slug,
        out_remote_dir: opts.out_remote_dir.clone(),
        meta_size_bytes,
        blob_size_bytes,
        chunk_count: blob_manifest.chunks.len(),
        sha256,
    })
}

fn has_oci_or_docker_markers(dir: &Path) -> bool {
    dir.join("oci-layout").is_file()
        || (dir.join("index.json").is_file() && dir.join("blobs").is_dir())
        || dir.join("manifest.json").is_file()
}

fn stage_oci_into(
    oci_source: &str,
    kind: LayerKind,
    image_ref: Option<&str>,
    pull_if_missing: bool,
    scratch: &Path,
) -> Result<(PathBuf, Option<OciRuntimeConfig>)> {
    let merged_dir = scratch.join("oci_rootfs");
    let cfg = stage_oci_source_to_rootfs(oci_source, image_ref, pull_if_missing, scratch, &merged_dir)
        .map_err(|e| anyhow::anyhow!("failed staging OCI source '{oci_source}': {e}"))?;
    if kind == LayerKind::Base {
        let _ = stage_protected_static_shell(&merged_dir, None);
    }
    Ok((merged_dir, Some(cfg)))
}

fn unpack_archive_file(archive_path: &Path, dst_dir: &Path, scratch: &Path) -> Result<()> {
    let ext = detect_archive_extension(archive_path, "")?;
    let typed_link = scratch.join(format!("source_archive.{ext}"));
    let _ = remove_any_entry(&typed_link);
    let abs_archive = fs::canonicalize(archive_path).unwrap_or_else(|_| archive_path.to_path_buf());
    if symlink(&abs_archive, &typed_link).is_err() {
        fs::copy(&abs_archive, &typed_link).with_context(|| {
            format!(
                "failed copying archive {} -> {}",
                abs_archive.display(),
                typed_link.display()
            )
        })?;
    }
    let res = extract_tarball_preserving_whiteouts(&typed_link, dst_dir).map_err(|e| {
        anyhow::anyhow!(
            "failed extracting archive {}: {e}",
            archive_path.display()
        )
    });
    let _ = remove_any_entry(&typed_link);
    res
}

fn resolve_publish_source(
    raw_source: &str,
    kind: LayerKind,
    image_ref: Option<&str>,
    pull_if_missing: bool,
    scratch: &Path,
) -> Result<(PathBuf, Option<OciRuntimeConfig>)> {
    if raw_source.starts_with("docker:") {
        return stage_oci_into(raw_source, kind, image_ref, pull_if_missing, scratch);
    }
    if let Some(oci_target) = raw_source.strip_prefix("oci:") {
        let trimmed = oci_target.trim();
        if trimmed.is_empty() {
            bail!("invalid 'oci:' source: expected 'oci:<layout_or_archive_path>'");
        }
        return stage_oci_into(trimmed, kind, image_ref, pull_if_missing, scratch);
    }

    let source_path = Path::new(raw_source);
    if !source_path.exists() {
        bail!("layer source '{}' does not exist", source_path.display());
    }

    if source_path.is_dir() {
        if has_oci_or_docker_markers(source_path) {
            match parse_oci_or_docker_layout(source_path, image_ref) {
                Ok(_) => {
                    return stage_oci_into(raw_source, kind, image_ref, false, scratch);
                }
                Err(err) => {
                    if source_path.join("oci-layout").is_file() || image_ref.is_some() {
                        return Err(err);
                    }
                }
            }
        } else if image_ref.is_some() {
            bail!(
                "--image-ref is only supported for OCI layout or `docker save` sources, got directory {}",
                source_path.display()
            );
        }
        return Ok((source_path.to_path_buf(), None));
    }

    if source_path.is_file() {
        let unpacked_dir = scratch.join("unpacked_archive");
        unpack_archive_file(source_path, &unpacked_dir, scratch)?;
        if has_oci_or_docker_markers(&unpacked_dir) {
            match parse_oci_or_docker_layout(&unpacked_dir, image_ref) {
                Ok(_) => {
                    let unpacked_str = unpacked_dir.to_string_lossy().into_owned();
                    let res = stage_oci_into(&unpacked_str, kind, image_ref, false, scratch);
                    ensure_tree_writable_best_effort(&unpacked_dir);
                    let _ = remove_any_entry(&unpacked_dir);
                    return res;
                }
                Err(err) => {
                    if unpacked_dir.join("oci-layout").is_file() || image_ref.is_some() {
                        return Err(err);
                    }
                }
            }
        } else if image_ref.is_some() {
            bail!(
                "--image-ref is only supported for OCI layout or `docker save` sources, got archive {}",
                source_path.display()
            );
        }
        return Ok((unpacked_dir, None));
    }

    bail!(
        "unsupported layer source '{}' (expected directory, tar archive, OCI layout, or docker:<ref>)",
        raw_source
    )
}
