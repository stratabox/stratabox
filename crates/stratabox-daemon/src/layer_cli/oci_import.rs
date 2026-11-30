//! Offline OCI/Docker image conversion into compacted single-file or multi-device EROFS layers.

use super::manifest::{
    register_oci_import_manifest, ImportedOciLayer, OciCompactedLayerEntry, OciImportManifest,
    OciImportOptions,
};
use super::oci_layout::{
    detect_archive_extension, ensure_dirs_owner_writable, ensure_minimal_rootfs_skeleton,
    ensure_tree_writable_best_effort, parse_oci_or_docker_layout, prepare_oci_source_dir,
};
use crate::bootstrap::stage_protected_static_shell;
use crate::fs_atomic::{atomic_copy_file, default_writable_work_base_dir, write_json_atomic};
use crate::storage_sync::Shared3fsStorageProvider;
use anyhow::{bail, Context, Result};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use stratabox_proto::constants::{COMPACTION_THRESHOLD_BYTES, ON_DEMAND_CHUNK_BYTES};
use stratabox_storage::fs_util::{
    apply_layer_onto_stage, dir_logical_size_bytes, extract_tarball_preserving_whiteouts,
    is_on_tmpfs, remove_any_entry, safe_layer_slug, sha256_file,
};
use stratabox_storage::{
    plan_compaction_groups, ErofsBuildOptions, ErofsBuilder, LinuxStorageProvider,
};
use uuid::Uuid;

struct Ext4ScratchGuard {
    path: PathBuf,
}

impl Ext4ScratchGuard {
    fn new(prefix: &str) -> Result<Self> {
        let path =
            default_writable_work_base_dir().join(format!("{prefix}-{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&path)
            .with_context(|| format!("failed creating scratch dir {}", path.display()))?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for Ext4ScratchGuard {
    fn drop(&mut self) {
        ensure_tree_writable_best_effort(&self.path);
        let _ = remove_any_entry(&self.path);
    }
}

/// Convert an OCI Image Layout directory, `docker save` archive (`.tar` / `.tar.gz` / `.tar.zst`),
/// or local `docker:<image_ref>` into offline-compacted (`<= threshold_bytes`) single-file or
/// multi-device (`meta.erofs` + `--blobdev` `data.blob`) EROFS base layers and write an
/// [`OciImportManifest`] JSON file.
pub fn import_oci_image(opts: &OciImportOptions) -> Result<OciImportManifest> {
    if opts.base_layer_id.trim().is_empty() {
        bail!("base_layer_id must not be empty");
    }
    let chunk_size_bytes = if opts.chunk_size_bytes == 0 {
        ON_DEMAND_CHUNK_BYTES
    } else {
        opts.chunk_size_bytes
    };
    let threshold_bytes = if opts.compaction_threshold_bytes == 0 {
        COMPACTION_THRESHOLD_BYTES
    } else {
        opts.compaction_threshold_bytes
    };

    fs::create_dir_all(&opts.output_dir).with_context(|| {
        format!(
            "failed creating OCI output_dir {}",
            opts.output_dir.display()
        )
    })?;

    let scratch = Ext4ScratchGuard::new("stratabox-oci-import")?;
    let layout_root = prepare_oci_source_dir(&opts.source, opts.pull_if_missing, scratch.path())?;
    let resolved = parse_oci_or_docker_layout(&layout_root, opts.image_ref.as_deref())?;

    if resolved.layers.is_empty() {
        bail!(
            "OCI image '{}' contains zero filesystem layers",
            opts.source
        );
    }

    let unpacked_root = scratch.path().join("unpacked_layers");
    fs::create_dir_all(&unpacked_root)?;

    let mut unpacked_dirs = Vec::with_capacity(resolved.layers.len());
    let mut layer_sizes = Vec::with_capacity(resolved.layers.len());

    for (idx, layer) in resolved.layers.iter().enumerate() {
        let ext = detect_archive_extension(&layer.blob_path, &layer.media_type)?;
        let typed_tar = scratch.path().join(format!("layer_blob_{idx}.{ext}"));
        if symlink(&layer.blob_path, &typed_tar).is_err() {
            fs::copy(&layer.blob_path, &typed_tar)?;
        }

        let layer_dir = unpacked_root.join(format!("layer_{idx:04}"));
        extract_tarball_preserving_whiteouts(&typed_tar, &layer_dir).map_err(|e| {
            anyhow::anyhow!(
                "failed unpacking OCI layer #{idx} ({}): {e}",
                layer.digest_or_id
            )
        })?;

        let logical_sz = dir_logical_size_bytes(&layer_dir);
        let eff_sz = if logical_sz > 0 {
            logical_sz
        } else {
            layer.declared_size.unwrap_or(0)
        };
        unpacked_dirs.push(layer_dir);
        layer_sizes.push(eff_sz);
    }

    let groups = plan_compaction_groups(&layer_sizes, threshold_bytes);
    let total_groups = groups.len();
    let base_slug = safe_layer_slug(&opts.base_layer_id);

    let build_on_scratch = is_on_tmpfs(&opts.output_dir) && !is_on_tmpfs(scratch.path());
    let mut compacted_entries = Vec::with_capacity(total_groups);

    for (group_idx, range) in groups.into_iter().enumerate() {
        let input_sum: u64 = layer_sizes[range.clone()].iter().copied().sum();
        let merged_digests: Vec<String> = resolved.layers[range.clone()]
            .iter()
            .map(|l| l.digest_or_id.clone())
            .collect();

        let group_layer_id = if total_groups == 1 {
            opts.base_layer_id.clone()
        } else {
            format!("{}/part-{group_idx}", opts.base_layer_id)
        };
        let group_slug = if total_groups == 1 {
            base_slug.clone()
        } else {
            safe_layer_slug(&group_layer_id)
        };

        let group_stage = scratch.path().join(format!("compacted_stage_{group_idx}"));
        fs::create_dir_all(&group_stage)?;

        for member_idx in range {
            ensure_dirs_owner_writable(&group_stage);
            apply_layer_onto_stage(&unpacked_dirs[member_idx], &group_stage, true).map_err(
                |e| {
                    anyhow::anyhow!(
                        "failed merging OCI layer #{member_idx} into group #{group_idx}: {e}"
                    )
                },
            )?;
        }

        if group_idx == 0 {
            ensure_minimal_rootfs_skeleton(&group_stage, resolved.config.working_dir.as_deref())?;
        }
        if group_idx + 1 == total_groups {
            ensure_dirs_owner_writable(&group_stage);
            let _ = stage_protected_static_shell(&group_stage, None);
        }

        let (final_erofs, final_blob) = if opts.multi_device {
            (
                opts.output_dir.join(format!("{group_slug}.meta.erofs")),
                Some(opts.output_dir.join(format!("{group_slug}.data.blob"))),
            )
        } else {
            (opts.output_dir.join(format!("{group_slug}.erofs")), None)
        };

        let build_uid = &Uuid::new_v4().simple().to_string()[..8];
        let (build_erofs_path, build_blob_path) = if build_on_scratch {
            (
                scratch
                    .path()
                    .join(format!("{group_slug}.{build_uid}.build.erofs")),
                final_blob.as_ref().map(|_| {
                    scratch
                        .path()
                        .join(format!("{group_slug}.{build_uid}.build.blob"))
                }),
            )
        } else {
            (
                opts.output_dir
                    .join(format!(".{group_slug}.{build_uid}.build.erofs")),
                final_blob.as_ref().map(|_| {
                    opts.output_dir
                        .join(format!(".{group_slug}.{build_uid}.build.blob"))
                }),
            )
        };

        let art = match ErofsBuilder::build_from_dir(
            &group_stage,
            &build_erofs_path,
            &ErofsBuildOptions {
                chunk_size_bytes,
                strip_overlayfs_meta: false,
                blobdev_path: build_blob_path.clone(),
                compressor: None,
                fixed_timestamp: Some(1_700_000_000),
            },
        ) {
            Ok(art) => art,
            Err(e) => {
                let _ = fs::remove_file(&build_erofs_path);
                if let Some(ref bbp) = build_blob_path {
                    let _ = fs::remove_file(bbp);
                }
                bail!("mkfs.erofs failed for OCI group #{group_idx}: {e}");
            }
        };

        if let Some(ref bbp) = build_blob_path {
            if !bbp.exists() {
                fs::write(bbp, [])?;
            }
        }

        if build_on_scratch {
            atomic_copy_file(&build_erofs_path, &final_erofs)?;
            if let (Some(src_b), Some(dst_b)) = (&build_blob_path, &final_blob) {
                atomic_copy_file(src_b, dst_b)?;
            }
        } else {
            if let (Some(src_b), Some(dst_b)) = (&build_blob_path, &final_blob) {
                fs::rename(src_b, dst_b).with_context(|| {
                    format!(
                        "failed renaming OCI blob {} -> {}",
                        src_b.display(),
                        dst_b.display()
                    )
                })?;
            }
            fs::rename(&build_erofs_path, &final_erofs).with_context(|| {
                format!(
                    "failed renaming OCI EROFS {} -> {}",
                    build_erofs_path.display(),
                    final_erofs.display()
                )
            })?;
        }

        let erofs_size_bytes = fs::metadata(&final_erofs)?.len();
        let blob_size_bytes = match &final_blob {
            Some(bp) => fs::metadata(bp).map(|m| m.len()).unwrap_or(0),
            None => 0,
        };
        let sha256 = sha256_file(&final_erofs)
            .map_err(|e| anyhow::anyhow!("sha256 {}: {e}", final_erofs.display()))?;

        ensure_tree_writable_best_effort(&group_stage);
        let _ = remove_any_entry(&group_stage);

        compacted_entries.push(OciCompactedLayerEntry {
            layer_id: group_layer_id,
            merged_oci_digests: merged_digests,
            input_bytes_sum: input_sum,
            erofs_path: final_erofs,
            blob_path: final_blob,
            erofs_size_bytes,
            blob_size_bytes,
            sha256: if art.sha256.is_empty() {
                sha256
            } else {
                art.sha256
            },
        });
    }

    let manifest_path = opts.manifest_out.clone().unwrap_or_else(|| {
        opts.output_dir
            .join(format!("{base_slug}.oci-manifest.json"))
    });

    let manifest = OciImportManifest {
        schema_version: 1,
        base_layer_id: opts.base_layer_id.clone(),
        kind: opts.kind,
        source: opts.source.clone(),
        multi_device: opts.multi_device,
        chunk_size_bytes,
        compaction_threshold_bytes: threshold_bytes,
        input_layer_count: resolved.layers.len(),
        compacted_layers: compacted_entries,
        config: resolved.config,
        manifest_path: manifest_path.clone(),
    };

    write_json_atomic(&manifest_path, &manifest)?;

    if let Some(ref storage_root) = opts.storage_root {
        let local = LinuxStorageProvider::new(storage_root)
            .map_err(|e| anyhow::anyhow!("init LinuxStorageProvider: {e}"))?;
        let sync_provider = Shared3fsStorageProvider::new(local, opts.shared_3fs_dir.clone())?;
        register_oci_import_manifest(sync_provider.local(), &manifest)?;
        sync_provider
            .publish_local_layer(&manifest.base_layer_id)
            .map_err(|e| {
                anyhow::anyhow!("publish_local_layer '{}': {e}", manifest.base_layer_id)
            })?;
    }

    Ok(manifest)
}

/// Compile an OCI image (`docker:<ref>`, local OCI layout directory, or `docker save` / `oci_tar`
/// archive), write `<slug>.oci-manifest.json`, and register both the EROFS layer(s) (single or
/// `CompositeStack`) and extracted [`stratabox_proto::models::OciRuntimeConfig`] into a live [`LinuxStorageProvider`].
pub fn import_oci_into_provider(
    provider: &LinuxStorageProvider,
    opts: &OciImportOptions,
) -> Result<ImportedOciLayer> {
    let mut effective = opts.clone();
    effective.storage_root = None;
    effective.shared_3fs_dir = None;
    if effective.output_dir.as_os_str().is_empty() {
        effective.output_dir = provider.images_dir().to_path_buf();
    }

    let manifest = import_oci_image(&effective)?;
    let record = register_oci_import_manifest(provider, &manifest)?;
    let oci_config = record
        .oci_config
        .clone()
        .unwrap_or_else(|| manifest.config.clone());
    Ok(ImportedOciLayer {
        manifest,
        record,
        oci_config,
    })
}
