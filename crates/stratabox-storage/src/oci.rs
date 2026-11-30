//! OCI Image Layout (`index.json` + `blobs/`), `docker save` (`manifest.json`), and `docker:<ref>`
//! parser and staging builder for centralized OCI-to-EROFS remote cache conversion.

mod manifest;

use crate::fs_util::{
    apply_layer_onto_stage, extract_tarball_preserving_whiteouts, remove_any_entry, safe_layer_slug,
};
use manifest::{
    detect_archive_extension, ensure_dirs_owner_writable, ensure_minimal_rootfs_skeleton,
    parse_docker_save_manifest, parse_oci_config_file, resolve_oci_blob_path,
    resolve_oci_manifest_recursive, select_index_descriptor, OciIndexJson, ResolvedOciImage,
    ResolvedOciLayerBlob,
};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::models::OciRuntimeConfig;
use uuid::Uuid;

/// Custom resolver mapping an OCI image reference (e.g. `"python:3.12"`) to a local OCI Image
/// Layout directory or archive file path.
pub type OciSourceResolver = Arc<dyn Fn(&str) -> Option<PathBuf> + Send + Sync>;

/// Strip an optional `"docker:"` or `"oci:"` scheme prefix from `layer_id`, returning
/// `(canonical_layer_id, had_explicit_oci_scheme)`.
pub fn normalize_oci_layer_id(raw: &str) -> (&str, bool) {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("docker:") {
        let r = rest.trim();
        if !r.is_empty() {
            return (r, true);
        }
    }
    if let Some(rest) = trimmed.strip_prefix("oci:") {
        let r = rest.trim();
        if !r.is_empty() {
            return (r, true);
        }
    }
    (trimmed, false)
}

/// Heuristic check for whether `layer_id` looks like an external OCI image reference
/// (`"docker:..."`, `"oci:..."`, `"python:3.12"`, `"ghcr.io/org/app:v1"`) rather than a StrataBox
/// internal workspace/toolkit/base namespace (`"ws/..."`, `"tk/..."`, `"toolkit/..."`, `"base/..."`).
pub fn looks_like_oci_image_ref(layer_id: &str) -> bool {
    let trimmed = layer_id.trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.starts_with("docker:") || trimmed.starts_with("oci:") {
        return true;
    }
    for internal_prefix in [
        "ws/",
        "tk/",
        "toolkit/",
        "base/",
        "base:",
        "snap_blob:",
        "vm_disk:",
        "blob:",
    ] {
        if trimmed.starts_with(internal_prefix) {
            return false;
        }
    }
    trimmed.contains(':') || trimmed.contains('@')
}

/// Locate an OCI image layout directory or tarball inside `registry_dir` matching `image_ref`.
pub fn find_in_oci_registry_dir(registry_dir: &Path, image_ref: &str) -> Option<PathBuf> {
    if !registry_dir.is_dir() {
        return None;
    }
    let (clean_ref, _) = normalize_oci_layer_id(image_ref);
    let sanitized = clean_ref.replace(['/', ':', '@'], "_");
    let slug = safe_layer_slug(clean_ref);

    let mut candidates = vec![
        registry_dir.join(clean_ref),
        registry_dir.join(&sanitized),
        registry_dir.join(&slug),
    ];
    for base in [clean_ref, sanitized.as_str(), slug.as_str()] {
        for ext in ["tar", "tar.gz", "tgz", "tar.zst"] {
            candidates.push(registry_dir.join(format!("{base}.{ext}")));
        }
    }
    for cand in candidates {
        if cand.exists() {
            return Some(cand);
        }
    }

    // Also support a shared multi-image OCI Image Layout (`registry_dir/index.json` + `blobs/`)
    // or `docker save` layout (`registry_dir/manifest.json`) containing `clean_ref` by annotation/tag.
    let is_layout_root = (registry_dir.join("index.json").is_file()
        && registry_dir.join("blobs").is_dir())
        || registry_dir.join("manifest.json").is_file();
    if is_layout_root && parse_oci_or_docker_layout(registry_dir, Some(clean_ref)).is_ok() {
        return Some(registry_dir.to_path_buf());
    }

    None
}

struct ScratchCleanupGuard(PathBuf);

impl Drop for ScratchCleanupGuard {
    fn drop(&mut self) {
        ensure_dirs_owner_writable(&self.0);
        let _ = remove_any_entry(&self.0);
    }
}

/// Unpack and merge all layers of an OCI Image Layout directory, `docker save` / OCI tarball, or
/// `"docker:<image_ref>"` into `dst_stage_dir` (preserving `.wh.` whiteouts and rootfs skeleton),
/// returning the extracted [`OciRuntimeConfig`].
pub fn stage_oci_source_to_rootfs(
    source: &str,
    image_ref_hint: Option<&str>,
    pull_if_missing: bool,
    work_parent_dir: &Path,
    dst_stage_dir: &Path,
) -> ApiResult<OciRuntimeConfig> {
    fs::create_dir_all(work_parent_dir).map_err(|e| {
        ApiError::internal(format!(
            "mkdir OCI work parent {}: {e}",
            work_parent_dir.display()
        ))
    })?;
    let scratch = work_parent_dir.join(format!(".oci-stage-{}", Uuid::new_v4().simple()));
    fs::create_dir_all(&scratch)
        .map_err(|e| ApiError::internal(format!("mkdir OCI scratch {}: {e}", scratch.display())))?;
    let _guard = ScratchCleanupGuard(scratch.clone());

    let layout_root = prepare_oci_source_dir(source, pull_if_missing, &scratch)?;
    let resolved = parse_oci_or_docker_layout(&layout_root, image_ref_hint)?;
    if resolved.layers.is_empty() {
        return Err(ApiError::invalid_argument(format!(
            "OCI image source {source:?} contains zero filesystem layers"
        )));
    }

    remove_any_entry(dst_stage_dir)?;
    fs::create_dir_all(dst_stage_dir).map_err(|e| {
        ApiError::internal(format!(
            "mkdir OCI dst_stage_dir {}: {e}",
            dst_stage_dir.display()
        ))
    })?;

    let unpacked_root = scratch.join("unpacked_layers");
    fs::create_dir_all(&unpacked_root)
        .map_err(|e| ApiError::internal(format!("mkdir {}: {e}", unpacked_root.display())))?;

    for (idx, layer) in resolved.layers.iter().enumerate() {
        let ext = detect_archive_extension(&layer.blob_path, &layer.media_type)?;
        let typed_tar = scratch.join(format!("layer_blob_{idx}.{ext}"));
        if symlink(&layer.blob_path, &typed_tar).is_err() {
            fs::copy(&layer.blob_path, &typed_tar).map_err(|e| {
                ApiError::internal(format!(
                    "copy OCI layer blob {}: {e}",
                    layer.blob_path.display()
                ))
            })?;
        }

        let layer_dir = unpacked_root.join(format!("layer_{idx:04}"));
        extract_tarball_preserving_whiteouts(&typed_tar, &layer_dir).map_err(|e| {
            ApiError::invalid_argument(format!(
                "failed unpacking OCI layer #{idx} ({}): {e}",
                layer.digest_or_id
            ))
        })?;

        ensure_dirs_owner_writable(dst_stage_dir);
        apply_layer_onto_stage(&layer_dir, dst_stage_dir, true).map_err(|e| {
            ApiError::internal(format!(
                "failed merging OCI layer #{idx} onto stage dir: {e}"
            ))
        })?;
        ensure_dirs_owner_writable(&layer_dir);
        let _ = remove_any_entry(&layer_dir);
    }

    ensure_minimal_rootfs_skeleton(dst_stage_dir, resolved.config.working_dir.as_deref());
    Ok(resolved.config)
}

fn prepare_oci_source_dir(
    source: &str,
    pull_if_missing: bool,
    scratch: &Path,
) -> ApiResult<PathBuf> {
    if let Some(docker_ref) = source.strip_prefix("docker:") {
        let image_ref = docker_ref.trim();
        if image_ref.is_empty() {
            return Err(ApiError::invalid_argument(
                "invalid 'docker:' image reference: expected 'docker:<image_ref>'",
            ));
        }
        let inspect = Command::new("docker")
            .arg("image")
            .arg("inspect")
            .arg(image_ref)
            .output();

        let local_present = inspect.as_ref().is_ok_and(|o| o.status.success());
        if !local_present {
            if !pull_if_missing {
                return Err(ApiError::not_found(format!(
                    "local docker image {image_ref:?} not found"
                )));
            }
            let pull = Command::new("docker")
                .arg("pull")
                .arg(image_ref)
                .output()
                .map_err(|e| {
                    ApiError::not_found(format!("failed invoking `docker pull {image_ref}`: {e}"))
                })?;
            if !pull.status.success() {
                return Err(ApiError::not_found(format!(
                    "`docker pull {image_ref}` failed: {}",
                    String::from_utf8_lossy(&pull.stderr).trim()
                )));
            }
        }

        let exported_tar = scratch.join("docker_save_export.tar");
        let out = Command::new("docker")
            .arg("save")
            .arg("-o")
            .arg(&exported_tar)
            .arg(image_ref)
            .output()
            .map_err(|e| {
                ApiError::internal(format!("failed invoking `docker save {image_ref}`: {e}"))
            })?;
        if !out.status.success() {
            return Err(ApiError::internal(format!(
                "`docker save {image_ref}` failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        let unpack_dir = scratch.join("archive_unpacked");
        unpack_outer_archive(&exported_tar, &unpack_dir)?;
        let _ = fs::remove_file(&exported_tar);
        return Ok(unpack_dir);
    }

    let source_path = Path::new(source);
    if !source_path.exists() {
        return Err(ApiError::not_found(format!(
            "OCI source '{}' does not exist",
            source_path.display()
        )));
    }
    if source_path.is_dir() {
        return Ok(source_path.to_path_buf());
    }
    if source_path.is_file() {
        let unpack_dir = scratch.join("archive_unpacked");
        unpack_outer_archive(source_path, &unpack_dir)?;
        return Ok(unpack_dir);
    }

    Err(ApiError::invalid_argument(format!(
        "unsupported OCI source {source:?}"
    )))
}

fn unpack_outer_archive(archive_path: &Path, dest_dir: &Path) -> ApiResult<()> {
    let ext = detect_archive_extension(archive_path, "")?;
    let typed_link = dest_dir.with_extension(format!("outer.{ext}"));
    let _ = remove_any_entry(&typed_link);
    let abs_archive = fs::canonicalize(archive_path).unwrap_or_else(|_| archive_path.to_path_buf());
    if symlink(&abs_archive, &typed_link).is_err() {
        fs::copy(&abs_archive, &typed_link)
            .map_err(|e| ApiError::internal(format!("copy {}: {e}", abs_archive.display())))?;
    }
    let res = extract_tarball_preserving_whiteouts(&typed_link, dest_dir).map_err(|e| {
        ApiError::invalid_argument(format!(
            "failed unpacking OCI/Docker archive {}: {e}",
            archive_path.display()
        ))
    });
    let _ = remove_any_entry(&typed_link);
    res
}

fn parse_oci_or_docker_layout(
    layout_dir: &Path,
    image_ref: Option<&str>,
) -> ApiResult<ResolvedOciImage> {
    let index_path = layout_dir.join("index.json");
    let docker_manifest_path = layout_dir.join("manifest.json");

    if docker_manifest_path.is_file() && image_ref.is_some() {
        if let Ok(resolved) =
            parse_docker_save_manifest(layout_dir, &docker_manifest_path, image_ref)
        {
            return Ok(resolved);
        }
    }

    if index_path.is_file() && layout_dir.join("blobs").is_dir() {
        match parse_oci_image_layout(layout_dir, &index_path, image_ref) {
            Ok(resolved) => return Ok(resolved),
            Err(oci_err) => {
                if docker_manifest_path.is_file() {
                    if let Ok(resolved) =
                        parse_docker_save_manifest(layout_dir, &docker_manifest_path, image_ref)
                    {
                        return Ok(resolved);
                    }
                }
                return Err(oci_err);
            }
        }
    }

    if docker_manifest_path.is_file() {
        return parse_docker_save_manifest(layout_dir, &docker_manifest_path, image_ref);
    }

    Err(ApiError::invalid_argument(format!(
        "directory {} contains neither OCI Image Layout (`index.json` + `blobs/`) nor `docker save` `manifest.json`",
        layout_dir.display()
    )))
}

fn parse_oci_image_layout(
    layout_dir: &Path,
    index_path: &Path,
    image_ref: Option<&str>,
) -> ApiResult<ResolvedOciImage> {
    let raw_index = fs::read(index_path).map_err(|e| {
        ApiError::internal(format!(
            "failed reading OCI index.json at {}: {e}",
            index_path.display()
        ))
    })?;
    let index: OciIndexJson = serde_json::from_slice(&raw_index).map_err(|e| {
        ApiError::invalid_argument(format!(
            "invalid OCI index.json at {}: {e}",
            index_path.display()
        ))
    })?;

    if index.manifests.is_empty() {
        return Err(ApiError::invalid_argument(format!(
            "OCI index.json at {} has zero manifests",
            index_path.display()
        )));
    }

    let selected_desc = select_index_descriptor(&index.manifests, image_ref)?;
    let manifest = resolve_oci_manifest_recursive(layout_dir, selected_desc, 0)?;

    let config_blob = resolve_oci_blob_path(layout_dir, &manifest.config.digest)?;
    let config = parse_oci_config_file(&config_blob)?;

    let mut layers = Vec::with_capacity(manifest.layers.len());
    for desc in &manifest.layers {
        let blob_path = resolve_oci_blob_path(layout_dir, &desc.digest)?;
        layers.push(ResolvedOciLayerBlob {
            digest_or_id: desc.digest.clone(),
            blob_path,
            media_type: desc.media_type.clone(),
        });
    }

    Ok(ResolvedOciImage { config, layers })
}
