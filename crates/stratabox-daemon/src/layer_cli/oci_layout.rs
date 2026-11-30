//! OCI Image Layout (`index.json` + `blobs/`) and `docker save` (`manifest.json`) parser & stage helpers.

mod helpers;
#[cfg(test)]
mod tests;

pub(crate) use helpers::{
    detect_archive_extension, ensure_dirs_owner_writable, ensure_minimal_rootfs_skeleton,
    ensure_tree_writable_best_effort, sanitize_archive_rel_path,
};
use helpers::{ref_matches, resolve_oci_blob_path};

use anyhow::{bail, Context, Result};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;
use stratabox_proto::elf::HostArch;
use stratabox_proto::models::OciRuntimeConfig;
use stratabox_storage::fs_util::{extract_tarball_preserving_whiteouts, remove_any_entry};

#[derive(Debug, Clone, Deserialize)]
struct OciIndexJson {
    #[serde(default)]
    manifests: Vec<OciDescriptor>,
}

#[derive(Debug, Clone, Deserialize)]
struct OciDescriptor {
    #[serde(rename = "mediaType", default)]
    media_type: String,
    digest: String,
    #[serde(default)]
    size: u64,
    #[serde(default)]
    annotations: BTreeMap<String, String>,
    #[serde(default)]
    platform: Option<OciPlatform>,
}

#[derive(Debug, Clone, Deserialize)]
struct OciPlatform {
    #[serde(default)]
    architecture: String,
    #[serde(default)]
    os: String,
}

#[derive(Debug, Clone, Deserialize)]
struct OciManifestJson {
    config: OciDescriptor,
    #[serde(default)]
    layers: Vec<OciDescriptor>,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct OciImageConfigDocument {
    #[serde(default)]
    architecture: Option<String>,
    #[serde(default)]
    os: Option<String>,
    #[serde(default)]
    config: Option<OciContainerConfigSection>,
    #[serde(default)]
    container_config: Option<OciContainerConfigSection>,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct OciContainerConfigSection {
    #[serde(rename = "User", default)]
    user: Option<String>,
    #[serde(rename = "Env", default)]
    env: Option<Vec<String>>,
    #[serde(rename = "Entrypoint", default)]
    entrypoint: Option<Vec<String>>,
    #[serde(rename = "Cmd", default)]
    cmd: Option<Vec<String>>,
    #[serde(rename = "WorkingDir", default)]
    working_dir: Option<String>,
    #[serde(rename = "Labels", default)]
    labels: Option<BTreeMap<String, String>>,
}

#[derive(Debug, Clone, Deserialize)]
struct DockerSaveManifestEntry {
    #[serde(rename = "Config")]
    config: String,
    #[serde(rename = "RepoTags", default)]
    repo_tags: Option<Vec<String>>,
    #[serde(rename = "Layers")]
    layers: Vec<String>,
}

pub(crate) struct ResolvedOciLayerBlob {
    pub(crate) digest_or_id: String,
    pub(crate) blob_path: PathBuf,
    pub(crate) media_type: String,
    pub(crate) declared_size: Option<u64>,
}

pub(crate) struct ResolvedOciImage {
    pub(crate) config: OciRuntimeConfig,
    pub(crate) layers: Vec<ResolvedOciLayerBlob>,
}

pub(crate) fn prepare_oci_source_dir(
    source: &str,
    pull_if_missing: bool,
    scratch: &Path,
) -> Result<PathBuf> {
    if let Some(docker_ref) = source.strip_prefix("docker:") {
        let image_ref = docker_ref.trim();
        if image_ref.is_empty() {
            bail!("invalid 'docker:' image reference: expected 'docker:<image_ref>'");
        }
        if pull_if_missing {
            let inspect = Command::new("docker")
                .arg("image")
                .arg("inspect")
                .arg(image_ref)
                .output()
                .context("failed invoking `docker image inspect` CLI (is `docker` installed?)")?;
            if !inspect.status.success() {
                tracing::info!(
                    image_ref = %image_ref,
                    "local docker image not found; running `docker pull`"
                );
                let pull = Command::new("docker")
                    .arg("pull")
                    .arg(image_ref)
                    .output()
                    .context("failed invoking `docker pull` CLI (is `docker` installed?)")?;
                if !pull.status.success() {
                    bail!(
                        "`docker pull {image_ref}` failed (exit {:?}): {}",
                        pull.status.code(),
                        String::from_utf8_lossy(&pull.stderr).trim()
                    );
                }
            }
        }
        let exported_tar = scratch.join("docker_save_export.tar");
        let out = Command::new("docker")
            .arg("save")
            .arg("-o")
            .arg(&exported_tar)
            .arg(image_ref)
            .output()
            .context("failed invoking `docker save` CLI (is `docker` installed?)")?;
        if !out.status.success() {
            bail!(
                "`docker save -o {} {image_ref}` failed (exit {:?}): {}",
                exported_tar.display(),
                out.status.code(),
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        let unpack_dir = scratch.join("archive_unpacked");
        unpack_outer_archive(&exported_tar, &unpack_dir)?;
        let _ = fs::remove_file(&exported_tar);
        return Ok(unpack_dir);
    }

    let source_path = Path::new(source);
    if !source_path.exists() {
        bail!("OCI source '{}' does not exist", source_path.display());
    }
    if source_path.is_dir() {
        return Ok(source_path.to_path_buf());
    }
    if source_path.is_file() {
        let unpack_dir = scratch.join("archive_unpacked");
        unpack_outer_archive(source_path, &unpack_dir)?;
        return Ok(unpack_dir);
    }

    bail!(
        "unsupported OCI source '{}' (expected directory, tarball, or docker:<image_ref>)",
        source
    )
}

fn unpack_outer_archive(archive_path: &Path, dest_dir: &Path) -> Result<()> {
    let ext = detect_archive_extension(archive_path, "")?;
    let typed_link = dest_dir.with_extension(format!("outer.{ext}"));
    let _ = remove_any_entry(&typed_link);
    let abs_archive = fs::canonicalize(archive_path).unwrap_or_else(|_| archive_path.to_path_buf());
    if symlink(&abs_archive, &typed_link).is_err() {
        fs::copy(&abs_archive, &typed_link)?;
    }
    let res = extract_tarball_preserving_whiteouts(&typed_link, dest_dir).map_err(|e| {
        anyhow::anyhow!(
            "failed unpacking OCI/Docker archive {}: {e}",
            archive_path.display()
        )
    });
    let _ = remove_any_entry(&typed_link);
    res
}

pub(crate) fn parse_oci_or_docker_layout(
    layout_dir: &Path,
    image_ref: Option<&str>,
) -> Result<ResolvedOciImage> {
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

    bail!(
        "directory {} contains neither OCI Image Layout (`index.json` + `blobs/`) nor `docker save` `manifest.json`",
        layout_dir.display()
    )
}

fn parse_oci_image_layout(
    layout_dir: &Path,
    index_path: &Path,
    image_ref: Option<&str>,
) -> Result<ResolvedOciImage> {
    let raw_index = fs::read(index_path)
        .with_context(|| format!("failed reading OCI index.json at {}", index_path.display()))?;
    let index: OciIndexJson = serde_json::from_slice(&raw_index)
        .with_context(|| format!("invalid OCI index.json at {}", index_path.display()))?;

    if index.manifests.is_empty() {
        bail!(
            "OCI index.json at {} has zero manifests",
            index_path.display()
        );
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
            declared_size: (desc.size > 0).then_some(desc.size),
        });
    }

    Ok(ResolvedOciImage { config, layers })
}

fn select_index_descriptor<'a>(
    manifests: &'a [OciDescriptor],
    image_ref: Option<&str>,
) -> Result<&'a OciDescriptor> {
    select_index_descriptor_for_arch(manifests, image_ref, HostArch::current())
}

fn select_index_descriptor_for_arch<'a>(
    manifests: &'a [OciDescriptor],
    image_ref: Option<&str>,
    arch: HostArch,
) -> Result<&'a OciDescriptor> {
    if let Some(wanted) = image_ref.map(str::trim).filter(|s| !s.is_empty()) {
        for desc in manifests {
            let ref_ann = desc
                .annotations
                .get("org.opencontainers.image.ref.name")
                .map(String::as_str);
            let ctrd_ann = desc
                .annotations
                .get("io.containerd.image.name")
                .map(String::as_str);
            if ref_ann.is_some_and(|r| ref_matches(r, wanted))
                || ctrd_ann.is_some_and(|r| ref_matches(r, wanted))
            {
                return Ok(desc);
            }
        }
        bail!("image_ref '{wanted}' not found in OCI index.json annotations");
    }

    if let Some(plat_match) = manifests.iter().find(|d| {
        d.platform.as_ref().is_some_and(|p| {
            (p.os.is_empty() || p.os.eq_ignore_ascii_case("linux"))
                && oci_arch_matches(&p.architecture, arch)
        })
    }) {
        return Ok(plat_match);
    }

    Ok(&manifests[0])
}

fn oci_arch_matches(manifest_arch: &str, arch: HostArch) -> bool {
    let normalized = manifest_arch.trim().to_ascii_lowercase();
    match arch {
        HostArch::X86_64 => matches!(normalized.as_str(), "amd64" | "x86_64"),
        HostArch::Aarch64 => matches!(normalized.as_str(), "arm64" | "aarch64"),
    }
}

fn resolve_oci_manifest_recursive(
    layout_dir: &Path,
    desc: &OciDescriptor,
    depth: usize,
) -> Result<OciManifestJson> {
    if depth > 6 {
        bail!("OCI nested index recursion exceeded depth limit");
    }
    let blob_path = resolve_oci_blob_path(layout_dir, &desc.digest)?;
    let raw = fs::read(&blob_path)
        .with_context(|| format!("failed reading OCI manifest blob {}", blob_path.display()))?;

    let is_index_media = matches!(
        desc.media_type.as_str(),
        "application/vnd.oci.image.index.v1+json"
            | "application/vnd.docker.distribution.manifest.list.v2+json"
    );
    if is_index_media {
        let sub_index: OciIndexJson = serde_json::from_slice(&raw)
            .with_context(|| format!("invalid nested OCI image index {}", blob_path.display()))?;
        if sub_index.manifests.is_empty() {
            bail!("nested OCI image index {} is empty", blob_path.display());
        }
        let chosen = select_index_descriptor(&sub_index.manifests, None)?;
        return resolve_oci_manifest_recursive(layout_dir, chosen, depth + 1);
    }

    if let Ok(manifest) = serde_json::from_slice::<OciManifestJson>(&raw) {
        return Ok(manifest);
    }
    if let Ok(sub_index) = serde_json::from_slice::<OciIndexJson>(&raw) {
        if !sub_index.manifests.is_empty() {
            let chosen = select_index_descriptor(&sub_index.manifests, None)?;
            return resolve_oci_manifest_recursive(layout_dir, chosen, depth + 1);
        }
    }

    bail!(
        "blob {} (mediaType='{}') is neither a valid OCI Image Manifest nor Image Index",
        blob_path.display(),
        desc.media_type
    )
}

fn parse_docker_save_manifest(
    layout_dir: &Path,
    manifest_json_path: &Path,
    image_ref: Option<&str>,
) -> Result<ResolvedOciImage> {
    let raw = fs::read(manifest_json_path).with_context(|| {
        format!(
            "failed reading docker save manifest.json at {}",
            manifest_json_path.display()
        )
    })?;
    let entries: Vec<DockerSaveManifestEntry> =
        serde_json::from_slice(&raw).with_context(|| {
            format!(
                "invalid docker save manifest.json at {}",
                manifest_json_path.display()
            )
        })?;
    if entries.is_empty() {
        bail!(
            "docker save manifest.json at {} contains zero entries",
            manifest_json_path.display()
        );
    }

    let chosen = if let Some(wanted) = image_ref.map(str::trim).filter(|s| !s.is_empty()) {
        entries
            .iter()
            .find(|e| {
                e.repo_tags
                    .as_ref()
                    .is_some_and(|tags| tags.iter().any(|t| ref_matches(t, wanted)))
            })
            .with_context(|| {
                format!("image_ref '{wanted}' not found in docker save manifest.json RepoTags")
            })?
    } else {
        &entries[0]
    };

    let cfg_rel = sanitize_archive_rel_path(&chosen.config)?;
    let cfg_path = layout_dir.join(cfg_rel);
    let config = if cfg_path.is_file() {
        parse_oci_config_file(&cfg_path)?
    } else {
        OciRuntimeConfig::default()
    };

    let mut layers = Vec::with_capacity(chosen.layers.len());
    for (idx, layer_rel_str) in chosen.layers.iter().enumerate() {
        let rel = sanitize_archive_rel_path(layer_rel_str)?;
        let blob_path = layout_dir.join(&rel);
        if !blob_path.is_file() {
            bail!(
                "docker save layer #{idx} '{}' missing at {}",
                layer_rel_str,
                blob_path.display()
            );
        }
        let sz = fs::metadata(&blob_path).ok().map(|m| m.len());
        layers.push(ResolvedOciLayerBlob {
            digest_or_id: layer_rel_str.clone(),
            blob_path,
            media_type: String::new(),
            declared_size: sz,
        });
    }

    Ok(ResolvedOciImage { config, layers })
}

fn parse_oci_config_file(config_path: &Path) -> Result<OciRuntimeConfig> {
    let raw = fs::read(config_path).with_context(|| {
        format!(
            "failed reading OCI image config JSON {}",
            config_path.display()
        )
    })?;
    let doc: OciImageConfigDocument = serde_json::from_slice(&raw)
        .with_context(|| format!("invalid OCI image config JSON at {}", config_path.display()))?;

    let section = doc.config.or(doc.container_config).unwrap_or_default();
    let mut env_map = BTreeMap::new();
    if let Some(env_list) = section.env {
        for item in env_list {
            if let Some((k, v)) = item.split_once('=') {
                if !k.is_empty() {
                    env_map.insert(k.to_string(), v.to_string());
                }
            }
        }
    }

    let working_dir = section
        .working_dir
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let user = section
        .user
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    Ok(OciRuntimeConfig {
        env: env_map,
        working_dir,
        user,
        entrypoint: section.entrypoint.unwrap_or_default(),
        cmd: section.cmd.unwrap_or_default(),
        labels: section.labels.unwrap_or_default(),
        architecture: doc.architecture,
        os: doc.os,
    })
}
