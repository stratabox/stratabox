//! OCI Image Layout (`index.json` + `blobs/`) and `docker save` (`manifest.json`) JSON descriptors,
//! recursive index selection, runtime config extraction, and rootfs skeleton helpers.

use serde::Deserialize;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::models::OciRuntimeConfig;

#[derive(Debug, Clone, Deserialize)]
pub(super) struct OciIndexJson {
    #[serde(default)]
    pub(super) manifests: Vec<OciDescriptor>,
}

#[derive(Debug, Clone, Deserialize)]
pub(super) struct OciDescriptor {
    #[serde(rename = "mediaType", default)]
    pub(super) media_type: String,
    pub(super) digest: String,
    #[serde(default)]
    pub(super) annotations: BTreeMap<String, String>,
    #[serde(default)]
    pub(super) platform: Option<OciPlatform>,
}

#[derive(Debug, Clone, Deserialize)]
pub(super) struct OciPlatform {
    #[serde(default)]
    pub(super) architecture: String,
    #[serde(default)]
    pub(super) os: String,
}

#[derive(Debug, Clone, Deserialize)]
pub(super) struct OciManifestJson {
    pub(super) config: OciDescriptor,
    #[serde(default)]
    pub(super) layers: Vec<OciDescriptor>,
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

pub(super) struct ResolvedOciLayerBlob {
    pub(super) digest_or_id: String,
    pub(super) blob_path: PathBuf,
    pub(super) media_type: String,
}

pub(super) struct ResolvedOciImage {
    pub(super) config: OciRuntimeConfig,
    pub(super) layers: Vec<ResolvedOciLayerBlob>,
}

pub(super) fn select_index_descriptor<'a>(
    manifests: &'a [OciDescriptor],
    image_ref: Option<&str>,
) -> ApiResult<&'a OciDescriptor> {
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
        if manifests.len() == 1
            && !manifests[0]
                .annotations
                .contains_key("org.opencontainers.image.ref.name")
        {
            return Ok(&manifests[0]);
        }
        return Err(ApiError::not_found(format!(
            "image_ref '{wanted}' not found in OCI index.json annotations"
        )));
    }

    let host_arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    };
    if let Some(plat_match) = manifests.iter().find(|d| {
        d.platform
            .as_ref()
            .is_some_and(|p| (p.os.is_empty() || p.os == "linux") && p.architecture == host_arch)
    }) {
        return Ok(plat_match);
    }

    Ok(&manifests[0])
}

pub(super) fn resolve_oci_manifest_recursive(
    layout_dir: &Path,
    desc: &OciDescriptor,
    depth: usize,
) -> ApiResult<OciManifestJson> {
    if depth > 6 {
        return Err(ApiError::invalid_argument(
            "OCI nested index recursion exceeded depth limit",
        ));
    }
    let blob_path = resolve_oci_blob_path(layout_dir, &desc.digest)?;
    let raw = fs::read(&blob_path).map_err(|e| {
        ApiError::internal(format!(
            "failed reading OCI manifest blob {}: {e}",
            blob_path.display()
        ))
    })?;

    let is_index_media = matches!(
        desc.media_type.as_str(),
        "application/vnd.oci.image.index.v1+json"
            | "application/vnd.docker.distribution.manifest.list.v2+json"
    );
    if is_index_media {
        let sub_index: OciIndexJson = serde_json::from_slice(&raw).map_err(|e| {
            ApiError::invalid_argument(format!(
                "invalid nested OCI image index {}: {e}",
                blob_path.display()
            ))
        })?;
        if sub_index.manifests.is_empty() {
            return Err(ApiError::invalid_argument(format!(
                "nested OCI image index {} is empty",
                blob_path.display()
            )));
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

    Err(ApiError::invalid_argument(format!(
        "blob {} (mediaType='{}') is neither a valid OCI Image Manifest nor Image Index",
        blob_path.display(),
        desc.media_type
    )))
}

pub(super) fn parse_docker_save_manifest(
    layout_dir: &Path,
    manifest_json_path: &Path,
    image_ref: Option<&str>,
) -> ApiResult<ResolvedOciImage> {
    let raw = fs::read(manifest_json_path).map_err(|e| {
        ApiError::internal(format!(
            "failed reading docker save manifest.json at {}: {e}",
            manifest_json_path.display()
        ))
    })?;
    let entries: Vec<DockerSaveManifestEntry> = serde_json::from_slice(&raw).map_err(|e| {
        ApiError::invalid_argument(format!(
            "invalid docker save manifest.json at {}: {e}",
            manifest_json_path.display()
        ))
    })?;
    if entries.is_empty() {
        return Err(ApiError::invalid_argument(format!(
            "docker save manifest.json at {} contains zero entries",
            manifest_json_path.display()
        )));
    }

    let chosen = if let Some(wanted) = image_ref.map(str::trim).filter(|s| !s.is_empty()) {
        entries
            .iter()
            .find(|e| {
                e.repo_tags
                    .as_ref()
                    .is_some_and(|tags| tags.iter().any(|t| ref_matches(t, wanted)))
            })
            .or_else(|| (entries.len() == 1).then_some(&entries[0]))
            .ok_or_else(|| {
                ApiError::not_found(format!(
                    "image_ref '{wanted}' not found in docker save manifest.json RepoTags"
                ))
            })?
    } else {
        &entries[0]
    };

    let cfg_rel = sanitize_archive_member(&chosen.config)?;
    let cfg_path = layout_dir.join(cfg_rel);
    let config = if cfg_path.is_file() {
        parse_oci_config_file(&cfg_path)?
    } else {
        OciRuntimeConfig::default()
    };

    let mut layers = Vec::with_capacity(chosen.layers.len());
    for (idx, layer_rel_str) in chosen.layers.iter().enumerate() {
        let rel = sanitize_archive_member(layer_rel_str)?;
        let blob_path = layout_dir.join(&rel);
        if !blob_path.is_file() {
            return Err(ApiError::invalid_argument(format!(
                "docker save layer #{idx} '{}' missing at {}",
                layer_rel_str,
                blob_path.display()
            )));
        }
        layers.push(ResolvedOciLayerBlob {
            digest_or_id: layer_rel_str.clone(),
            blob_path,
            media_type: String::new(),
        });
    }

    Ok(ResolvedOciImage { config, layers })
}

pub(super) fn parse_oci_config_file(config_path: &Path) -> ApiResult<OciRuntimeConfig> {
    let raw = fs::read(config_path).map_err(|e| {
        ApiError::internal(format!(
            "failed reading OCI image config JSON {}: {e}",
            config_path.display()
        ))
    })?;
    let doc: OciImageConfigDocument = serde_json::from_slice(&raw).map_err(|e| {
        ApiError::invalid_argument(format!(
            "invalid OCI image config JSON at {}: {e}",
            config_path.display()
        ))
    })?;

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

    Ok(OciRuntimeConfig {
        env: env_map,
        working_dir: section
            .working_dir
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        user: section
            .user
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        entrypoint: section.entrypoint.unwrap_or_default(),
        cmd: section.cmd.unwrap_or_default(),
        labels: section.labels.unwrap_or_default(),
        architecture: doc.architecture,
        os: doc.os,
    })
}

pub(super) fn resolve_oci_blob_path(layout_dir: &Path, digest: &str) -> ApiResult<PathBuf> {
    let (alg, hex) = digest.split_once(':').ok_or_else(|| {
        ApiError::invalid_argument(format!(
            "invalid OCI content digest '{digest}'; expected '<alg>:<hex>'"
        ))
    })?;
    if alg.is_empty()
        || hex.is_empty()
        || !alg.chars().all(|c| c.is_ascii_alphanumeric())
        || !hex.chars().all(|c| c.is_ascii_hexdigit())
    {
        return Err(ApiError::invalid_argument(format!(
            "unsafe or malformed OCI blob digest '{digest}'"
        )));
    }
    let p = layout_dir.join("blobs").join(alg).join(hex);
    if !p.is_file() {
        return Err(ApiError::not_found(format!(
            "OCI blob for digest '{digest}' not found at {}",
            p.display()
        )));
    }
    Ok(p)
}

fn sanitize_archive_member(raw: &str) -> ApiResult<PathBuf> {
    let mut out = PathBuf::new();
    for comp in Path::new(raw).components() {
        match comp {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(seg) => out.push(seg),
            Component::ParentDir | Component::Prefix(_) => {
                return Err(ApiError::invalid_argument(format!(
                    "path traversal rejected in archive member path '{raw}'"
                )));
            }
        }
    }
    if out.as_os_str().is_empty() {
        return Err(ApiError::invalid_argument("empty archive member path"));
    }
    Ok(out)
}

pub(super) fn detect_archive_extension(
    blob_path: &Path,
    media_type: &str,
) -> ApiResult<&'static str> {
    let mut file = File::open(blob_path).map_err(|e| {
        ApiError::internal(format!(
            "failed opening archive blob {}: {e}",
            blob_path.display()
        ))
    })?;
    let mut magic = [0u8; 4];
    let n = file.read(&mut magic).unwrap_or(0);
    if n >= 2 && magic[0] == 0x1f && magic[1] == 0x8b {
        return Ok("tar.gz");
    }
    if n >= 4 && magic == [0x28, 0xb5, 0x2f, 0xfd] {
        return Ok("tar.zst");
    }

    let mt = media_type.to_ascii_lowercase();
    if mt.ends_with("+gzip") || mt.ends_with(".gzip") {
        return Ok("tar.gz");
    }
    if mt.ends_with("+zstd") || mt.ends_with(".zstd") {
        return Ok("tar.zst");
    }

    let name = blob_path
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if name.ends_with(".tar.gz") || name.ends_with(".tgz") {
        return Ok("tar.gz");
    }
    if name.ends_with(".tar.zst") || name.ends_with(".tzst") {
        return Ok("tar.zst");
    }
    Ok("tar")
}

fn ref_matches(candidate: &str, wanted: &str) -> bool {
    candidate == wanted
        || candidate.strip_prefix("docker.io/library/") == Some(wanted)
        || candidate.strip_prefix("library/") == Some(wanted)
        || candidate
            .rsplit_once('/')
            .is_some_and(|(_, tail)| tail == wanted)
}

pub(super) fn ensure_minimal_rootfs_skeleton(stage_dir: &Path, working_dir: Option<&str>) {
    for rel in [
        "bin",
        "sbin",
        "usr",
        "usr/bin",
        "usr/sbin",
        "usr/lib",
        "lib",
        "etc",
        "root",
        "tmp",
        "var/tmp",
        "workspace",
        "proc",
        "sys",
        "dev",
    ] {
        let p = stage_dir.join(rel);
        if fs::symlink_metadata(&p).is_err() {
            let _ = fs::create_dir_all(&p);
            if matches!(rel, "tmp" | "var/tmp") {
                let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o1777));
            }
        }
    }

    if let Some(wd) = working_dir.map(str::trim).filter(|s| !s.is_empty()) {
        if let Ok(rel_wd) = sanitize_archive_member(wd) {
            let wd_p = stage_dir.join(rel_wd);
            if fs::symlink_metadata(&wd_p).is_err() {
                let _ = fs::create_dir_all(&wd_p);
            }
        }
    }
}

pub(super) fn ensure_dirs_owner_writable(root: &Path) {
    let Ok(meta) = fs::symlink_metadata(root) else {
        return;
    };
    if !meta.file_type().is_dir() {
        return;
    }
    let mode = meta.permissions().mode();
    if mode & 0o200 == 0 {
        let _ = fs::set_permissions(root, fs::Permissions::from_mode((mode | 0o700) & 0o7777));
    }
    if let Ok(rd) = fs::read_dir(root) {
        for ent in rd.flatten() {
            ensure_dirs_owner_writable(&ent.path());
        }
    }
}
