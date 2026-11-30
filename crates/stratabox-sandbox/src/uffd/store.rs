//! Cross-sandbox reusable snapshot template store (`<store_root>/<snapshot_id>/manifest.json`).

use super::abi::{SNAPSHOT_KIND_DIFF, SNAPSHOT_KIND_FULL};
use super::chain::DiffSnapshotChain;
use super::server::UffdBacking;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::models::{BackendKind, SnapshotStagedBacking};
use uuid::Uuid;

/// Persistent metadata manifest stored at `<store_root>/<snapshot_id>/manifest.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotTemplateManifest {
    pub snapshot_id: String,
    pub source_sandbox_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    pub backend: BackendKind,
    /// `"full"` or `"diff"`.
    pub snapshot_kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_snapshot_id: Option<String>,
    pub snap_state_file: PathBuf,
    pub base_mem_file: PathBuf,
    #[serde(default)]
    pub diff_mem_files: Vec<PathBuf>,
    pub memory_limit_mb: u64,
    pub vcpus: u32,
    pub mem_size_bytes: u64,
    #[serde(default)]
    pub dirty_bytes: u64,
    #[serde(default)]
    pub pmem_layer_files: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pmem_layer_blobs: Vec<Option<PathBuf>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub staged_pmem_backings: Vec<SnapshotStagedBacking>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub staged_ro_drive_backings: Vec<SnapshotStagedBacking>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rw_disk_template: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub docker_disk_template: Option<PathBuf>,
    #[serde(default)]
    pub has_tap: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_mac: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_ip: Option<String>,
    pub vsock_port: u32,
    pub created_at_ms: u64,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
}

impl SnapshotTemplateManifest {
    /// Build a [`UffdBacking`] serving this template's full or multi-layer diff memory chain.
    pub fn to_uffd_backing(&self) -> UffdBacking {
        self.diff_chain().to_uffd_backing()
    }

    /// Build a [`DiffSnapshotChain`] view over this template's memory files.
    pub fn diff_chain(&self) -> DiffSnapshotChain {
        DiffSnapshotChain::new(self.base_mem_file.clone(), self.diff_mem_files.clone())
    }
}

/// Validate a `snapshot_id` against path traversal and invalid filesystem names.
pub fn validate_snapshot_id(snapshot_id: &str) -> ApiResult<()> {
    if snapshot_id.is_empty() || snapshot_id.len() > 128 {
        return Err(ApiError::invalid_argument(
            "snapshot_id must be between 1 and 128 characters",
        ));
    }
    if snapshot_id == "." || snapshot_id == ".." || snapshot_id.starts_with('.') {
        return Err(ApiError::invalid_argument(format!(
            "invalid snapshot_id '{snapshot_id}': cannot start with '.'"
        )));
    }
    if !snapshot_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(ApiError::invalid_argument(format!(
            "invalid snapshot_id '{snapshot_id}': allowed characters are [A-Za-z0-9._-]"
        )));
    }
    if snapshot_id.contains("..") {
        return Err(ApiError::invalid_argument(format!(
            "invalid snapshot_id '{snapshot_id}': '..' is forbidden"
        )));
    }
    Ok(())
}

/// On-disk manager for reusable Firecracker snapshot templates under `<store_root>/<snapshot_id>/`.
#[derive(Debug, Clone)]
pub struct SnapshotTemplateStore {
    root: PathBuf,
}

impl SnapshotTemplateStore {
    /// Open or create a snapshot template store rooted at `root`.
    pub fn new(root: impl Into<PathBuf>) -> ApiResult<Self> {
        let root = root.into();
        fs::create_dir_all(&root).map_err(|e| {
            ApiError::internal(format!(
                "failed creating snapshot template store root {}: {e}",
                root.display()
            ))
        })?;
        Ok(Self { root })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Resolve `<store_root>/<snapshot_id>` after strict path-traversal validation.
    pub fn template_dir(&self, snapshot_id: &str) -> ApiResult<PathBuf> {
        validate_snapshot_id(snapshot_id)?;
        let dir = self.root.join(snapshot_id);
        if dir.parent() != Some(self.root.as_path()) {
            return Err(ApiError::invalid_argument(format!(
                "snapshot_id '{snapshot_id}' escapes template store root"
            )));
        }
        Ok(dir)
    }

    /// Validate `snapshot_id` and ensure `<store_root>/<snapshot_id>` directory exists.
    pub fn prepare_template_dir(&self, snapshot_id: &str) -> ApiResult<PathBuf> {
        let dir = self.template_dir(snapshot_id)?;
        fs::create_dir_all(&dir).map_err(|e| {
            ApiError::internal(format!(
                "failed creating template directory {}: {e}",
                dir.display()
            ))
        })?;
        Ok(dir)
    }

    /// Resolve `<store_root>/<snapshot_id>/manifest.json`.
    pub fn manifest_path(&self, snapshot_id: &str) -> ApiResult<PathBuf> {
        Ok(self.template_dir(snapshot_id)?.join("manifest.json"))
    }

    /// Atomically write `<store_root>/<snapshot_id>/manifest.json` (`write` + `sync_all` + `rename`).
    pub fn save_manifest(&self, manifest: &SnapshotTemplateManifest) -> ApiResult<PathBuf> {
        validate_snapshot_id(&manifest.snapshot_id)?;
        if let Some(parent) = manifest.parent_snapshot_id.as_deref() {
            validate_snapshot_id(parent)?;
        }
        if manifest.snapshot_kind != SNAPSHOT_KIND_FULL
            && manifest.snapshot_kind != SNAPSHOT_KIND_DIFF
        {
            return Err(ApiError::invalid_argument(format!(
                "invalid snapshot_kind '{}': expected '{}' or '{}'",
                manifest.snapshot_kind, SNAPSHOT_KIND_FULL, SNAPSHOT_KIND_DIFF
            )));
        }

        let dir = self.prepare_template_dir(&manifest.snapshot_id)?;
        let target = dir.join("manifest.json");
        let tmp = dir.join(format!(".manifest.{}.tmp", Uuid::new_v4().simple()));

        let payload = serde_json::to_vec_pretty(manifest).map_err(|e| {
            ApiError::internal(format!(
                "failed serializing snapshot manifest '{}': {e}",
                manifest.snapshot_id
            ))
        })?;

        let write_res: io::Result<()> = (|| {
            let mut f = OpenOptions::new().create_new(true).write(true).open(&tmp)?;
            io::Write::write_all(&mut f, &payload)?;
            f.sync_all()?;
            drop(f);
            fs::rename(&tmp, &target)?;
            Ok(())
        })();

        if let Err(e) = write_res {
            let _ = fs::remove_file(&tmp);
            return Err(ApiError::internal(format!(
                "failed atomically saving snapshot manifest {}: {e}",
                target.display()
            )));
        }

        Ok(target)
    }

    /// Load a snapshot template manifest by `snapshot_id`.
    pub fn get_manifest(&self, snapshot_id: &str) -> ApiResult<SnapshotTemplateManifest> {
        let path = self.manifest_path(snapshot_id)?;
        let bytes = match fs::read(&path) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(ApiError::not_found(format!(
                    "snapshot template '{snapshot_id}' not found"
                )));
            }
            Err(e) => {
                return Err(ApiError::internal(format!(
                    "failed reading snapshot manifest {}: {e}",
                    path.display()
                )));
            }
        };
        serde_json::from_slice(&bytes).map_err(|e| {
            ApiError::internal(format!("corrupt snapshot manifest {}: {e}", path.display()))
        })
    }

    /// List all valid snapshot template manifests sorted by `(created_at_ms, snapshot_id)`.
    pub fn list_manifests(&self) -> ApiResult<Vec<SnapshotTemplateManifest>> {
        let entries = match fs::read_dir(&self.root) {
            Ok(rd) => rd,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => {
                return Err(ApiError::internal(format!(
                    "failed reading snapshot template store {}: {e}",
                    self.root.display()
                )));
            }
        };

        let mut out = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let manifest_file = path.join("manifest.json");
            if !manifest_file.is_file() {
                continue;
            }
            match fs::read(&manifest_file)
                .ok()
                .and_then(|b| serde_json::from_slice::<SnapshotTemplateManifest>(&b).ok())
            {
                Some(m) => out.push(m),
                None => {
                    tracing::warn!(
                        path = %manifest_file.display(),
                        "skipping unreadable or corrupt snapshot manifest"
                    );
                }
            }
        }

        out.sort_by(|a, b| {
            a.created_at_ms
                .cmp(&b.created_at_ms)
                .then_with(|| a.snapshot_id.cmp(&b.snapshot_id))
        });
        Ok(out)
    }

    /// Delete `<store_root>/<snapshot_id>` safely, refusing if any child snapshot depends on it.
    pub fn delete_template(&self, snapshot_id: &str) -> ApiResult<()> {
        let dir = self.template_dir(snapshot_id)?;
        if !dir.exists() {
            return Err(ApiError::not_found(format!(
                "snapshot template '{snapshot_id}' not found"
            )));
        }

        for other in self.list_manifests()? {
            if other.snapshot_id == snapshot_id {
                continue;
            }
            let references_parent = other.parent_snapshot_id.as_deref() == Some(snapshot_id);
            let references_file = other.base_mem_file.starts_with(&dir)
                || other.snap_state_file.starts_with(&dir)
                || other.diff_mem_files.iter().any(|p| p.starts_with(&dir))
                || other
                    .rw_disk_template
                    .as_ref()
                    .is_some_and(|p| p.starts_with(&dir))
                || other
                    .docker_disk_template
                    .as_ref()
                    .is_some_and(|p| p.starts_with(&dir));
            if references_parent || references_file {
                return Err(ApiError::invalid_argument(format!(
                    "cannot delete snapshot template '{snapshot_id}': child snapshot '{}' still depends on it",
                    other.snapshot_id
                )));
            }
        }

        fs::remove_dir_all(&dir).map_err(|e| {
            ApiError::internal(format!(
                "failed removing snapshot template dir {}: {e}",
                dir.display()
            ))
        })
    }
}
