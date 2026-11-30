//! Eager `tar.gz` pull and per-sandbox extraction baseline helper.

use crate::fs_util::safe_layer_slug;
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::time::Instant;
use stratabox_proto::error::{ApiError, ApiResult};

/// Summary metrics returned by `EagerTarGzBaseline`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EagerBaselineReport {
    pub archive_size_bytes: u64,
    pub sandboxes_provisioned: usize,
    pub remote_bytes_read: u64,
    pub local_bytes_written: u64,
    pub duration_ms: u64,
}

/// Baseline helper reproducing eager `tar.gz` full-archive pull and per-sandbox extraction.
pub struct EagerTarGzBaseline {
    remote_archives_dir: PathBuf,
}

impl EagerTarGzBaseline {
    pub fn new(remote_archives_dir: impl Into<PathBuf>) -> ApiResult<Self> {
        let remote_archives_dir = remote_archives_dir.into();
        fs::create_dir_all(&remote_archives_dir).map_err(|e| {
            ApiError::internal(format!("mkdir {}: {e}", remote_archives_dir.display()))
        })?;
        Ok(Self {
            remote_archives_dir,
        })
    }

    /// Package `source_dir` into `<archive_id>.tar.gz` in the remote archive store.
    pub fn publish_tar_gz(&self, archive_id: &str, source_dir: &Path) -> ApiResult<PathBuf> {
        let archive_path = self
            .remote_archives_dir
            .join(format!("{}.tar.gz", safe_layer_slug(archive_id)));
        let file = File::create(&archive_path)
            .map_err(|e| ApiError::internal(format!("create {}: {e}", archive_path.display())))?;
        let enc = flate2::write::GzEncoder::new(file, flate2::Compression::fast());
        let mut builder = tar::Builder::new(enc);
        builder.follow_symlinks(false);
        builder
            .append_dir_all(".", source_dir)
            .map_err(|e| ApiError::internal(format!("tar append_dir_all: {e}")))?;
        let enc = builder
            .into_inner()
            .map_err(|e| ApiError::internal(format!("tar finish: {e}")))?;
        enc.finish()
            .map_err(|e| ApiError::internal(format!("gzip finish: {e}")))?;
        Ok(archive_path)
    }

    /// Pull `<archive_id>.tar.gz` into `local_cache_dir` (when `pull_per_node_cold` or missing)
    /// and unpack the archive into each sandbox target directory in `sandbox_dirs`.
    pub fn pull_and_extract_to_sandboxes(
        &self,
        archive_id: &str,
        local_cache_dir: &Path,
        sandbox_dirs: &[PathBuf],
        pull_per_node_cold: bool,
    ) -> ApiResult<EagerBaselineReport> {
        let start = Instant::now();
        let remote_tar = self
            .remote_archives_dir
            .join(format!("{}.tar.gz", safe_layer_slug(archive_id)));
        let archive_size = fs::metadata(&remote_tar)
            .map_err(|e| {
                ApiError::not_found(format!(
                    "remote tar.gz {} not found: {e}",
                    remote_tar.display()
                ))
            })?
            .len();

        fs::create_dir_all(local_cache_dir)
            .map_err(|e| ApiError::internal(format!("mkdir {}: {e}", local_cache_dir.display())))?;
        let local_tar = local_cache_dir.join(format!("{}.tar.gz", safe_layer_slug(archive_id)));

        let mut remote_bytes_read = 0u64;
        let mut local_bytes_written = 0u64;

        if pull_per_node_cold || !local_tar.exists() {
            fs::copy(&remote_tar, &local_tar)
                .map_err(|e| ApiError::internal(format!("copy remote tar.gz: {e}")))?;
            remote_bytes_read += archive_size;
            local_bytes_written += archive_size;
        }

        for sbx_dir in sandbox_dirs {
            fs::create_dir_all(sbx_dir)
                .map_err(|e| ApiError::internal(format!("mkdir {}: {e}", sbx_dir.display())))?;
            let f = File::open(&local_tar).map_err(|e| ApiError::internal(e.to_string()))?;
            let dec = flate2::read::GzDecoder::new(f);
            let mut archive = tar::Archive::new(dec);
            archive
                .unpack(sbx_dir)
                .map_err(|e| ApiError::internal(format!("unpack tar.gz: {e}")))?;

            for e in walkdir::WalkDir::new(sbx_dir)
                .follow_links(false)
                .into_iter()
                .flatten()
            {
                if let Ok(m) = fs::symlink_metadata(e.path()) {
                    if m.is_file() {
                        local_bytes_written += m.len();
                    }
                }
            }
        }

        Ok(EagerBaselineReport {
            archive_size_bytes: archive_size,
            sandboxes_provisioned: sandbox_dirs.len(),
            remote_bytes_read,
            local_bytes_written,
            duration_ms: start.elapsed().as_millis() as u64,
        })
    }
}
