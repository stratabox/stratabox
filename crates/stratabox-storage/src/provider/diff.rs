//! Scrubbed `pack_diff` EROFS compilation and `upperdir` modified-file inspection.

use super::{LayerBacking, LayerRecord, LinuxStorageProvider};
use crate::erofs::{ErofsBuildOptions, ErofsBuilder};
use crate::fs_util::{
    apply_layer_onto_stage, is_char_whiteout, is_opaque_dir, remove_any_entry, safe_layer_slug,
    OCI_OPAQUE_MARKER, OCI_WHITEOUT_PREFIX,
};
use crate::scrub::scrub_staged_upper;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::id::SandboxId;
use stratabox_proto::models::{
    FileChangeKind, LayerKind, ModifiedFileEntry, PackDiffRequest, PackDiffResponse,
};
use stratabox_proto::traits::MountedRootfs;
use uuid::Uuid;

impl LinuxStorageProvider {
    pub(super) fn pack_diff_blocking(
        &self,
        _sandbox_id: &SandboxId,
        upper_dir: &Path,
        req: &PackDiffRequest,
    ) -> ApiResult<PackDiffResponse> {
        if !upper_dir.exists() {
            return Err(ApiError::not_found(format!(
                "pack_diff upper_dir does not exist: {}",
                upper_dir.display()
            )));
        }

        let seq = self.inner.pack_seq.fetch_add(1, Ordering::Relaxed) + 1;
        let prefix = match req.layer_kind {
            LayerKind::Base => "base",
            LayerKind::Workspace => "ws",
            LayerKind::Toolkit => "tk",
        };
        let layer_id = req
            .layer_id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("{prefix}/packed-{seq}-{}", Uuid::new_v4().simple()));

        let stage_dir = self
            .inner
            .staging_dir
            .join(format!("pack-diff-{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&stage_dir)
            .map_err(|e| ApiError::internal(format!("mkdir {}: {e}", stage_dir.display())))?;

        let result = (|| -> ApiResult<PackDiffResponse> {
            apply_layer_onto_stage(upper_dir, &stage_dir, true)?;

            let scrub_report =
                scrub_staged_upper(&stage_dir, &req.scrub_paths, req.scrub_builder_uid)?;

            let out_img = self.inner.images_dir.join(format!(
                "{}-{}.erofs",
                safe_layer_slug(&layer_id),
                &Uuid::new_v4().simple().to_string()[..8]
            ));
            let artifact =
                ErofsBuilder::build_from_dir(&stage_dir, &out_img, &ErofsBuildOptions::default())?;

            self.inner
                .metrics
                .record_pack_diff(artifact.image_size_bytes);

            let record = LayerRecord {
                layer_id: layer_id.clone(),
                kind: req.layer_kind,
                backing: LayerBacking::ErofsSingle {
                    image_path: artifact.image_path,
                },
                size_bytes: artifact.image_size_bytes,
                sha256: artifact.sha256,
                oci_config: None,
            };
            self.inner
                .catalog
                .insert(layer_id.clone(), Arc::new(record));

            Ok(PackDiffResponse {
                layer_id,
                layer_kind: req.layer_kind,
                size_bytes: artifact.image_size_bytes,
                scrubbed_entries: scrub_report.scrubbed_entries,
            })
        })();

        let _ = remove_any_entry(&stage_dir);
        result
    }

    pub(super) fn list_modified_files_sync(
        &self,
        rootfs: &MountedRootfs,
    ) -> ApiResult<Vec<ModifiedFileEntry>> {
        if !rootfs.upper_dir.exists() {
            return Ok(Vec::new());
        }

        let mut entries = Vec::new();
        let mut stack = vec![(rootfs.upper_dir.clone(), PathBuf::new())];

        while let Some((cur_dir, rel_dir)) = stack.pop() {
            if !rel_dir.as_os_str().is_empty() && is_opaque_dir(&cur_dir) {
                entries.push(ModifiedFileEntry {
                    path: format!("/{}", rel_dir.to_string_lossy().replace('\\', "/")),
                    change: FileChangeKind::OpaqueDir,
                    size_bytes: 0,
                });
            }

            let rd = match fs::read_dir(&cur_dir) {
                Ok(rd) => rd,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => {
                    return Err(ApiError::internal(format!(
                        "read_dir {} failed: {e}",
                        cur_dir.display()
                    )));
                }
            };

            for item in rd {
                let Ok(ent) = item else {
                    continue;
                };
                let name_os = ent.file_name();
                let name = name_os.to_string_lossy();
                if name == OCI_OPAQUE_MARKER {
                    continue;
                }
                if let Some(wh_target) = name.strip_prefix(OCI_WHITEOUT_PREFIX) {
                    if !wh_target.is_empty() && !wh_target.starts_with(".wh.") {
                        let rel = rel_dir.join(wh_target);
                        entries.push(ModifiedFileEntry {
                            path: format!("/{}", rel.to_string_lossy().replace('\\', "/")),
                            change: FileChangeKind::Deleted,
                            size_bytes: 0,
                        });
                        continue;
                    }
                }

                let full = ent.path();
                let Ok(meta) = fs::symlink_metadata(&full) else {
                    continue;
                };
                let rel = rel_dir.join(&name_os);
                let display = format!("/{}", rel.to_string_lossy().replace('\\', "/"));

                if is_char_whiteout(&meta) {
                    entries.push(ModifiedFileEntry {
                        path: display,
                        change: FileChangeKind::Deleted,
                        size_bytes: 0,
                    });
                } else if meta.file_type().is_dir() {
                    stack.push((full, rel));
                } else if meta.file_type().is_file() || meta.file_type().is_symlink() {
                    let in_lower = rootfs.lower_dirs.iter().any(|ld| {
                        fs::symlink_metadata(ld.join(&rel))
                            .map(|lm| !is_char_whiteout(&lm))
                            .unwrap_or(false)
                    });
                    entries.push(ModifiedFileEntry {
                        path: display,
                        change: if in_lower {
                            FileChangeKind::Modified
                        } else {
                            FileChangeKind::Added
                        },
                        size_bytes: meta.len(),
                    });
                }
            }
        }

        entries.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(entries)
    }
}
