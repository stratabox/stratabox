//! Offline base-layer compaction preserving `overlayfs` whiteouts.
//!
//! Merges consecutive OCI base layers whose combined size is within `COMPACTION_THRESHOLD_BYTES`
//! (3 GiB) into a single immutable EROFS image offline. This bounds `overlayfs` lowerdir stack
//! depth while preserving cross-image page-cache sharing and deletion whiteouts (`c 0:0` character
//! devices, `.wh.<name>`, `.wh..wh..opq`, and `trusted.overlay.opaque="y"` xattrs).

use crate::erofs::{
    init_private_mounts_root, mount_erofs_file_backed, unmount_clean, ErofsArtifact,
    ErofsBuildOptions, ErofsBuilder,
};
use crate::fs_util::{
    apply_layer_onto_stage, dir_logical_size_bytes, extract_tarball_preserving_whiteouts,
    is_on_tmpfs, remove_any_entry, safe_layer_slug, writable_fallback_base_dir,
};
use std::fs;
use std::ops::Range;
use std::path::{Path, PathBuf};
use stratabox_proto::constants::COMPACTION_THRESHOLD_BYTES;
use stratabox_proto::error::{ApiError, ApiResult};
use uuid::Uuid;

/// Source representation of an input layer for offline compaction.
#[derive(Debug, Clone)]
pub enum CompactionInputSource {
    /// Unpacked layer directory (may contain OCI `.wh.*` markers or kernel `c 0:0` whiteouts).
    Directory(PathBuf),
    /// Layer archive (`.tar`, `.tar.gz`/`.tgz`, or `.tar.zst`).
    Tarball(PathBuf),
    /// Existing EROFS image (single-file or multi-device `--blobdev`).
    ErofsImage {
        image_path: PathBuf,
        blob_path: Option<PathBuf>,
    },
}

/// One layer in a bottom-to-top sequence passed to `compact_layers`.
#[derive(Debug, Clone)]
pub struct CompactionInputLayer {
    pub layer_id: String,
    pub source: CompactionInputSource,
    /// Optional explicit byte size override; when `None`, computed from `source` on disk.
    pub size_bytes_override: Option<u64>,
}

impl CompactionInputLayer {
    pub fn from_dir(layer_id: impl Into<String>, dir: impl Into<PathBuf>) -> Self {
        Self {
            layer_id: layer_id.into(),
            source: CompactionInputSource::Directory(dir.into()),
            size_bytes_override: None,
        }
    }

    pub fn from_tarball(layer_id: impl Into<String>, tar_path: impl Into<PathBuf>) -> Self {
        Self {
            layer_id: layer_id.into(),
            source: CompactionInputSource::Tarball(tar_path.into()),
            size_bytes_override: None,
        }
    }

    pub fn from_erofs(
        layer_id: impl Into<String>,
        image_path: impl Into<PathBuf>,
        blob_path: Option<PathBuf>,
    ) -> Self {
        Self {
            layer_id: layer_id.into(),
            source: CompactionInputSource::ErofsImage {
                image_path: image_path.into(),
                blob_path,
            },
            size_bytes_override: None,
        }
    }

    pub fn with_size_bytes(mut self, size_bytes: u64) -> Self {
        self.size_bytes_override = Some(size_bytes);
        self
    }

    /// Logical or physical byte size used when comparing against `threshold_bytes`.
    pub fn effective_size_bytes(&self) -> ApiResult<u64> {
        if let Some(explicit) = self.size_bytes_override {
            return Ok(explicit);
        }
        match &self.source {
            CompactionInputSource::Directory(dir) => {
                if !dir.exists() {
                    return Err(ApiError::not_found(format!(
                        "compaction directory not found: {}",
                        dir.display()
                    )));
                }
                Ok(dir_logical_size_bytes(dir))
            }
            CompactionInputSource::Tarball(tar_path) => {
                let meta = fs::metadata(tar_path).map_err(|e| {
                    ApiError::not_found(format!(
                        "compaction tarball not found {}: {e}",
                        tar_path.display()
                    ))
                })?;
                Ok(meta.len())
            }
            CompactionInputSource::ErofsImage {
                image_path,
                blob_path,
            } => {
                let mut total = fs::metadata(image_path)
                    .map_err(|e| {
                        ApiError::not_found(format!(
                            "compaction EROFS image not found {}: {e}",
                            image_path.display()
                        ))
                    })?
                    .len();
                if let Some(blob) = blob_path {
                    total = total.saturating_add(fs::metadata(blob).map(|m| m.len()).unwrap_or(0));
                }
                Ok(total)
            }
        }
    }
}

/// Output descriptor for one compacted EROFS layer produced by `compact_layers`.
#[derive(Debug, Clone)]
pub struct CompactedLayer {
    pub compacted_layer_id: String,
    /// Ordered `layer_id`s (bottom -> top) merged into this compacted EROFS artifact.
    pub merged_layer_ids: Vec<String>,
    /// Sum of input layer sizes in this compacted run.
    pub input_bytes_sum: u64,
    /// Built EROFS image metadata.
    pub artifact: ErofsArtifact,
}

/// Compute greedy consecutive compaction groups whose combined size `<= threshold_bytes`.
///
/// Input order is bottom-to-top (`[base_bottom, ..., base_top]`). A single layer larger than
/// `threshold_bytes` is placed in its own singleton range `i..i+1`.
pub fn plan_compaction_groups(sizes: &[u64], threshold_bytes: u64) -> Vec<Range<usize>> {
    if sizes.is_empty() {
        return Vec::new();
    }
    let mut groups = Vec::new();
    let mut start = 0usize;
    let mut acc = sizes[0];

    for (idx, &sz) in sizes.iter().enumerate().skip(1) {
        if acc.saturating_add(sz) <= threshold_bytes {
            acc = acc.saturating_add(sz);
        } else {
            groups.push(start..idx);
            start = idx;
            acc = sz;
        }
    }
    groups.push(start..sizes.len());
    groups
}

/// Compact consecutive layers with the default 3 GiB (`COMPACTION_THRESHOLD_BYTES`) cap.
pub fn compact_layers_default(
    layers: &[CompactionInputLayer],
    output_dir: &Path,
) -> ApiResult<Vec<CompactedLayer>> {
    compact_layers(layers, output_dir, COMPACTION_THRESHOLD_BYTES)
}

/// Merge consecutive layers (ordered bottom -> top) whose combined size `<= threshold_bytes`
/// into immutable EROFS images (`--chunksize=262144 --ovlfs-strip=0`), preserving all `overlayfs`
/// whiteouts (`c 0:0`, `.wh.<name>`, `.wh..wh..opq`, opaque xattrs).
pub fn compact_layers(
    layers: &[CompactionInputLayer],
    output_dir: &Path,
    threshold_bytes: u64,
) -> ApiResult<Vec<CompactedLayer>> {
    if layers.is_empty() {
        return Ok(Vec::new());
    }
    fs::create_dir_all(output_dir).map_err(|e| {
        ApiError::internal(format!(
            "failed creating compaction output dir {}: {e}",
            output_dir.display()
        ))
    })?;

    let mut sizes = Vec::with_capacity(layers.len());
    for layer in layers {
        sizes.push(layer.effective_size_bytes()?);
    }

    let groups = plan_compaction_groups(&sizes, threshold_bytes);

    // Ensure our staging workspace resides on `ext4` (never `nodev` `tmpfs`) so `mknod(S_IFCHR, 0)`
    // whiteouts and temporary file-backed EROFS mounts work reliably.
    let work_base = if is_on_tmpfs(output_dir) {
        writable_fallback_base_dir().join(format!("stratabox-compact-{}", Uuid::new_v4().simple()))
    } else {
        output_dir.join(format!(".compact-work-{}", Uuid::new_v4().simple()))
    };
    let work_guard = TempWorkDirGuard::new(work_base)?;

    let mut results = Vec::with_capacity(groups.len());

    for (group_idx, range) in groups.into_iter().enumerate() {
        let slice = &layers[range.clone()];
        let input_sum: u64 = sizes[range].iter().copied().sum();
        let merged_ids: Vec<String> = slice.iter().map(|l| l.layer_id.clone()).collect();

        let compacted_id = if slice.len() == 1 {
            slice[0].layer_id.clone()
        } else {
            format!(
                "compacted/{}-to-{}-{}",
                safe_layer_slug(&slice[0].layer_id),
                safe_layer_slug(&slice[slice.len() - 1].layer_id),
                group_idx
            )
        };

        let stage_dir = work_guard.path().join(format!("stage_{group_idx}"));
        fs::create_dir_all(&stage_dir)
            .map_err(|e| ApiError::internal(format!("mkdir {}: {e}", stage_dir.display())))?;

        // Apply each layer in bottom -> top order while preserving whiteouts (`true`) so any
        // lower compacted group below this group still has its deleted files hidden.
        for (member_idx, member) in slice.iter().enumerate() {
            match &member.source {
                CompactionInputSource::Directory(src_dir) => {
                    apply_layer_onto_stage(src_dir, &stage_dir, true)?;
                }
                CompactionInputSource::Tarball(tar_path) => {
                    let tar_unpack = work_guard
                        .path()
                        .join(format!("tar_{group_idx}_{member_idx}"));
                    extract_tarball_preserving_whiteouts(tar_path, &tar_unpack)?;
                    apply_layer_onto_stage(&tar_unpack, &stage_dir, true)?;
                    let _ = remove_any_entry(&tar_unpack);
                }
                CompactionInputSource::ErofsImage {
                    image_path,
                    blob_path,
                } => {
                    let temp_mnt_root = work_guard
                        .path()
                        .join(format!("mnt_root_{group_idx}_{member_idx}"));
                    let mnt_guard = TempErofsMountGuard::mount(
                        &temp_mnt_root,
                        image_path,
                        blob_path.as_deref(),
                    )?;
                    apply_layer_onto_stage(mnt_guard.mount_point(), &stage_dir, true)?;
                }
            }
        }

        let out_file_name = format!("{}.erofs", safe_layer_slug(&compacted_id));
        let out_image_path = output_dir.join(out_file_name);
        let artifact = ErofsBuilder::build_from_dir(
            &stage_dir,
            &out_image_path,
            &ErofsBuildOptions::default(),
        )?;

        let _ = remove_any_entry(&stage_dir);

        results.push(CompactedLayer {
            compacted_layer_id: compacted_id,
            merged_layer_ids: merged_ids,
            input_bytes_sum: input_sum,
            artifact,
        });
    }

    Ok(results)
}

/// RAII guard cleaning up temporary `ext4` compaction work directories on `Drop`.
struct TempWorkDirGuard {
    path: PathBuf,
}

impl TempWorkDirGuard {
    fn new(path: PathBuf) -> ApiResult<Self> {
        fs::create_dir_all(&path).map_err(|e| {
            ApiError::internal(format!(
                "failed creating temp workdir {}: {e}",
                path.display()
            ))
        })?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempWorkDirGuard {
    fn drop(&mut self) {
        let _ = remove_any_entry(&self.path);
    }
}

/// RAII guard mounting a source EROFS image inside a private bind root during compaction and
/// guaranteeing clean `umount2` teardown on error or panic.
struct TempErofsMountGuard {
    mounts_root: PathBuf,
    mount_point: PathBuf,
    staged_copy: Option<PathBuf>,
}

impl TempErofsMountGuard {
    fn mount(mounts_root: &Path, image_path: &Path, blob_path: Option<&Path>) -> ApiResult<Self> {
        init_private_mounts_root(mounts_root)?;
        let mount_point = mounts_root.join("erofs_ro");
        fs::create_dir_all(&mount_point)
            .map_err(|e| ApiError::internal(format!("mkdir {}: {e}", mount_point.display())))?;

        // If the source `.erofs` image resides on `tmpfs`, copy it into `mounts_root`'s
        // parent (`ext4`) so file-backed `mount(2)` works without `/dev/loop`.
        let (eff_img, eff_blob, staged_copy) = if is_on_tmpfs(image_path)
            || blob_path.is_some_and(is_on_tmpfs)
        {
            let fallback_base = writable_fallback_base_dir();
            let stage_sub = mounts_root
                .parent()
                .unwrap_or(fallback_base.as_path())
                .join(format!("erofs_stage_{}", Uuid::new_v4().simple()));
            fs::create_dir_all(&stage_sub)
                .map_err(|e| ApiError::internal(format!("mkdir {}: {e}", stage_sub.display())))?;
            let dst_img = stage_sub.join("img.erofs");
            fs::copy(image_path, &dst_img).map_err(|e| ApiError::internal(e.to_string()))?;
            let dst_blob = if let Some(b) = blob_path {
                let db = stage_sub.join("data.blob");
                fs::copy(b, &db).map_err(|e| ApiError::internal(e.to_string()))?;
                Some(db)
            } else {
                None
            };
            (dst_img, dst_blob, Some(stage_sub))
        } else {
            (
                image_path.to_path_buf(),
                blob_path.map(Path::to_path_buf),
                None,
            )
        };

        if let Err(e) = mount_erofs_file_backed(&eff_img, eff_blob.as_deref(), &mount_point) {
            let _ = unmount_clean(mounts_root);
            if let Some(sc) = staged_copy {
                let _ = remove_any_entry(&sc);
            }
            return Err(e);
        }

        Ok(Self {
            mounts_root: mounts_root.to_path_buf(),
            mount_point,
            staged_copy,
        })
    }

    fn mount_point(&self) -> &Path {
        &self.mount_point
    }
}

impl Drop for TempErofsMountGuard {
    fn drop(&mut self) {
        let _ = unmount_clean(&self.mount_point);
        let _ = unmount_clean(&self.mounts_root);
        if let Some(sc) = &self.staged_copy {
            let _ = remove_any_entry(sc);
        }
    }
}
