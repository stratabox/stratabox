//! OverlayFS whiteouts (`c 0:0`, `.wh.*`, `.wh..wh..opq`), opaque directory xattrs,
//! stage merging, and tarball extraction helpers.

use super::{clear_dir_children, lchown_best_effort, path_to_cstring, remove_any_entry};
use std::ffi::CString;
use std::fs::{self, Permissions};
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::Path;
use stratabox_proto::error::{ApiError, ApiResult};

/// Standard OCI tar whiteout prefix for a deleted sibling entry.
pub const OCI_WHITEOUT_PREFIX: &str = ".wh.";

/// Standard OCI tar marker indicating an opaque directory (all lower entries hidden).
pub const OCI_OPAQUE_MARKER: &str = ".wh..wh..opq";

/// Kernel overlayfs extended attributes preserved across staging and compaction.
const OVERLAY_XATTRS: &[&str] = &[
    "trusted.overlay.opaque",
    "user.overlay.opaque",
    "trusted.overlay.redirect",
    "user.overlay.redirect",
];

/// Returns `true` if `meta` is a kernel `overlayfs` whiteout (`S_IFCHR` with `rdev == 0`).
#[inline]
pub fn is_char_whiteout(meta: &fs::Metadata) -> bool {
    meta.file_type().is_char_device() && meta.rdev() == 0
}

/// Create a kernel `overlayfs` character whiteout (`c 0:0`) at `target`.
pub fn create_char_whiteout(target: &Path) -> ApiResult<()> {
    remove_any_entry(target)?;
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent).map_err(|e| {
            ApiError::internal(format!(
                "failed creating parent dir {} for whiteout: {e}",
                parent.display()
            ))
        })?;
    }
    let c_target = path_to_cstring(target)?;
    let mode: libc::mode_t = libc::S_IFCHR;
    // SAFETY: `c_target` is a valid NUL-terminated path; `mknod` creates a 0:0 char whiteout node.
    let rc = unsafe { libc::mknod(c_target.as_ptr(), mode, 0) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        return Err(ApiError::internal(format!(
            "mknod(S_IFCHR, 0:0) failed at {}: {err}",
            target.display()
        )));
    }
    Ok(())
}

/// Read an extended attribute without following symlinks (`lgetxattr`), retrying on `ERANGE`.
pub fn lget_xattr(path: &Path, name: &str) -> Option<Vec<u8>> {
    let c_path = CString::new(path.as_os_str().as_bytes()).ok()?;
    let c_name = CString::new(name).ok()?;
    for _ in 0..4 {
        // SAFETY: `c_path` and `c_name` are NUL-terminated; `buf` has exact length `buf.len()`.
        unsafe {
            let len = libc::lgetxattr(c_path.as_ptr(), c_name.as_ptr(), std::ptr::null_mut(), 0);
            if len < 0 {
                return None;
            }
            let mut buf = vec![0u8; len as usize];
            let got = libc::lgetxattr(
                c_path.as_ptr(),
                c_name.as_ptr(),
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
            );
            if got >= 0 {
                buf.truncate(got as usize);
                return Some(buf);
            }
            if std::io::Error::last_os_error().raw_os_error() != Some(libc::ERANGE) {
                return None;
            }
        }
    }
    None
}

/// Write an extended attribute without following symlinks (`lsetxattr`).
pub fn lset_xattr(path: &Path, name: &str, value: &[u8]) -> ApiResult<()> {
    let c_path = path_to_cstring(path)?;
    let c_name = CString::new(name)
        .map_err(|e| ApiError::invalid_argument(format!("invalid xattr name {name}: {e}")))?;
    // SAFETY: `c_path` and `c_name` are NUL-terminated; `value` slice is valid for `value.len()` bytes.
    let rc = unsafe {
        libc::lsetxattr(
            c_path.as_ptr(),
            c_name.as_ptr(),
            value.as_ptr() as *const libc::c_void,
            value.len(),
            0,
        )
    };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        return Err(ApiError::internal(format!(
            "lsetxattr({name}) failed on {}: {err}",
            path.display()
        )));
    }
    Ok(())
}

/// Returns `true` if `dir` has `trusted.overlay.opaque == "y"`, `user.overlay.opaque == "y"`,
/// or contains an OCI `.wh..wh..opq` marker file.
pub fn is_opaque_dir(dir: &Path) -> bool {
    for attr in ["trusted.overlay.opaque", "user.overlay.opaque"] {
        if let Some(val) = lget_xattr(dir, attr) {
            if val == b"y" {
                return true;
            }
        }
    }
    fs::symlink_metadata(dir.join(OCI_OPAQUE_MARKER)).is_ok()
}

/// Mark `dir` as an opaque `overlayfs` directory (`trusted.overlay.opaque = "y"`).
pub fn mark_dir_opaque(dir: &Path) -> ApiResult<()> {
    lset_xattr(dir, "trusted.overlay.opaque", b"y")
}

/// Copy overlay-relevant xattrs from `src` to `dst` when present.
pub fn copy_overlay_xattrs(src: &Path, dst: &Path) -> ApiResult<()> {
    for attr in OVERLAY_XATTRS {
        if let Some(val) = lget_xattr(src, attr) {
            lset_xattr(dst, attr, &val)?;
        }
    }
    Ok(())
}

/// Apply an upper/layer directory `layer_dir` onto an accumulator staging directory `dest_dir`,
/// honoring both OCI whiteouts (`.wh.<name>`, `.wh..wh..opq`) and kernel `overlayfs` whiteouts
/// (`c 0:0` char devices, `trusted.overlay.opaque="y"`).
///
/// When `preserve_whiteout_markers` is `true`, deleted entries leave `c 0:0` whiteout nodes and
/// opaque directories retain `trusted.overlay.opaque="y"` so lower layers remain masked.
pub fn apply_layer_onto_stage(
    layer_dir: &Path,
    dest_dir: &Path,
    preserve_whiteout_markers: bool,
) -> ApiResult<()> {
    fs::create_dir_all(dest_dir).map_err(|e| {
        ApiError::internal(format!(
            "failed creating stage dir {}: {e}",
            dest_dir.display()
        ))
    })?;

    if is_opaque_dir(layer_dir) {
        clear_dir_children(dest_dir)?;
        if preserve_whiteout_markers {
            mark_dir_opaque(dest_dir)?;
        }
    }
    copy_overlay_xattrs(layer_dir, dest_dir)?;

    let mut entries: Vec<fs::DirEntry> = fs::read_dir(layer_dir)
        .map_err(|e| ApiError::internal(format!("read_dir {} failed: {e}", layer_dir.display())))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| ApiError::internal(e.to_string()))?;

    // Process whiteouts before regular entries so whiteouts never clobber newly created replacements.
    entries.sort_by_key(|e| {
        let name = e.file_name();
        let s = name.to_string_lossy();
        let is_wh = s.starts_with(OCI_WHITEOUT_PREFIX)
            || fs::symlink_metadata(e.path())
                .map(|m| is_char_whiteout(&m))
                .unwrap_or(false);
        (!is_wh, name)
    });

    for entry in entries {
        let file_name = entry.file_name();
        let name_str = file_name.to_string_lossy();
        if name_str == OCI_OPAQUE_MARKER {
            continue;
        }

        let src_path = entry.path();
        let meta = fs::symlink_metadata(&src_path).map_err(|e| {
            ApiError::internal(format!("lstat failed on {}: {e}", src_path.display()))
        })?;

        if let Some(wh_target) = name_str.strip_prefix(OCI_WHITEOUT_PREFIX) {
            if !wh_target.is_empty() && !wh_target.starts_with(".wh.") {
                let target_path = dest_dir.join(wh_target);
                remove_any_entry(&target_path)?;
                if preserve_whiteout_markers {
                    create_char_whiteout(&target_path)?;
                }
                continue;
            }
        }

        let dst_path = dest_dir.join(&file_name);

        if is_char_whiteout(&meta) {
            remove_any_entry(&dst_path)?;
            if preserve_whiteout_markers {
                create_char_whiteout(&dst_path)?;
            }
            continue;
        }

        let ft = meta.file_type();
        // Skip stray Unix domain sockets so `mkfs.erofs` never packs host/runtime sockets.
        if ft.is_socket() {
            continue;
        }

        if ft.is_dir() {
            if let Ok(dst_meta) = fs::symlink_metadata(&dst_path) {
                if !dst_meta.file_type().is_dir() {
                    remove_any_entry(&dst_path)?;
                }
            }
            fs::create_dir_all(&dst_path)
                .map_err(|e| ApiError::internal(format!("mkdir {}: {e}", dst_path.display())))?;
            apply_layer_onto_stage(&src_path, &dst_path, preserve_whiteout_markers)?;
            let _ = fs::set_permissions(&dst_path, Permissions::from_mode(meta.mode() & 0o7777));
            lchown_best_effort(&dst_path, meta.uid(), meta.gid());
            continue;
        }

        remove_any_entry(&dst_path)?;
        copy_single_non_dir(&src_path, &dst_path, &meta)?;
    }

    Ok(())
}

/// Copy a single non-directory filesystem object (`symlink`, `file`, `char`/`block`/`fifo`).
pub fn copy_single_non_dir(src: &Path, dst: &Path, meta: &fs::Metadata) -> ApiResult<()> {
    let ft = meta.file_type();
    if ft.is_symlink() {
        let link_target = fs::read_link(src).map_err(|e| {
            ApiError::internal(format!("read_link failed on {}: {e}", src.display()))
        })?;
        std::os::unix::fs::symlink(&link_target, dst).map_err(|e| {
            ApiError::internal(format!(
                "symlink({} -> {}) failed: {e}",
                dst.display(),
                link_target.display()
            ))
        })?;
        lchown_best_effort(dst, meta.uid(), meta.gid());
    } else if ft.is_file() {
        fs::copy(src, dst).map_err(|e| {
            ApiError::internal(format!(
                "copy({} -> {}) failed: {e}",
                src.display(),
                dst.display()
            ))
        })?;
        let _ = fs::set_permissions(dst, Permissions::from_mode(meta.mode() & 0o7777));
        lchown_best_effort(dst, meta.uid(), meta.gid());
        copy_overlay_xattrs(src, dst)?;
    } else if ft.is_char_device() || ft.is_block_device() || ft.is_fifo() {
        let c_dst = path_to_cstring(dst)?;
        // SAFETY: `c_dst` is a valid NUL-terminated path.
        let rc = unsafe { libc::mknod(c_dst.as_ptr(), meta.mode(), meta.rdev()) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            return Err(ApiError::internal(format!(
                "mknod failed on {}: {err}",
                dst.display()
            )));
        }
        lchown_best_effort(dst, meta.uid(), meta.gid());
    }
    Ok(())
}

/// Unpack a `.tar`, `.tar.gz`/`.tgz`, or `.tar.zst` archive into `dest_dir`, converting OCI
/// `.wh.<name>` and `.wh..wh..opq` entries into kernel `overlayfs` whiteouts on `ext4`.
pub fn extract_tarball_preserving_whiteouts(tar_path: &Path, dest_dir: &Path) -> ApiResult<()> {
    fs::create_dir_all(dest_dir).map_err(|e| {
        ApiError::internal(format!(
            "failed creating tarball extraction dir {}: {e}",
            dest_dir.display()
        ))
    })?;

    let raw_stage = dest_dir.with_extension("tar_raw_stage");
    remove_any_entry(&raw_stage)?;
    fs::create_dir_all(&raw_stage)
        .map_err(|e| ApiError::internal(format!("mkdir {}: {e}", raw_stage.display())))?;

    let result = (|| -> ApiResult<()> {
        let mut file = fs::File::open(tar_path).map_err(|e| {
            ApiError::not_found(format!(
                "failed opening tarball {}: {e}",
                tar_path.display()
            ))
        })?;
        let mut magic = [0u8; 4];
        let magic_len = file.read(&mut magic).unwrap_or(0);
        file.seek(SeekFrom::Start(0)).map_err(|e| {
            ApiError::internal(format!(
                "failed rewinding tarball {}: {e}",
                tar_path.display()
            ))
        })?;
        let name = tar_path
            .file_name()
            .map(|n| n.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();

        let is_gzip = (magic_len >= 2 && magic[0] == 0x1f && magic[1] == 0x8b)
            || name.ends_with(".tar.gz")
            || name.ends_with(".tgz");
        let is_zstd = (magic_len >= 4 && magic == [0x28, 0xb5, 0x2f, 0xfd])
            || name.ends_with(".tar.zst")
            || name.ends_with(".tzst");

        let reader: Box<dyn Read> = if is_gzip {
            Box::new(flate2::read::GzDecoder::new(file))
        } else if is_zstd {
            let dec = zstd::stream::read::Decoder::new(file).map_err(|e| {
                ApiError::invalid_argument(format!(
                    "invalid zstd tarball {}: {e}",
                    tar_path.display()
                ))
            })?;
            Box::new(dec)
        } else {
            Box::new(file)
        };

        let mut archive = tar::Archive::new(reader);
        archive.set_preserve_permissions(true);
        archive.set_preserve_mtime(true);
        archive.set_unpack_xattrs(true);
        archive.unpack(&raw_stage).map_err(|e| {
            ApiError::invalid_argument(format!(
                "failed unpacking tarball {}: {e}",
                tar_path.display()
            ))
        })?;

        apply_layer_onto_stage(&raw_stage, dest_dir, true)
    })();

    let _ = remove_any_entry(&raw_stage);
    result
}
