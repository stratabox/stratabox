//! OverlayFS / FUSE upper-directory modified, deleted, and opaque-directory scanner.

use super::path::map_io_err;
use std::ffi::CString;
use std::io::ErrorKind;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use stratabox_proto::{
    ApiError, ApiResult, FileChangeKind, ListModifiedFilesResponse, ModifiedFileEntry,
};

pub(super) async fn file_list_modified(upper_dir: String) -> ApiResult<ListModifiedFilesResponse> {
    if upper_dir.is_empty() || upper_dir.contains('\0') {
        return Err(ApiError::invalid_argument(
            "upper_dir must be non-empty and contain no NUL bytes",
        ));
    }
    let root = PathBuf::from(&upper_dir);
    let files = tokio::task::spawn_blocking(move || scan_upper_dir_blocking(&root))
        .await
        .map_err(|e| ApiError::internal(format!("list_modified join error: {e}")))??;
    Ok(ListModifiedFilesResponse { files })
}

fn lget_xattr_bytes(path: &Path, name: &str) -> Option<Vec<u8>> {
    let c_path = CString::new(path.as_os_str().as_bytes()).ok()?;
    let c_name = CString::new(name).ok()?;
    // SAFETY: `c_path` and `c_name` are valid NUL-terminated strings; `lgetxattr` queries size then reads into `buf`.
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
        if got < 0 {
            return None;
        }
        buf.truncate(got as usize);
        Some(buf)
    }
}

fn dir_is_opaque(dir: &Path) -> bool {
    for attr in ["trusted.overlay.opaque", "user.overlay.opaque"] {
        if let Some(val) = lget_xattr_bytes(dir, attr) {
            if val == b"y" {
                return true;
            }
        }
    }
    std::fs::symlink_metadata(dir.join(".wh..wh..opq")).is_ok()
}

fn scan_upper_dir_blocking(upper_dir: &Path) -> ApiResult<Vec<ModifiedFileEntry>> {
    if !upper_dir.exists() {
        return Ok(Vec::new());
    }
    let mut entries = Vec::new();
    let mut stack = vec![(upper_dir.to_path_buf(), PathBuf::new())];

    while let Some((cur_dir, rel_dir)) = stack.pop() {
        if !rel_dir.as_os_str().is_empty() && dir_is_opaque(&cur_dir) {
            entries.push(ModifiedFileEntry {
                path: format!("/{}", rel_dir.to_string_lossy().replace('\\', "/")),
                change: FileChangeKind::OpaqueDir,
                size_bytes: 0,
            });
        }

        let rd = match std::fs::read_dir(&cur_dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(map_io_err("read_dir", &cur_dir.to_string_lossy(), e));
            }
        };

        for item in rd {
            let Ok(ent) = item else {
                continue;
            };
            let name_os = ent.file_name();
            let name = name_os.to_string_lossy();
            if name == ".wh..wh..opq" {
                continue;
            }
            if let Some(wh_target) = name.strip_prefix(".wh.") {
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
            let Ok(meta) = std::fs::symlink_metadata(&full) else {
                continue;
            };
            let rel = rel_dir.join(&name_os);
            let display = format!("/{}", rel.to_string_lossy().replace('\\', "/"));

            if meta.file_type().is_char_device() && meta.rdev() == 0 {
                entries.push(ModifiedFileEntry {
                    path: display,
                    change: FileChangeKind::Deleted,
                    size_bytes: 0,
                });
            } else if meta.file_type().is_dir() {
                stack.push((full, rel));
            } else if meta.file_type().is_file() || meta.file_type().is_symlink() {
                entries.push(ModifiedFileEntry {
                    path: display,
                    change: FileChangeKind::Modified,
                    size_bytes: meta.len(),
                });
            }
        }
    }

    entries.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(entries)
}
