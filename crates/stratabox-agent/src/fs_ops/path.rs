//! Path resolution, `io::Error` mapping, and tar archive traversal guards.

use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};
use std::time::UNIX_EPOCH;
use stratabox_proto::{ApiError, ApiResult};

pub(super) fn resolve_path(raw: &str, base_cwd: &Path) -> ApiResult<PathBuf> {
    if raw.is_empty() || raw.contains('\0') {
        return Err(ApiError::invalid_argument(
            "file path must be non-empty and contain no NUL bytes",
        ));
    }
    let p = Path::new(raw);
    if p.is_absolute() {
        Ok(p.to_path_buf())
    } else {
        Ok(base_cwd.join(p))
    }
}

pub(super) fn map_io_err(op: &str, path: &str, err: std::io::Error) -> ApiError {
    if let Some(errno) = err.raw_os_error() {
        match errno {
            libc::ENOENT => return ApiError::not_found(format!("{op} '{path}': {err}")),
            libc::EACCES | libc::EPERM => {
                return ApiError::forbidden(format!("{op} '{path}': {err}"))
            }
            libc::EISDIR | libc::ENOTDIR | libc::ENOTEMPTY | libc::EINVAL | libc::ENAMETOOLONG => {
                return ApiError::invalid_argument(format!("{op} '{path}': {err}"))
            }
            _ => {}
        }
    }
    match err.kind() {
        ErrorKind::NotFound => ApiError::not_found(format!("{op} '{path}': {err}")),
        ErrorKind::PermissionDenied => ApiError::forbidden(format!("{op} '{path}': {err}")),
        ErrorKind::InvalidInput => ApiError::invalid_argument(format!("{op} '{path}': {err}")),
        _ => ApiError::internal(format!("{op} '{path}': {err}")),
    }
}

pub(super) fn modified_at_ms(meta: &std::fs::Metadata) -> u64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub(super) fn sanitize_tar_rel_path(path: &Path) -> ApiResult<PathBuf> {
    let mut clean = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Normal(part) => clean.push(part),
            Component::CurDir | Component::RootDir => {}
            Component::ParentDir | Component::Prefix(_) => {
                return Err(ApiError::invalid_argument(format!(
                    "disallowed path traversal in tar entry '{}'",
                    path.display()
                )));
            }
        }
    }
    Ok(clean)
}

/// Reject any tar entry whose ancestor components under `dest_dir` traverse an existing symlink,
/// preventing two-step symlink-directory escape attacks during archive extraction.
pub(super) fn ensure_no_symlink_ancestors_under(
    dest_dir: &Path,
    rel: &Path,
    check_leaf: bool,
) -> ApiResult<()> {
    let mut cur = dest_dir.to_path_buf();
    let comps: Vec<_> = rel.components().collect();
    let limit = if check_leaf {
        comps.len()
    } else {
        comps.len().saturating_sub(1)
    };
    for comp in comps.into_iter().take(limit) {
        if let Component::Normal(seg) = comp {
            cur.push(seg);
            if let Ok(meta) = std::fs::symlink_metadata(&cur) {
                if meta.file_type().is_symlink() {
                    return Err(ApiError::invalid_argument(format!(
                        "disallowed symlink parent traversal in tar entry '{}'",
                        rel.display()
                    )));
                }
            }
        }
    }
    Ok(())
}
