//! Low-level Linux filesystem, path sanitization, keyed singleflight lock, and `overlayfs`
//! whiteout/xattr helpers.

mod whiteout;

pub use whiteout::*;

use dashmap::DashMap;
use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use std::ffi::CString;
use std::fs;
use std::hash::Hash;
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use stratabox_proto::error::{ApiError, ApiResult};

/// Linux `TMPFS_MAGIC` (`0x01021994` in `<linux/magic.h>`).
const TMPFS_MAGIC: libc::c_long = 0x0102_1994;

/// Host filesystem disk space and inode availability snapshot for a directory path
/// sampled via `statvfs(2)`.
#[derive(Debug, Clone, Copy, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct DiskUsageStats {
    /// Available space for unprivileged writes in MiB (`f_bavail * f_frsize / 1 MiB`).
    pub available_mb: u64,
    /// Total filesystem capacity in MiB (`f_blocks * f_frsize / 1 MiB`).
    pub total_mb: u64,
    /// Free inode percentage in `[0.0, 100.0]` (`100.0` when filesystem reports unbounded `f_files == 0`).
    pub inode_free_pct: f64,
}

/// Sample host disk capacity and inode availability for the filesystem containing `path`.
pub fn disk_usage_stats(path: &Path) -> std::io::Result<DiskUsageStats> {
    let stat = nix::sys::statvfs::statvfs(path).map_err(std::io::Error::from)?;

    let frsize = if stat.fragment_size() > 0 {
        u128::from(stat.fragment_size())
    } else {
        u128::from(stat.block_size())
    };
    const MIB: u128 = 1024 * 1024;
    let total_bytes = u128::from(stat.blocks()).saturating_mul(frsize);
    let avail_bytes = u128::from(stat.blocks_available()).saturating_mul(frsize);

    let total_mb = u64::try_from(total_bytes / MIB).unwrap_or(u64::MAX);
    let available_mb = u64::try_from(avail_bytes / MIB).unwrap_or(u64::MAX);

    let total_inodes = stat.files();
    let inode_free_pct = if total_inodes == 0 {
        100.0
    } else {
        let free_inodes = stat.files_available().min(total_inodes);
        ((free_inodes as f64 / total_inodes as f64) * 100.0).clamp(0.0, 100.0)
    };

    Ok(DiskUsageStats {
        available_mb,
        total_mb,
        inode_free_pct,
    })
}

/// Returns `true` if `path` resides on a `tmpfs` mount (`statfs.f_type == TMPFS_MAGIC`).
///
/// File-backed EROFS (`CONFIG_EROFS_FS_BACKED_BY_FILE=y`) requires backing `.erofs` regular files
/// to reside on a block-backed filesystem such as `ext4` rather than `tmpfs`, and `mknod` whiteout
/// creation requires a non-`nodev` filesystem.
pub fn is_on_tmpfs(path: &Path) -> bool {
    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: `c_path` is NUL-terminated and `st` is zero-initialized POD `libc::statfs`.
    unsafe {
        let mut st: libc::statfs = std::mem::zeroed();
        if libc::statfs(c_path.as_ptr(), &mut st) == 0 {
            st.f_type == TMPFS_MAGIC
        } else {
            false
        }
    }
}

/// Returns `true` if `dir` is an existing directory writable by the current process
/// (checking both `statvfs` `ST_RDONLY` for read-only bind mounts and `access(W_OK | X_OK)`).
pub fn is_dir_writable(dir: &Path) -> bool {
    let Ok(meta) = fs::metadata(dir) else {
        return false;
    };
    if !meta.is_dir() {
        return false;
    }
    if let Ok(vfs) = nix::sys::statvfs::statvfs(dir) {
        if vfs.flags().contains(nix::sys::statvfs::FsFlags::ST_RDONLY) {
            return false;
        }
    }
    let Ok(c_path) = CString::new(dir.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: `c_path` is a valid NUL-terminated path; `access` does not retain the pointer.
    unsafe { libc::access(c_path.as_ptr(), libc::W_OK | libc::X_OK) == 0 }
}

/// Return `/var/tmp` when writable on the current host, falling back to `std::env::temp_dir()`
/// in containerized environments where `/var/tmp` is mounted read-only.
pub fn writable_fallback_base_dir() -> PathBuf {
    let primary = Path::new("/var/tmp");
    if is_dir_writable(primary) {
        primary.to_path_buf()
    } else {
        std::env::temp_dir()
    }
}

/// Execute `f` while holding a per-key `parking_lot::Mutex<()>` inside `map`, evicting the entry
/// once no other caller holds an `Arc` reference to that key's mutex.
pub(crate) fn with_keyed_lock<K, R, F>(map: &DashMap<K, Arc<Mutex<()>>>, key: K, f: F) -> R
where
    K: Eq + Hash + Clone,
    F: FnOnce() -> R,
{
    let lock_arc = map
        .entry(key.clone())
        .or_insert_with(|| Arc::new(Mutex::new(())))
        .clone();

    struct EvictGuard<'a, K: Eq + Hash> {
        map: &'a DashMap<K, Arc<Mutex<()>>>,
        key: Option<K>,
        lock_arc: Arc<Mutex<()>>,
    }

    impl<K: Eq + Hash> Drop for EvictGuard<'_, K> {
        fn drop(&mut self) {
            if let Some(ref k) = self.key {
                // While `remove_if` holds the shard write lock, no new caller can clone `v`.
                // `strong_count == 2` means only the map entry (`v`) and `self.lock_arc` exist.
                self.map.remove_if(k, |_, v| {
                    Arc::ptr_eq(v, &self.lock_arc) && Arc::strong_count(v) == 2
                });
            }
        }
    }

    let _evict = EvictGuard {
        map,
        key: Some(key),
        lock_arc,
    };
    let _guard = _evict.lock_arc.lock();
    f()
}

/// Remove any file, symlink, device node, or directory tree at `target` if it exists.
pub fn remove_any_entry(target: &Path) -> ApiResult<bool> {
    let Ok(meta) = fs::symlink_metadata(target) else {
        return Ok(false);
    };
    if meta.file_type().is_dir() {
        fs::remove_dir_all(target).map_err(|e| {
            ApiError::internal(format!(
                "failed removing directory {}: {e}",
                target.display()
            ))
        })?;
    } else {
        fs::remove_file(target).map_err(|e| {
            ApiError::internal(format!("failed removing entry {}: {e}", target.display()))
        })?;
    }
    Ok(true)
}

/// Remove all children inside `dir` while keeping `dir` itself intact.
pub fn clear_dir_children(dir: &Path) -> ApiResult<()> {
    if !dir.exists() {
        return Ok(());
    }
    for entry in fs::read_dir(dir).map_err(|e| {
        ApiError::internal(format!("failed reading directory {}: {e}", dir.display()))
    })? {
        let entry = entry.map_err(|e| ApiError::internal(e.to_string()))?;
        remove_any_entry(&entry.path())?;
    }
    Ok(())
}

/// Compute recursive logical byte size of all entries inside `dir` (without following symlinks).
pub fn dir_logical_size_bytes(dir: &Path) -> u64 {
    let mut total = 0u64;
    for ent in walkdir::WalkDir::new(dir)
        .follow_links(false)
        .into_iter()
        .flatten()
    {
        if let Ok(meta) = ent.metadata() {
            if meta.file_type().is_file() || meta.file_type().is_symlink() {
                total = total.saturating_add(meta.len());
            }
        }
    }
    total
}

/// Compute hex-encoded SHA-256 digest of a file on disk.
pub fn sha256_file(path: &Path) -> ApiResult<String> {
    let mut file = fs::File::open(path).map_err(|e| {
        ApiError::internal(format!("failed opening {} for sha256: {e}", path.display()))
    })?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).map_err(|e| {
            ApiError::internal(format!("read error hashing {}: {e}", path.display()))
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Sanitize an arbitrary `layer_id` into an overlayfs-safe directory slug containing only
/// `[A-Za-z0-9_.-]` (avoiding `:` and `,` delimiters in `lowerdir=` mount options).
pub fn safe_layer_slug(layer_id: &str) -> String {
    let mut slug = String::with_capacity(layer_id.len() + 20);
    for ch in layer_id.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == '.' {
            slug.push(ch);
        } else {
            slug.push('_');
        }
    }
    if slug.len() > 48 {
        slug.truncate(48);
    }
    let mut hasher = Sha256::new();
    hasher.update(layer_id.as_bytes());
    let digest = hex::encode(hasher.finalize());
    format!("{slug}-{}", &digest[..12])
}

/// Normalize a user-supplied sandbox path into a clean relative `PathBuf` rejecting `..` traversal.
pub fn sanitize_relative_path(raw: &str) -> ApiResult<PathBuf> {
    let mut out = PathBuf::new();
    for comp in Path::new(raw).components() {
        match comp {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(part) => out.push(part),
            Component::ParentDir | Component::Prefix(_) => {
                return Err(ApiError::invalid_argument(format!(
                    "path traversal component not allowed in {raw:?}"
                )));
            }
        }
    }
    Ok(out)
}

pub fn path_to_cstring(path: &Path) -> ApiResult<CString> {
    CString::new(path.as_os_str().as_bytes()).map_err(|e| {
        ApiError::invalid_argument(format!(
            "path contains interior NUL {}: {e}",
            path.display()
        ))
    })
}

pub(super) fn lchown_best_effort(path: &Path, uid: u32, gid: u32) {
    if let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) {
        // SAFETY: `c_path` is a valid NUL-terminated path; `lchown` does not follow symlinks.
        unsafe {
            let _ = libc::lchown(c_path.as_ptr(), uid, gid);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disk_usage_stats_succeeds_for_existing_dir_and_errors_for_missing() {
        let stats = disk_usage_stats(Path::new("/tmp")).expect("statvfs /tmp should succeed");
        assert!(stats.total_mb > 0, "expected total_mb > 0, got {stats:?}");
        assert!(
            stats.available_mb <= stats.total_mb,
            "available_mb ({}) must be <= total_mb ({})",
            stats.available_mb,
            stats.total_mb
        );
        assert!(
            (0.0..=100.0).contains(&stats.inode_free_pct),
            "inode_free_pct must be within 0..=100, got {}",
            stats.inode_free_pct
        );

        let missing = Path::new("/nonexistent-stratabox-statvfs-path-999999");
        let err = disk_usage_stats(missing).expect_err("missing path must return io::Error");
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
    }
}
