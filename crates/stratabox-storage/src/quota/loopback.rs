//! Sparse loopback `ext4` fallback scratch provisioning and `/proc/self/mountinfo` resolution.

use super::{
    ActiveScratchQuota, ActiveScratchQuotaInner, ScratchQuotaLimits, MIN_INODE_LIMIT,
    MIN_LOOPBACK_EXT4_MB,
};
use crate::cow_block::{attach_loop_device_with_opts, detach_loop_device};
use crate::fs_util::path_to_cstring;
use crate::orphan_gc::mountinfo::parse_mountinfo_line;
use nix::mount::{mount, MsFlags};
use std::fs::{self, OpenOptions};
use std::io;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use stratabox_proto::error::{ApiError, ApiResult};

/// Provision a sparse `ext4` image at `sandboxes/<slug>/scratch.ext4` with capacity
/// `limits.loopback_ext4_mb()` and explicit `-N <inodes_hard>` inode cap, attach via
/// `LO_FLAGS_AUTOCLEAR` `/dev/loopN`, and mount at `sandboxes/<slug>/scratch`.
pub(super) fn provision_loopback_ext4_scratch(
    sandbox_root: &Path,
    scratch_dir: &Path,
    limits: ScratchQuotaLimits,
) -> ApiResult<ActiveScratchQuota> {
    let image_path = sandbox_root.join("scratch.ext4");
    let effective_mb = limits.loopback_ext4_mb();
    format_quota_ext4_image(&image_path, effective_mb, limits.inodes_hard)?;

    fs::create_dir_all(scratch_dir).map_err(|e| {
        let _ = fs::remove_file(&image_path);
        ApiError::internal(format!(
            "failed creating loopback scratch mount dir {}: {e}",
            scratch_dir.display()
        ))
    })?;

    let (loop_dev, loop_fd) = match attach_loop_device_with_opts(&image_path, false, true) {
        Ok(pair) => pair,
        Err(e) => {
            let _ = fs::remove_file(&image_path);
            return Err(e);
        }
    };

    if let Err(e) = mount(
        Some(loop_dev.as_path()),
        scratch_dir,
        Some("ext4"),
        MsFlags::MS_NOATIME | MsFlags::MS_NODIRATIME,
        None::<&str>,
    ) {
        drop(loop_fd);
        let _ = detach_loop_device(&loop_dev);
        let _ = fs::remove_file(&image_path);
        return Err(ApiError::internal(format!(
            "mount loopback ext4 scratch {} ({}) on {} failed: {e}",
            image_path.display(),
            loop_dev.display(),
            scratch_dir.display()
        )));
    }

    // Release our userspace fd now that the mounted ext4 superblock holds `/dev/loopN`;
    // `LO_FLAGS_AUTOCLEAR` detaches the loop device automatically upon `umount` or `SIGKILL`.
    drop(loop_fd);

    Ok(ActiveScratchQuota::new(
        ActiveScratchQuotaInner::LoopbackExt4 {
            mount_dir: scratch_dir.to_path_buf(),
            loop_dev,
            image_path,
            limits,
        },
    ))
}

/// Format a sparse `ext4` image sized to `size_mb` MiB with an explicit hard inode limit (`-N`)
/// and `0%` root reserve (`-m 0`).
fn format_quota_ext4_image(path: &Path, size_mb: u64, inodes_hard: u64) -> ApiResult<u64> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| ApiError::internal(format!("mkdir {}: {e}", parent.display())))?;
    }

    let size_bytes = size_mb
        .max(MIN_LOOPBACK_EXT4_MB)
        .saturating_mul(1024 * 1024);

    let file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| {
            ApiError::internal(format!("create scratch ext4 image {}: {e}", path.display()))
        })?;
    file.set_len(size_bytes).map_err(|e| {
        let _ = fs::remove_file(path);
        ApiError::internal(format!(
            "ftruncate scratch ext4 image {} to {} bytes: {e}",
            path.display(),
            size_bytes
        ))
    })?;
    drop(file);

    let mkfs_bin = ["/sbin/mkfs.ext4", "/usr/sbin/mkfs.ext4"]
        .into_iter()
        .find(|p| Path::new(p).exists())
        .ok_or_else(|| {
            let _ = fs::remove_file(path);
            ApiError::internal("mkfs.ext4 binary not found on host")
        })?;

    let _ = path_to_cstring(path)?;

    let inodes_arg = inodes_hard.max(MIN_INODE_LIMIT).to_string();
    let out = Command::new(mkfs_bin)
        .args([
            "-q",
            "-F",
            "-b",
            "4096",
            "-m",
            "0",
            "-N",
            &inodes_arg,
            "-O",
            "^has_journal",
            "-E",
            "lazy_itable_init=0,nodiscard",
        ])
        .arg(path)
        .output()
        .map_err(|e| {
            let _ = fs::remove_file(path);
            ApiError::internal(format!("invoke {mkfs_bin}: {e}"))
        })?;

    if !out.status.success() {
        let _ = fs::remove_file(path);
        return Err(ApiError::internal(format!(
            "mkfs.ext4 failed on {}: {}",
            path.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }

    Ok(size_bytes)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ResolvedMount {
    pub(crate) mount_point: PathBuf,
    pub(crate) fstype: String,
    pub(crate) mount_source: String,
    pub(crate) super_options: String,
}

pub(super) fn resolve_backing_mount(path: &Path) -> io::Result<ResolvedMount> {
    let canon = fs::canonicalize(path)?;
    let meta = fs::metadata(&canon)?;
    let dev = meta.dev();
    let dev_major = u64::from(libc::major(dev));
    let dev_minor = u64::from(libc::minor(dev));

    let content = fs::read_to_string("/proc/self/mountinfo")?;
    parse_mountinfo_for_path(&canon, Some((dev_major, dev_minor)), &content).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("no mountinfo entry found for {}", canon.display()),
        )
    })
}

/// Select the deepest covering mountpoint for `target_canon` from `/proc/self/mountinfo`.
///
/// When multiple mounts are stacked at identical depth, prefers an exact `(major, minor)` match
/// and breaks remaining ties by later line order (top of mount stack).
pub(crate) fn parse_mountinfo_for_path(
    target_canon: &Path,
    expected_dev: Option<(u64, u64)>,
    mountinfo: &str,
) -> Option<ResolvedMount> {
    let mut best: Option<(usize, usize, bool, usize, ResolvedMount)> = None;

    for (line_idx, line) in mountinfo.lines().enumerate() {
        let Some(rec) = parse_mountinfo_line(line) else {
            continue;
        };
        if !target_canon.starts_with(&rec.mount_point) {
            continue;
        }
        let comp_depth = rec.mount_point.components().count();
        let byte_len = rec.mount_point.as_os_str().len();
        let dev_matches = expected_dev == Some((rec.dev_major, rec.dev_minor));

        let candidate_key = (comp_depth, byte_len, dev_matches, line_idx);
        let replace = match &best {
            None => true,
            Some((bd, bl, bm, bi, _)) => candidate_key > (*bd, *bl, *bm, *bi),
        };
        if replace {
            best = Some((
                comp_depth,
                byte_len,
                dev_matches,
                line_idx,
                ResolvedMount {
                    mount_point: rec.mount_point,
                    fstype: rec.fstype,
                    mount_source: rec.mount_source,
                    super_options: rec.super_options,
                },
            ));
        }
    }

    best.map(|(_, _, _, _, m)| m)
}
