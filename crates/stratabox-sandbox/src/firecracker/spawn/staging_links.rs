//! Unjailed Firecracker workdir symlink staging so `vm.snap` records CWD-relative paths
//! (`layers/...`, `disks/...`, `vsock.sock`) instead of host-absolute paths.

use super::super::StagedBackingFile;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use stratabox_proto::error::{ApiError, ApiResult};

pub(crate) fn stage_unjailed_symlink(
    sock_dir: &Path,
    rel_path: &str,
    host_target: &Path,
) -> ApiResult<PathBuf> {
    let abs_target = if host_target.is_absolute() {
        host_target.to_path_buf()
    } else {
        fs::canonicalize(host_target).unwrap_or_else(|_| host_target.to_path_buf())
    };
    let link_path = sock_dir.join(rel_path);
    if let Some(parent) = link_path.parent() {
        fs::create_dir_all(parent).map_err(|e| {
            ApiError::internal(format!(
                "failed creating unjailed stage dir {}: {e}",
                parent.display()
            ))
        })?;
    }
    if fs::symlink_metadata(&link_path).is_ok() {
        let _ = fs::remove_file(&link_path);
    }
    symlink(&abs_target, &link_path).map_err(|e| {
        ApiError::internal(format!(
            "failed staging symlink {} -> {}: {e}",
            link_path.display(),
            abs_target.display()
        ))
    })?;
    Ok(PathBuf::from(rel_path))
}

pub(crate) fn stage_unjailed_instance_backings(
    sock_dir: &Path,
    pmem_backings: &[StagedBackingFile],
    ro_drive_backings: &[StagedBackingFile],
    rw_disk_host_path: Option<&Path>,
    docker_disk_host_path: Option<&Path>,
) -> ApiResult<()> {
    for pmem in pmem_backings {
        stage_unjailed_symlink(sock_dir, &pmem.jail_rel, &pmem.host_path)?;
    }
    for ro in ro_drive_backings {
        stage_unjailed_symlink(sock_dir, &ro.jail_rel, &ro.host_path)?;
    }
    if let Some(rw) = rw_disk_host_path {
        stage_unjailed_symlink(sock_dir, "disks/rwdisk.ext4", rw)?;
    }
    if let Some(dk) = docker_disk_host_path {
        stage_unjailed_symlink(sock_dir, "disks/dockerdisk.ext4", dk)?;
    }
    Ok(())
}
