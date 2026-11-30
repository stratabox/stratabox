//! CoW recursive directory cloner, overlayfs fork mount/fallback, and optional CRIU checkpoint hook.

use crate::uffd::clone_file_cow_sparse;
use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::traits::MountedRootfs;

pub(super) fn copy_dir_cow_recursive(
    src: &Path,
    dst: &Path,
    skip_pseudo_roots: bool,
) -> ApiResult<u64> {
    fs::create_dir_all(dst).map_err(|e| ApiError::internal(e.to_string()))?;
    if !src.exists() {
        return Ok(0);
    }

    let mut total_bytes = 0u64;
    let mut stack = vec![(src.to_path_buf(), dst.to_path_buf(), true)];
    while let Some((cur_src, cur_dst, is_root)) = stack.pop() {
        fs::create_dir_all(&cur_dst).map_err(|e| ApiError::internal(e.to_string()))?;
        let Ok(rd) = fs::read_dir(&cur_src) else {
            continue;
        };
        for item in rd.flatten() {
            let name = item.file_name();
            if is_root && skip_pseudo_roots {
                let s = name.to_string_lossy();
                if matches!(s.as_ref(), "proc" | "sys" | "dev") {
                    let _ = fs::create_dir_all(cur_dst.join(&name));
                    continue;
                }
            }
            let s_path = item.path();
            let d_path = cur_dst.join(&name);
            let Ok(meta) = fs::symlink_metadata(&s_path) else {
                continue;
            };
            let ft = meta.file_type();
            if ft.is_dir() {
                fs::create_dir_all(&d_path).map_err(|e| ApiError::internal(e.to_string()))?;
                let _ =
                    fs::set_permissions(&d_path, fs::Permissions::from_mode(meta.mode() & 0o7777));
                stack.push((s_path, d_path, false));
            } else if ft.is_symlink() {
                if let Ok(target) = fs::read_link(&s_path) {
                    let _ = fs::remove_file(&d_path);
                    let _ = std::os::unix::fs::symlink(&target, &d_path);
                }
            } else if ft.is_file() {
                let _ = clone_file_cow_sparse(&s_path, &d_path)
                    .map_err(|e| ApiError::internal(e.to_string()))?;
                total_bytes = total_bytes.saturating_add(meta.len());
            } else if ft.is_char_device() && meta.rdev() == 0 {
                let c_dst = CString::new(d_path.as_os_str().as_bytes()).ok();
                let created_cdev = c_dst.is_some_and(|cp| unsafe {
                    libc::mknod(cp.as_ptr(), libc::S_IFCHR | 0o600, 0) == 0
                });
                if !created_cdev {
                    let wh = cur_dst.join(format!(".wh.{}", name.to_string_lossy()));
                    let _ = fs::write(wh, b"");
                }
            }
        }
    }
    Ok(total_bytes)
}

pub(super) fn prepare_forked_container_rootfs(
    sandbox_id: &stratabox_proto::id::SandboxId,
    host_rt: &Path,
    upper_tpl: &Path,
    lower_dirs: &[PathBuf],
) -> ApiResult<(MountedRootfs, Option<PathBuf>, PathBuf)> {
    let fork_dir = host_rt.join("fork_rootfs");
    let upper_dir = fork_dir.join("upper");
    let work_dir = fork_dir.join("work");
    let merged_dir = fork_dir.join("merged");
    fs::create_dir_all(&upper_dir).map_err(|e| ApiError::internal(e.to_string()))?;
    fs::create_dir_all(&work_dir).map_err(|e| ApiError::internal(e.to_string()))?;
    fs::create_dir_all(&merged_dir).map_err(|e| ApiError::internal(e.to_string()))?;

    if lower_dirs.is_empty() {
        let _ = copy_dir_cow_recursive(upper_tpl, &merged_dir, false)?;
        return Ok((
            MountedRootfs {
                sandbox_id: sandbox_id.clone(),
                merged_dir,
                upper_dir,
                work_dir,
                lower_dirs: Vec::new(),
                pmem_layer_files: Vec::new(),
                pmem_layer_blobs: Vec::new(),
                writable_block_dev: None,
                docker_block_dev: None,
            },
            None,
            fork_dir,
        ));
    }

    let _ = copy_dir_cow_recursive(upper_tpl, &upper_dir, false)?;

    let lower_joined: String = lower_dirs
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join(":");
    let opts = format!(
        "lowerdir={lower_joined},upperdir={},workdir={}",
        upper_dir.display(),
        work_dir.display()
    );
    let mounted = (|| -> bool {
        let Ok(c_src) = CString::new("overlay") else {
            return false;
        };
        let Ok(c_tgt) = CString::new(merged_dir.as_os_str().as_bytes()) else {
            return false;
        };
        let Ok(c_fs) = CString::new("overlay") else {
            return false;
        };
        let Ok(c_opts) = CString::new(opts.as_bytes()) else {
            return false;
        };
        unsafe {
            libc::mount(
                c_src.as_ptr(),
                c_tgt.as_ptr(),
                c_fs.as_ptr(),
                0,
                c_opts.as_ptr().cast(),
            ) == 0
        }
    })();

    if mounted {
        Ok((
            MountedRootfs {
                sandbox_id: sandbox_id.clone(),
                merged_dir: merged_dir.clone(),
                upper_dir,
                work_dir,
                lower_dirs: lower_dirs.to_vec(),
                pmem_layer_files: Vec::new(),
                pmem_layer_blobs: Vec::new(),
                writable_block_dev: None,
                docker_block_dev: None,
            },
            Some(merged_dir),
            fork_dir,
        ))
    } else {
        for ld in lower_dirs.iter().rev() {
            let _ = copy_dir_cow_recursive(ld, &merged_dir, true)?;
        }
        let _ = copy_dir_cow_recursive(&upper_dir, &merged_dir, false)?;
        Ok((
            MountedRootfs {
                sandbox_id: sandbox_id.clone(),
                merged_dir,
                upper_dir,
                work_dir,
                lower_dirs: lower_dirs.to_vec(),
                pmem_layer_files: Vec::new(),
                pmem_layer_blobs: Vec::new(),
                writable_block_dev: None,
                docker_block_dev: None,
            },
            None,
            fork_dir,
        ))
    }
}

/// Optional CRIU process checkpoint hook when `STRATABOX_ENABLE_CRIU=1` and `criu` is installed.
pub(super) fn try_criu_checkpoint(pid: u32, criu_dir: &Path) -> Option<PathBuf> {
    let enabled = std::env::var("STRATABOX_ENABLE_CRIU")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    if !enabled {
        return None;
    }
    let criu_bin = std::env::var("STRATABOX_CRIU_BIN")
        .map(PathBuf::from)
        .ok()
        .filter(|p| p.is_file())
        .or_else(|| {
            ["/usr/sbin/criu", "/usr/bin/criu", "/usr/local/sbin/criu"]
                .into_iter()
                .map(PathBuf::from)
                .find(|p| p.is_file())
        })?;

    if fs::create_dir_all(criu_dir).is_err() {
        return None;
    }
    let status = StdCommand::new(criu_bin)
        .args([
            "dump",
            "--tree",
            &pid.to_string(),
            "--images-dir",
            &criu_dir.to_string_lossy(),
            "--leave-running",
            "--shell-job",
        ])
        .status()
        .ok()?;
    if status.success() {
        Some(criu_dir.to_path_buf())
    } else {
        let _ = fs::remove_dir_all(criu_dir);
        None
    }
}
