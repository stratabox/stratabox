//! Linux `/dev/loop-control` ioctl attachment, detachment, stale loop GC, and `mkfs.ext4` helper.

use crate::fs_util::path_to_cstring;
use parking_lot::Mutex;
use std::fs::{self, OpenOptions};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::process::Command;
use stratabox_proto::error::{ApiError, ApiResult};

// `<linux/loop.h>` ioctl constants and structures
const LOOP_CLR_FD: libc::c_ulong = 0x4C01;
const LOOP_GET_STATUS64: libc::c_ulong = 0x4C05;
const LOOP_CONFIGURE: libc::c_ulong = 0x4C0A;
const LOOP_CTL_GET_FREE: libc::c_ulong = 0x4C82;
const LO_FLAGS_READ_ONLY: u32 = 1;
const LO_FLAGS_AUTOCLEAR: u32 = 4;

static LOOP_ALLOC_MUTEX: Mutex<()> = Mutex::new(());

#[repr(C)]
#[derive(Clone, Copy)]
struct LoopInfo64 {
    lo_device: u64,
    lo_inode: u64,
    lo_rdevice: u64,
    lo_offset: u64,
    lo_sizelimit: u64,
    lo_number: u32,
    lo_encrypt_type: u32,
    lo_encrypt_key_size: u32,
    lo_flags: u32,
    lo_file_name: [u8; 64],
    lo_crypt_name: [u8; 64],
    lo_encrypt_key: [u8; 32],
    lo_init: [u64; 2],
}

impl Default for LoopInfo64 {
    fn default() -> Self {
        // SAFETY: `LoopInfo64` is a plain `#[repr(C)]` POD struct of integer and byte arrays.
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct LoopConfig {
    fd: u32,
    block_size: u32,
    info: LoopInfo64,
    reserved: [u64; 8],
}

const _: () = {
    assert!(std::mem::size_of::<LoopInfo64>() == 232);
    assert!(std::mem::size_of::<LoopConfig>() == 304);
};

/// Format an `ext4` image file (optionally populated from `source_dir` via `mkfs.ext4 -d`)
/// with `lazy_itable_init=0,lazy_journal_init=0` so `[ext4lazyinit]` does not dirty cold chunks.
pub fn format_ext4_image(path: &Path, size_mb: u64, source_dir: Option<&Path>) -> ApiResult<u64> {
    if let Some(src) = source_dir {
        if !src.exists() {
            return Err(ApiError::not_found(format!(
                "ext4 source_dir does not exist: {}",
                src.display()
            )));
        }
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| ApiError::internal(format!("mkdir {}: {e}", parent.display())))?;
    }

    let size_bytes = size_mb.max(32).saturating_mul(1024 * 1024);
    let file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(path)
        .map_err(|e| ApiError::internal(format!("create ext4 image {}: {e}", path.display())))?;
    file.set_len(size_bytes)
        .map_err(|e| ApiError::internal(format!("ftruncate {}: {e}", path.display())))?;
    drop(file);

    let mkfs_bin = ["/sbin/mkfs.ext4", "/usr/sbin/mkfs.ext4"]
        .into_iter()
        .find(|p| Path::new(p).exists())
        .ok_or_else(|| ApiError::internal("mkfs.ext4 binary not found on host"))?;

    let mut cmd = Command::new(mkfs_bin);
    cmd.args([
        "-q",
        "-F",
        "-b",
        "4096",
        "-E",
        "lazy_itable_init=0,lazy_journal_init=0,nodiscard",
    ]);
    if let Some(src) = source_dir {
        cmd.arg("-d").arg(src);
    }
    cmd.arg(path);

    let out = cmd
        .output()
        .map_err(|e| ApiError::internal(format!("invoke {mkfs_bin}: {e}")))?;
    if !out.status.success() {
        return Err(ApiError::internal(format!(
            "mkfs.ext4 failed on {}: {}",
            path.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(size_bytes)
}

/// Attach `backing_file` to a free kernel `/dev/loopN` device via `LOOP_CTL_GET_FREE` + `LOOP_CONFIGURE`.
pub fn attach_loop_device(backing_file: &Path, read_only: bool) -> ApiResult<PathBuf> {
    let (dev_path, _fd) = attach_loop_device_with_opts(backing_file, read_only, false)?;
    Ok(dev_path)
}

pub(crate) fn attach_loop_device_with_opts(
    backing_file: &Path,
    read_only: bool,
    autoclear: bool,
) -> ApiResult<(PathBuf, OwnedFd)> {
    let _guard = LOOP_ALLOC_MUTEX.lock();

    let c_backing = path_to_cstring(backing_file)?;
    let open_flags = if read_only {
        libc::O_RDONLY | libc::O_CLOEXEC
    } else {
        libc::O_RDWR | libc::O_CLOEXEC
    };
    // SAFETY: `c_backing` is NUL-terminated; returned fd is checked `< 0` before wrapping in `OwnedFd`.
    let raw_backing_fd = unsafe { libc::open(c_backing.as_ptr(), open_flags) };
    if raw_backing_fd < 0 {
        let err = std::io::Error::last_os_error();
        return Err(ApiError::internal(format!(
            "open backing file {} for loop failed: {err}",
            backing_file.display()
        )));
    }
    // SAFETY: `raw_backing_fd` is a valid open file descriptor owned exclusively here.
    let backing_fd = unsafe { OwnedFd::from_raw_fd(raw_backing_fd) };

    // SAFETY: static C literal path; returned fd is checked `< 0` before wrapping in `OwnedFd`.
    let raw_ctl_fd = unsafe {
        libc::open(
            c"/dev/loop-control".as_ptr(),
            libc::O_RDWR | libc::O_CLOEXEC,
        )
    };
    if raw_ctl_fd < 0 {
        let err = std::io::Error::last_os_error();
        return Err(ApiError::internal(format!(
            "open(/dev/loop-control) failed: {err}"
        )));
    }
    // SAFETY: `raw_ctl_fd` is a valid open file descriptor.
    let ctl_fd = unsafe { OwnedFd::from_raw_fd(raw_ctl_fd) };

    for _attempt in 0..16 {
        // SAFETY: `LOOP_CTL_GET_FREE` takes no pointer arguments on `/dev/loop-control`.
        let loop_nr = unsafe { libc::ioctl(ctl_fd.as_raw_fd(), LOOP_CTL_GET_FREE) };
        if loop_nr < 0 {
            let err = std::io::Error::last_os_error();
            return Err(ApiError::internal(format!(
                "ioctl(LOOP_CTL_GET_FREE) failed: {err}"
            )));
        }

        let dev_path = PathBuf::from(format!("/dev/loop{loop_nr}"));
        let c_dev = path_to_cstring(&dev_path)?;
        if !dev_path.exists() {
            // SAFETY: `c_dev` is NUL-terminated; creating standard major-7 loop block node if missing in `/dev`.
            unsafe {
                let _ = libc::mknod(
                    c_dev.as_ptr(),
                    libc::S_IFBLK | 0o660,
                    libc::makedev(7, loop_nr as u32),
                );
            }
        }

        // SAFETY: `c_dev` is NUL-terminated; `raw_loop_fd` is checked before `OwnedFd::from_raw_fd`.
        let raw_loop_fd = unsafe { libc::open(c_dev.as_ptr(), open_flags) };
        if raw_loop_fd < 0 {
            continue;
        }
        let loop_fd = unsafe { OwnedFd::from_raw_fd(raw_loop_fd) };

        let mut info = LoopInfo64::default();
        if read_only {
            info.lo_flags |= LO_FLAGS_READ_ONLY;
        }
        if autoclear {
            info.lo_flags |= LO_FLAGS_AUTOCLEAR;
        }
        let name_bytes = backing_file.as_os_str().as_encoded_bytes();
        let copy_n = name_bytes.len().min(63);
        info.lo_file_name[..copy_n].copy_from_slice(&name_bytes[..copy_n]);

        let cfg = LoopConfig {
            fd: backing_fd.as_raw_fd() as u32,
            block_size: 4096,
            info,
            reserved: [0; 8],
        };

        // SAFETY: `cfg` matches `<linux/loop.h>` `struct loop_config` layout and outlives the ioctl call.
        let rc = unsafe { libc::ioctl(loop_fd.as_raw_fd(), LOOP_CONFIGURE, &cfg) };
        if rc == 0 {
            return Ok((dev_path, loop_fd));
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EBUSY) {
            continue;
        }
        return Err(ApiError::internal(format!(
            "ioctl(LOOP_CONFIGURE) failed on {}: {err}",
            dev_path.display()
        )));
    }

    Err(ApiError::internal(
        "exhausted retries allocating free /dev/loopN device",
    ))
}

pub(super) fn sync_loop_device(loop_path: &Path) -> ApiResult<()> {
    let Ok(c_dev) = path_to_cstring(loop_path) else {
        return Ok(());
    };
    // SAFETY: `c_dev` is NUL-terminated; fd validity checked before `OwnedFd::from_raw_fd` and `fsync`.
    let raw_fd = unsafe { libc::open(c_dev.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if raw_fd < 0 {
        return Ok(());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    unsafe {
        let _ = libc::fsync(fd.as_raw_fd());
    }
    Ok(())
}

/// Detach a `/dev/loopN` device cleanly via `LOOP_CLR_FD`.
pub fn detach_loop_device(loop_path: &Path) -> ApiResult<()> {
    if !loop_path.exists() {
        return Ok(());
    }
    let c_dev = path_to_cstring(loop_path)?;
    // SAFETY: `c_dev` is NUL-terminated; fd is checked `< 0` before wrapping in `OwnedFd`.
    let raw_fd = unsafe { libc::open(c_dev.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if raw_fd < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOENT) || err.raw_os_error() == Some(libc::ENXIO) {
            return Ok(());
        }
        return Err(ApiError::internal(format!(
            "open {} for LOOP_CLR_FD failed: {err}",
            loop_path.display()
        )));
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    // SAFETY: `LOOP_CLR_FD` detaches the backing file from `fd`.
    let rc = unsafe { libc::ioctl(fd.as_raw_fd(), LOOP_CLR_FD, 0) };
    drop(fd);
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::ENXIO) {
            return Err(ApiError::internal(format!(
                "ioctl(LOOP_CLR_FD) on {} failed: {err}",
                loop_path.display()
            )));
        }
    }

    // If `systemd-udevd` was probing `/dev/loopN` during `LOOP_CLR_FD`, Linux arms
    // `LO_FLAGS_AUTOCLEAR` and finishes detaching once `udevd` closes its probe FD.
    if let Some(loop_name) = loop_path.file_name().and_then(|n| n.to_str()) {
        let backing_sysfs = PathBuf::from(format!("/sys/block/{loop_name}/loop/backing_file"));
        for attempt in 0..100u64 {
            if !backing_sysfs.exists() {
                break;
            }
            let wait_ms = (attempt + 1).min(5);
            std::thread::sleep(std::time::Duration::from_millis(wait_ms));
        }
    }
    Ok(())
}

/// Detach stale `/dev/loop*` devices whose backing file falls under any directory in `prefixes`
/// (inspecting `/sys/block/loop*/loop/backing_file` with `LOOP_GET_STATUS64` fallback).
pub fn gc_stale_loop_devices(prefixes: &[PathBuf]) -> usize {
    if prefixes.is_empty() {
        return 0;
    }
    let Ok(rd) = fs::read_dir("/sys/block") else {
        return 0;
    };

    let mut detached = 0usize;
    for ent in rd.flatten() {
        let name = ent.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.starts_with("loop") {
            continue;
        }

        let dev_path = PathBuf::from(format!("/dev/{name_str}"));
        let sys_backing = ent.path().join("loop/backing_file");

        let mut matches_prefix = false;
        if let Ok(raw_backing) = fs::read_to_string(&sys_backing) {
            let trimmed = raw_backing.trim_end_matches('\n').trim_end_matches('\r');
            let cleaned = trimmed.strip_suffix(" (deleted)").unwrap_or(trimmed);
            let backing_path = Path::new(cleaned);
            if prefixes.iter().any(|p| backing_path.starts_with(p)) {
                matches_prefix = true;
            }
        } else if let Some(lo_name) = query_loop_status_file_name(&dev_path) {
            // `lo_file_name` in `LoopInfo64` is capped at 63 bytes; match exact `starts_with`
            // or truncated 63-byte prefix when `p` itself is >= 63 bytes.
            let lo_path = Path::new(&lo_name);
            if prefixes.iter().any(|p| {
                lo_path.starts_with(p) || {
                    let p_str = p.to_string_lossy();
                    p_str.len() >= 63 && lo_name.len() == 63 && p_str.starts_with(&lo_name)
                }
            }) {
                matches_prefix = true;
            }
        }

        if matches_prefix && detach_loop_device(&dev_path).is_ok() {
            detached += 1;
        }
    }
    detached
}

fn query_loop_status_file_name(dev_path: &Path) -> Option<String> {
    let c_dev = path_to_cstring(dev_path).ok()?;
    // SAFETY: `c_dev` is NUL-terminated; `info` is a valid `#[repr(C)]` `LoopInfo64` buffer.
    let raw_fd = unsafe { libc::open(c_dev.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if raw_fd < 0 {
        return None;
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let mut info = LoopInfo64::default();
    let rc = unsafe { libc::ioctl(fd.as_raw_fd(), LOOP_GET_STATUS64, &mut info) };
    if rc != 0 {
        return None;
    }
    let nul_pos = info
        .lo_file_name
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(info.lo_file_name.len());
    if nul_pos == 0 {
        return None;
    }
    Some(String::from_utf8_lossy(&info.lo_file_name[..nul_pos]).into_owned())
}
