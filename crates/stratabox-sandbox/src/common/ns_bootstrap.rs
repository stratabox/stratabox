//! Async-signal-safe post-`SYS_clone` bootstrap primitives shared by `container` and `fncall`.
//!
//! ### Safety Invariant
//! Every `unsafe fn` in this module is designed to execute inside a multi-threaded parent's freshly
//! cloned child process (`pid == 0`) before `execve` (or before entering the isolated PID-1 loop).
//! None of these functions perform heap allocations, acquire userspace locks, or call `tracing`.

use std::ffi::{CStr, CString};
use std::os::fd::{AsRawFd, OwnedFd};
use stratabox_proto::error::{ApiError, ApiResult};

/// Report a fatal child bootstrap failure `(stage, errno)` over `err_fd` and `_exit(127)`.
///
/// # Safety
/// Async-signal-safe raw `write` + `close` + `_exit`.
pub(crate) unsafe fn fail_child_raw(err_fd: libc::c_int, stage: u8, errno: i32) -> ! {
    let eb = errno.to_le_bytes();
    let pkt = [stage, eb[0], eb[1], eb[2], eb[3]];
    let _ = libc::write(err_fd, pkt.as_ptr().cast::<libc::c_void>(), pkt.len());
    let _ = libc::close(err_fd);
    libc::_exit(127);
}

/// Read up to a 5-byte `[stage, errno_le..]` bootstrap failure packet from `err_rd` inside
/// `spawn_blocking` (`None` on clean `FD_CLOEXEC` EOF when child succeeded).
pub(crate) async fn read_bootstrap_err_pipe(err_rd: OwnedFd) -> ApiResult<Option<(u8, i32)>> {
    let (total, err_buf) = tokio::task::spawn_blocking(move || {
        let mut buf = [0u8; 5];
        let mut total = 0usize;
        while total < buf.len() {
            let rc = unsafe {
                libc::read(
                    err_rd.as_raw_fd(),
                    buf[total..].as_mut_ptr().cast::<libc::c_void>(),
                    buf.len() - total,
                )
            };
            if rc < 0 {
                if unsafe { *libc::__errno_location() } == libc::EINTR {
                    continue;
                }
                break;
            }
            if rc == 0 {
                break;
            }
            total += rc as usize;
        }
        (total, buf)
    })
    .await
    .map_err(|e| ApiError::internal(format!("join error reading bootstrap error pipe: {e}")))?;

    if total == 0 {
        return Ok(None);
    }
    let stage = err_buf[0];
    let errno = if total >= 5 {
        i32::from_le_bytes([err_buf[1], err_buf[2], err_buf[3], err_buf[4]])
    } else {
        libc::EIO
    };
    Ok(Some((stage, errno)))
}

/// Checked `dup2(oldfd, newfd)` + explicit `FD_CLOEXEC` configuration, returning `0` on success
/// or positive `errno` on failure.
///
/// # Safety
/// Async-signal-safe raw `dup2` + `fcntl`.
pub(crate) unsafe fn dup2_checked_raw(
    oldfd: libc::c_int,
    newfd: libc::c_int,
    cloexec: bool,
) -> i32 {
    if libc::dup2(oldfd, newfd) < 0 {
        return *libc::__errno_location();
    }
    let flags = if cloexec { libc::FD_CLOEXEC } else { 0 };
    if libc::fcntl(newfd, libc::F_SETFD, flags) < 0 {
        return *libc::__errno_location();
    }
    0
}

#[repr(C)]
struct LinuxDirent64Header {
    d_ino: u64,
    d_off: i64,
    d_reclen: u16,
    d_type: u8,
}

/// Close all file descriptors `>= first_fd` with **zero heap allocations**.
///
/// Uses `SYS_close_range(first_fd, u32::MAX, 0)` as the primary fast path, and if `close_range`
/// fails (`ENOSYS` / restricted seccomp), falls back to iterating `/proc/self/fd` via raw
/// `SYS_getdents64` (or bounded `RLIMIT_NOFILE` sweep if `/proc` is unavailable) so non-`execve`
/// PID-1 processes never retain host file descriptors.
///
/// # Safety
/// Async-signal-safe; callers must ensure no Rust `OwnedFd`/`File` owns any descriptor `>= first_fd`.
pub(crate) unsafe fn close_fds_from_raw(first_fd: u32) {
    if libc::syscall(libc::SYS_close_range, first_fd, u32::MAX, 0u32) == 0 {
        return;
    }

    let dir_fd = libc::open(
        c"/proc/self/fd".as_ptr(),
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
    );
    if dir_fd >= 0 {
        let mut buf = [0u8; 2048];
        loop {
            let nread = libc::syscall(
                libc::SYS_getdents64,
                dir_fd,
                buf.as_mut_ptr().cast::<libc::c_void>(),
                buf.len(),
            );
            if nread <= 0 {
                break;
            }
            let mut pos = 0usize;
            let end = nread as usize;
            while pos + std::mem::size_of::<LinuxDirent64Header>() <= end {
                let hdr: LinuxDirent64Header =
                    std::ptr::read_unaligned(buf.as_ptr().add(pos).cast::<LinuxDirent64Header>());
                let reclen = hdr.d_reclen as usize;
                if reclen < std::mem::size_of::<LinuxDirent64Header>() || pos + reclen > end {
                    break;
                }
                let name_offset = std::mem::offset_of!(libc::dirent64, d_name);
                if name_offset < reclen {
                    let name_ptr = buf.as_ptr().add(pos + name_offset);
                    if let Some(fd_val) = parse_ascii_u32_nul(name_ptr, reclen - name_offset) {
                        if fd_val >= first_fd && fd_val != (dir_fd as u32) {
                            let _ = libc::close(fd_val as libc::c_int);
                        }
                    }
                }
                pos += reclen;
            }
        }
        let _ = libc::close(dir_fd);
        return;
    }

    let mut rlim: libc::rlimit = std::mem::zeroed();
    let max_fd = if libc::getrlimit(libc::RLIMIT_NOFILE, &mut rlim) == 0 && rlim.rlim_cur > 0 {
        (rlim.rlim_cur as u64).min(65_536) as u32
    } else {
        4096
    };
    let mut fd = first_fd;
    while fd < max_fd {
        let _ = libc::close(fd as libc::c_int);
        fd += 1;
    }
}

unsafe fn parse_ascii_u32_nul(ptr: *const u8, max_len: usize) -> Option<u32> {
    let mut acc: u32 = 0;
    let mut digits = 0usize;
    let mut i = 0usize;
    while i < max_len {
        let b = *ptr.add(i);
        if b == 0 {
            break;
        }
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
        digits += 1;
        i += 1;
    }
    (digits > 0).then_some(acc)
}

/// # Safety
/// `path` must be a valid NUL-terminated C string.
pub(crate) unsafe fn ensure_dir_raw(path: *const libc::c_char, mode: libc::mode_t) {
    let _ = libc::mkdir(path, mode);
}

/// Ensure parent directory (for 2-level paths like `/dev/nvidia-caps/nvidia-cap1`) and `path` exist.
///
/// # Safety
/// `path` must be a valid NUL-terminated C string.
pub(crate) unsafe fn mkdir_two_level_raw(path: *const libc::c_char, mode: libc::mode_t) {
    let bytes = CStr::from_ptr(path).to_bytes();
    if let Some(slash) = bytes.iter().rposition(|&b| b == b'/') {
        if slash > 0 && slash < 240 {
            let mut parent_buf = [0u8; 256];
            parent_buf[..slash].copy_from_slice(&bytes[..slash]);
            parent_buf[slash] = 0;
            let _ = libc::mkdir(parent_buf.as_ptr().cast::<libc::c_char>(), 0o755);
        }
    }
    let _ = libc::mkdir(path, mode);
}

/// Create an empty regular file (creating its immediate parent directory if missing), returning
/// `0` on success or positive `errno` on failure.
///
/// # Safety
/// `path` must be a valid NUL-terminated C string.
pub(crate) unsafe fn touch_file_raw(path: *const libc::c_char, mode: libc::mode_t) -> i32 {
    let bytes = CStr::from_ptr(path).to_bytes();
    if let Some(slash) = bytes.iter().rposition(|&b| b == b'/') {
        if slash > 0 && slash < 240 {
            let mut parent_buf = [0u8; 256];
            parent_buf[..slash].copy_from_slice(&bytes[..slash]);
            parent_buf[slash] = 0;
            let _ = libc::mkdir(parent_buf.as_ptr().cast::<libc::c_char>(), 0o755);
        }
    }
    let fd = libc::open(path, libc::O_CREAT | libc::O_WRONLY | libc::O_CLOEXEC, mode);
    if fd < 0 {
        return *libc::__errno_location();
    }
    let _ = libc::close(fd);
    0
}

/// Populate `<root>/dev` (`tmpfs` without `nodev`, bind-mounted character devices, isolated
/// `devpts`, standard `/dev/{ptmx,fd,stdin,stdout,stderr}` symlinks, and `/dev/shm` `tmpfs`).
///
/// When `strict_char_binds` is `true` (`container`), any failed `/dev/{null,...}` bind returns
/// non-zero `errno`; when `false` (`fncall` with optional GPU char nodes), optional missing/unmountable
/// char nodes are skipped gracefully while core `tmpfs` mounts remain checked.
///
/// # Safety
/// Must be called inside an isolated `CLONE_NEWNS` mount namespace after `MS_REC | MS_PRIVATE`.
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe fn setup_sandbox_dev_raw(
    dev_dir: &CString,
    dev_tmpfs_opts: &CStr,
    dev_pts_dir: &CString,
    dev_pts_opts: &CStr,
    dev_shm_dir: &CString,
    dev_shm_opts: &CStr,
    dev_char_binds: &[(CString, CString)],
    dev_symlinks: &[(CString, CString)],
    strict_char_binds: bool,
) -> i32 {
    ensure_dir_raw(dev_dir.as_ptr(), 0o755);
    if libc::mount(
        c"tmpfs".as_ptr(),
        dev_dir.as_ptr(),
        c"tmpfs".as_ptr(),
        libc::MS_NOSUID | libc::MS_NOEXEC,
        dev_tmpfs_opts.as_ptr().cast::<libc::c_void>(),
    ) != 0
    {
        return *libc::__errno_location();
    }

    for (host_dev, sandbox_dev) in dev_char_binds {
        let touch_err = touch_file_raw(sandbox_dev.as_ptr(), 0o666);
        if touch_err != 0 {
            if strict_char_binds {
                return touch_err;
            }
            continue;
        }
        if libc::mount(
            host_dev.as_ptr(),
            sandbox_dev.as_ptr(),
            std::ptr::null(),
            libc::MS_BIND,
            std::ptr::null(),
        ) != 0
            && strict_char_binds
        {
            return *libc::__errno_location();
        }
    }

    ensure_dir_raw(dev_pts_dir.as_ptr(), 0o755);
    if libc::mount(
        c"devpts".as_ptr(),
        dev_pts_dir.as_ptr(),
        c"devpts".as_ptr(),
        libc::MS_NOSUID | libc::MS_NOEXEC,
        dev_pts_opts.as_ptr().cast::<libc::c_void>(),
    ) != 0
        && strict_char_binds
    {
        return *libc::__errno_location();
    }

    for (target, linkpath) in dev_symlinks {
        let _ = libc::unlink(linkpath.as_ptr());
        let _ = libc::symlink(target.as_ptr(), linkpath.as_ptr());
    }

    ensure_dir_raw(dev_shm_dir.as_ptr(), 0o1777);
    if libc::mount(
        c"tmpfs".as_ptr(),
        dev_shm_dir.as_ptr(),
        c"tmpfs".as_ptr(),
        libc::MS_NOSUID | libc::MS_NODEV,
        dev_shm_opts.as_ptr().cast::<libc::c_void>(),
    ) != 0
        && strict_char_binds
    {
        return *libc::__errno_location();
    }

    0
}

/// Mask hazardous `/proc/*`, `/sys/*`, and fallback `/etc/*` paths (`/.stratabox/empty` read-only
/// bind for files, read-only 4 KiB `tmpfs` for directories).
///
/// # Safety
/// Must be called post-`pivot_root` inside an isolated `CLONE_NEWNS` mount namespace after
/// mounting `/proc`, `/sys`, and `/.stratabox/empty`.
pub(crate) unsafe fn mask_proc_sys_paths_raw(masked_paths: &[CString]) {
    for p in masked_paths {
        let mut st: libc::stat = std::mem::zeroed();
        if libc::stat(p.as_ptr(), &mut st) == 0 {
            if (st.st_mode & libc::S_IFMT) == libc::S_IFDIR {
                let _ = libc::mount(
                    c"tmpfs".as_ptr(),
                    p.as_ptr(),
                    c"tmpfs".as_ptr(),
                    libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NOEXEC | libc::MS_NODEV,
                    c"size=4k,mode=0555".as_ptr().cast::<libc::c_void>(),
                );
            } else if libc::mount(
                c"/.stratabox/empty".as_ptr(),
                p.as_ptr(),
                std::ptr::null(),
                libc::MS_BIND,
                std::ptr::null(),
            ) == 0
            {
                let _ = libc::mount(
                    std::ptr::null(),
                    p.as_ptr(),
                    std::ptr::null(),
                    libc::MS_BIND
                        | libc::MS_REMOUNT
                        | libc::MS_RDONLY
                        | libc::MS_NOSUID
                        | libc::MS_NOEXEC
                        | libc::MS_NODEV,
                    std::ptr::null(),
                );
            }
        }
    }
}
