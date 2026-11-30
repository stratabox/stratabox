//! Linux `SYS_openat2` (`RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS`) syscall wrapper and
//! `O_NOFOLLOW` descriptor-relative `*at` helpers.

use super::map_frozen_io_err;
use std::ffi::{CStr, CString, OsStr, OsString};
use std::io::{self, ErrorKind};
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Component, Path, PathBuf};
use stratabox_proto::ApiResult;

const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
pub(super) const RESOLVE_NO_SYMLINKS: u64 = 0x04;
/// From `<linux/openat2.h>`: `#define RESOLVE_IN_ROOT 0x10` (`RESOLVE_BENEATH` is `0x08`).
const RESOLVE_IN_ROOT: u64 = 0x10;

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

pub(super) fn os_to_cstring(s: &OsStr) -> io::Result<CString> {
    CString::new(s.as_bytes()).map_err(|_| {
        io::Error::new(
            ErrorKind::InvalidInput,
            "path component contains interior NUL byte",
        )
    })
}

pub(super) fn path_to_cstring(p: &Path) -> io::Result<CString> {
    if p.as_os_str().is_empty() {
        Ok(CString::new(".").unwrap())
    } else {
        os_to_cstring(p.as_os_str())
    }
}

pub(super) fn open_root_dirfd(merged_dir: &Path) -> io::Result<OwnedFd> {
    let c_root = path_to_cstring(merged_dir)?;
    // SAFETY: `c_root` is a valid NUL-terminated path; `O_CLOEXEC | O_DIRECTORY` opens a directory fd.
    let raw = unsafe {
        libc::open(
            c_root.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a newly opened valid file descriptor owned solely by this caller.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

pub(super) fn dup_fd_cloexec(fd: BorrowedFd<'_>) -> io::Result<OwnedFd> {
    // SAFETY: `F_DUPFD_CLOEXEC` duplicates a valid borrowed fd with `FD_CLOEXEC` atomically set.
    let duped = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if duped < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `duped` is a freshly created valid file descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(duped) })
}

/// Invoke Linux 5.6+ `SYS_openat2` (`437`) with `RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS`.
pub(super) fn sys_openat2_in_root(
    root_fd: BorrowedFd<'_>,
    rel_cpath: &CStr,
    flags: u64,
    create_mode: u64,
    extra_resolve: u64,
) -> io::Result<OwnedFd> {
    let has_creat = (flags & (libc::O_CREAT as u64)) != 0;
    let how = OpenHow {
        flags: flags | (libc::O_CLOEXEC as u64),
        mode: if has_creat { create_mode & 0o7777 } else { 0 },
        resolve: RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS | extra_resolve,
    };
    // Retry transient `EAGAIN` returned by Linux VFS when concurrent host mount-table updates
    // invalidate an `LOOKUP_IN_ROOT` RCU/seqlock path walk (`openat2(2)`).
    for _ in 0..8 {
        // SAFETY: `root_fd` is a valid open directory fd, `rel_cpath` is a valid C string, and `how`
        // is a properly aligned `#[repr(C)]` `open_how` struct of exact kernel ABI size (24 bytes).
        let rc = unsafe {
            libc::syscall(
                libc::SYS_openat2,
                root_fd.as_raw_fd(),
                rel_cpath.as_ptr(),
                &how as *const OpenHow,
                std::mem::size_of::<OpenHow>(),
            )
        };
        if rc >= 0 {
            // SAFETY: `rc` is a non-negative file descriptor freshly returned by `SYS_openat2`.
            return Ok(unsafe { OwnedFd::from_raw_fd(rc as i32) });
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EAGAIN) {
            return Err(err);
        }
    }
    Err(io::Error::from_raw_os_error(libc::EAGAIN))
}

pub(super) fn fstat_empty_path(fd: BorrowedFd<'_>) -> io::Result<libc::stat> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `AT_EMPTY_PATH` queries metadata of `fd` itself (including `O_PATH` symlink fds).
    let rc = unsafe {
        libc::fstatat(
            fd.as_raw_fd(),
            c"".as_ptr(),
            &mut st as *mut libc::stat,
            libc::AT_EMPTY_PATH,
        )
    };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(st)
    }
}

pub(super) fn fstatat_nofollow(dirfd: BorrowedFd<'_>, name: &CStr) -> io::Result<libc::stat> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `dirfd` is a valid directory fd and `name` is a valid C string.
    let rc = unsafe {
        libc::fstatat(
            dirfd.as_raw_fd(),
            name.as_ptr(),
            &mut st as *mut libc::stat,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(st)
    }
}

pub(super) fn openat_dir_nofollow(dirfd: BorrowedFd<'_>, name: &CStr) -> io::Result<OwnedFd> {
    // SAFETY: `O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC` opens a child directory without following symlinks.
    let rc = unsafe {
        libc::openat(
            dirfd.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `rc` is a newly opened directory fd.
    Ok(unsafe { OwnedFd::from_raw_fd(rc) })
}

pub(super) fn openat_file_nofollow(dirfd: BorrowedFd<'_>, name: &CStr) -> io::Result<OwnedFd> {
    // SAFETY: `O_NOFOLLOW | O_CLOEXEC` opens a regular file without following symlinks.
    let rc = unsafe {
        libc::openat(
            dirfd.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `rc` is a newly opened file fd.
    Ok(unsafe { OwnedFd::from_raw_fd(rc) })
}

pub(super) fn readlink_at(dirfd: BorrowedFd<'_>, name: &CStr) -> io::Result<OsString> {
    let mut cap = 256usize;
    loop {
        let mut buf = vec![0u8; cap];
        // SAFETY: `buf` has `cap` writable bytes; `readlinkat` writes at most `cap` bytes without NUL.
        let n = unsafe {
            libc::readlinkat(
                dirfd.as_raw_fd(),
                name.as_ptr(),
                buf.as_mut_ptr().cast(),
                buf.len(),
            )
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let n_usize = n as usize;
        if n_usize < cap || cap >= 65_536 {
            buf.truncate(n_usize);
            return Ok(OsString::from_vec(buf));
        }
        cap *= 2;
    }
}

struct DirStreamGuard(*mut libc::DIR);

impl Drop for DirStreamGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was returned by `fdopendir` and has not been closed yet.
            unsafe {
                libc::closedir(self.0);
            }
        }
    }
}

pub(super) fn readdir_entries(dirfd: BorrowedFd<'_>) -> io::Result<Vec<OsString>> {
    let dup = dup_fd_cloexec(dirfd)?;
    let raw_dup = dup.as_raw_fd();
    // SAFETY: `fdopendir` takes ownership of `raw_dup` on success; on failure `dup` closes it.
    let dirp = unsafe { libc::fdopendir(raw_dup) };
    if dirp.is_null() {
        return Err(io::Error::last_os_error());
    }
    std::mem::forget(dup);
    let _guard = DirStreamGuard(dirp);

    // Rewind in case the underlying description position was non-zero.
    unsafe {
        libc::rewinddir(dirp);
    }

    let mut out = Vec::new();
    loop {
        unsafe {
            *libc::__errno_location() = 0;
        }
        // SAFETY: `dirp` is exclusively owned by this stack frame via `DirStreamGuard`.
        let ent = unsafe { libc::readdir(dirp) };
        if ent.is_null() {
            let errno = unsafe { *libc::__errno_location() };
            if errno != 0 {
                return Err(io::Error::from_raw_os_error(errno));
            }
            break;
        }
        // SAFETY: `d_name` in `dirent` is NUL-terminated by the kernel.
        let cname = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) };
        let bytes = cname.to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        out.push(OsStr::from_bytes(bytes).to_os_string());
    }
    Ok(out)
}

pub(super) fn stat_modified_ms(st: &libc::stat) -> u64 {
    if st.st_mtime < 0 {
        return 0;
    }
    let secs_ms = (st.st_mtime as u64).saturating_mul(1_000);
    let nsec_ms = if st.st_mtime_nsec > 0 {
        (st.st_mtime_nsec as u64) / 1_000_000
    } else {
        0
    };
    secs_ms.saturating_add(nsec_ms)
}

pub(super) fn is_stat_dir(st: &libc::stat) -> bool {
    (st.st_mode & libc::S_IFMT) == libc::S_IFDIR
}

pub(super) fn is_stat_reg(st: &libc::stat) -> bool {
    (st.st_mode & libc::S_IFMT) == libc::S_IFREG
}

pub(super) fn is_stat_lnk(st: &libc::stat) -> bool {
    (st.st_mode & libc::S_IFMT) == libc::S_IFLNK
}

/// Ensure all ancestor directories of `rel_path` exist inside `root_fd` (`RESOLVE_IN_ROOT`),
/// creating missing segments with `mkdirat` when `create_dirs == true`.
pub(super) fn ensure_parent_dir_in_root(
    root_fd: BorrowedFd<'_>,
    rel_path: &str,
    create_dirs: bool,
) -> io::Result<OwnedFd> {
    let comps: Vec<Component<'_>> = Path::new(rel_path).components().collect();
    if comps.is_empty() {
        return dup_fd_cloexec(root_fd);
    }
    let parent_comps = &comps[..comps.len().saturating_sub(1)];
    let mut prefix = PathBuf::new();
    let mut cur_fd = dup_fd_cloexec(root_fd)?;

    for comp in parent_comps {
        match comp {
            Component::RootDir => {
                prefix.clear();
                cur_fd = dup_fd_cloexec(root_fd)?;
            }
            Component::CurDir => {}
            Component::ParentDir => {
                prefix.push("..");
                let c_prefix = path_to_cstring(&prefix)?;
                cur_fd = sys_openat2_in_root(
                    root_fd,
                    &c_prefix,
                    (libc::O_RDONLY | libc::O_DIRECTORY) as u64,
                    0,
                    0,
                )?;
            }
            Component::Normal(seg) => {
                prefix.push(seg);
                let c_prefix = path_to_cstring(&prefix)?;
                match sys_openat2_in_root(
                    root_fd,
                    &c_prefix,
                    (libc::O_RDONLY | libc::O_DIRECTORY) as u64,
                    0,
                    0,
                ) {
                    Ok(next_fd) => {
                        cur_fd = next_fd;
                    }
                    Err(e) if e.raw_os_error() == Some(libc::ENOENT) && create_dirs => {
                        let c_seg = os_to_cstring(seg)?;
                        // SAFETY: `cur_fd` is an open directory fd confined within `root_fd`, and
                        // `c_seg` is a single normal path segment without `/` or `..`.
                        let rc =
                            unsafe { libc::mkdirat(cur_fd.as_raw_fd(), c_seg.as_ptr(), 0o755) };
                        if rc < 0 {
                            let mk_err = io::Error::last_os_error();
                            if mk_err.raw_os_error() != Some(libc::EEXIST) {
                                return Err(mk_err);
                            }
                        }
                        cur_fd = sys_openat2_in_root(
                            root_fd,
                            &c_prefix,
                            (libc::O_RDONLY | libc::O_DIRECTORY) as u64,
                            0,
                            0,
                        )?;
                    }
                    Err(e) => return Err(e),
                }
            }
            Component::Prefix(_) => {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    "unsupported path prefix",
                ));
            }
        }
    }

    Ok(cur_fd)
}

pub(super) fn apply_fchmod_if_requested(
    fd: BorrowedFd<'_>,
    path: &str,
    mode: Option<u32>,
) -> ApiResult<()> {
    if let Some(m) = mode {
        // SAFETY: `fchmod` operates directly on the confined open file descriptor `fd`.
        let rc = unsafe { libc::fchmod(fd.as_raw_fd(), (m & 0o7777) as libc::mode_t) };
        if rc < 0 {
            return Err(map_frozen_io_err("chmod", path, io::Error::last_os_error()));
        }
    }
    Ok(())
}
