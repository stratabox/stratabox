//! Landlock LSM ABI v8 (`<linux/landlock.h>`) ruleset detection and async-signal-safe
//! post-`pivot_root` enforcement.

use std::ffi::CString;
use std::io;

const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;

pub const LANDLOCK_ACCESS_FS_EXECUTE: u64 = 1 << 0;
pub const LANDLOCK_ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
pub const LANDLOCK_ACCESS_FS_READ_FILE: u64 = 1 << 2;
pub const LANDLOCK_ACCESS_FS_READ_DIR: u64 = 1 << 3;
pub const LANDLOCK_ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
pub const LANDLOCK_ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
pub const LANDLOCK_ACCESS_FS_MAKE_CHAR: u64 = 1 << 6;
pub const LANDLOCK_ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
pub const LANDLOCK_ACCESS_FS_MAKE_REG: u64 = 1 << 8;
pub const LANDLOCK_ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
pub const LANDLOCK_ACCESS_FS_MAKE_FIFO: u64 = 1 << 10;
pub const LANDLOCK_ACCESS_FS_MAKE_BLOCK: u64 = 1 << 11;
pub const LANDLOCK_ACCESS_FS_MAKE_SYM: u64 = 1 << 12;
pub const LANDLOCK_ACCESS_FS_REFER: u64 = 1 << 13;
pub const LANDLOCK_ACCESS_FS_TRUNCATE: u64 = 1 << 14;
pub const LANDLOCK_ACCESS_FS_IOCTL_DEV: u64 = 1 << 15;

pub const LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1 << 0;
pub const LANDLOCK_SCOPE_SIGNAL: u64 = 1 << 1;

/// All 16 filesystem access bits defined through Landlock ABI v5..v8.
pub const LANDLOCK_ALL_FS_V8: u64 = (1u64 << 16) - 1;

/// Access rights valid on non-directory regular/device files (`man 7 landlock`).
pub const LANDLOCK_FILE_ONLY_RIGHTS: u64 = LANDLOCK_ACCESS_FS_EXECUTE
    | LANDLOCK_ACCESS_FS_WRITE_FILE
    | LANDLOCK_ACCESS_FS_READ_FILE
    | LANDLOCK_ACCESS_FS_TRUNCATE
    | LANDLOCK_ACCESS_FS_IOCTL_DEV;

/// Read-only + executable system hierarchy rights (for `/usr`, `/bin`, `/lib`, `/.stratabox`, etc.).
pub const LANDLOCK_RO_EXEC_DIR_RIGHTS: u64 =
    LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;

/// Read-only data hierarchy rights (for `/sys`, etc.).
pub const LANDLOCK_RO_DATA_DIR_RIGHTS: u64 =
    LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;

/// Safe writable sandbox workspace rights (all file/dir mutations EXCEPT `MAKE_CHAR`,
/// `MAKE_BLOCK`, and `IOCTL_DEV` so even `uid=0` can never create raw devices).
pub const LANDLOCK_RW_WORKSPACE_RIGHTS: u64 = LANDLOCK_ACCESS_FS_EXECUTE
    | LANDLOCK_ACCESS_FS_WRITE_FILE
    | LANDLOCK_ACCESS_FS_READ_FILE
    | LANDLOCK_ACCESS_FS_READ_DIR
    | LANDLOCK_ACCESS_FS_REMOVE_DIR
    | LANDLOCK_ACCESS_FS_REMOVE_FILE
    | LANDLOCK_ACCESS_FS_MAKE_DIR
    | LANDLOCK_ACCESS_FS_MAKE_REG
    | LANDLOCK_ACCESS_FS_MAKE_SOCK
    | LANDLOCK_ACCESS_FS_MAKE_FIFO
    | LANDLOCK_ACCESS_FS_MAKE_SYM
    | LANDLOCK_ACCESS_FS_REFER
    | LANDLOCK_ACCESS_FS_TRUNCATE;

/// `/dev` rights inside sandbox (permits terminal/null/urandom I/O + `IOCTL_DEV`, while
/// denying `EXECUTE`; `CAP_MKNOD` stripping + AppArmor `deny capability mknod` block raw
/// char/block `mknod` in `vfs_mknod` with `EPERM`).
pub const LANDLOCK_DEV_DIR_RIGHTS: u64 = LANDLOCK_ACCESS_FS_WRITE_FILE
    | LANDLOCK_ACCESS_FS_READ_FILE
    | LANDLOCK_ACCESS_FS_READ_DIR
    | LANDLOCK_ACCESS_FS_REMOVE_FILE
    | LANDLOCK_ACCESS_FS_MAKE_CHAR
    | LANDLOCK_ACCESS_FS_MAKE_BLOCK
    | LANDLOCK_ACCESS_FS_MAKE_SOCK
    | LANDLOCK_ACCESS_FS_MAKE_FIFO
    | LANDLOCK_ACCESS_FS_MAKE_SYM
    | LANDLOCK_ACCESS_FS_TRUNCATE
    | LANDLOCK_ACCESS_FS_IOCTL_DEV;

/// `/proc` rights inside sandbox.
pub const LANDLOCK_PROC_DIR_RIGHTS: u64 = LANDLOCK_ACCESS_FS_READ_FILE
    | LANDLOCK_ACCESS_FS_READ_DIR
    | LANDLOCK_ACCESS_FS_WRITE_FILE
    | LANDLOCK_ACCESS_FS_TRUNCATE;

#[repr(C)]
struct LandlockRulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
    scoped: u64,
}

#[repr(C, packed)]
struct LandlockPathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

/// Pre-allocated Landlock `PATH_BENEATH` rule installed post-`pivot_root` with zero heap allocs.
#[derive(Debug, Clone)]
pub struct LandlockPathRule {
    pub path: CString,
    pub allowed_access: u64,
}

impl LandlockPathRule {
    pub fn new(path: &str, allowed_access: u64) -> Self {
        Self {
            path: CString::new(path).expect("static/validated path without NUL"),
            allowed_access,
        }
    }
}

/// Query the running Linux kernel's highest supported Landlock ABI version (returns `8` on Linux 7.0).
pub fn detect_landlock_abi_version() -> io::Result<i32> {
    let abi = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<libc::c_void>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if abi < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(abi as i32)
}

fn supported_fs_mask_for_abi(abi: i32) -> u64 {
    let mut mask = (1u64 << 13) - 1; // ABI v1 bits 0..=12
    if abi >= 2 {
        mask |= LANDLOCK_ACCESS_FS_REFER;
    }
    if abi >= 3 {
        mask |= LANDLOCK_ACCESS_FS_TRUNCATE;
    }
    if abi >= 5 {
        mask |= LANDLOCK_ACCESS_FS_IOCTL_DEV;
    }
    mask
}

fn supported_scope_mask_for_abi(abi: i32) -> u64 {
    if abi >= 6 {
        LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL
    } else {
        0
    }
}

/// Async-signal-safe Landlock ABI v8 installer executing post-`pivot_root` with zero heap allocations.
///
/// Returns `0` on success (or if the host kernel lacks Landlock `ENOSYS`/`EOPNOTSUPP`),
/// or positive `errno` on failure.
///
/// # Safety
/// Must be called in the child process after `pivot_root` and `/proc`+`/dev` setup.
pub(crate) unsafe fn install_landlock_ruleset_raw(rules: &[LandlockPathRule]) -> i32 {
    let abi_rc = libc::syscall(
        libc::SYS_landlock_create_ruleset,
        std::ptr::null::<libc::c_void>(),
        0usize,
        LANDLOCK_CREATE_RULESET_VERSION,
    );
    if abi_rc < 0 {
        let err = *libc::__errno_location();
        if err == libc::ENOSYS || err == libc::EOPNOTSUPP {
            return 0;
        }
        return err;
    }
    let abi = abi_rc as i32;
    let fs_mask = supported_fs_mask_for_abi(abi);
    let scope_mask = supported_scope_mask_for_abi(abi);

    let attr = LandlockRulesetAttr {
        handled_access_fs: fs_mask,
        handled_access_net: 0,
        scoped: scope_mask,
    };
    let attr_size = if abi >= 6 {
        std::mem::size_of::<LandlockRulesetAttr>()
    } else if abi >= 4 {
        16usize
    } else {
        8usize
    };

    let ruleset_fd_raw = libc::syscall(
        libc::SYS_landlock_create_ruleset,
        &attr as *const LandlockRulesetAttr,
        attr_size,
        0u32,
    );
    if ruleset_fd_raw < 0 {
        return *libc::__errno_location();
    }
    let ruleset_fd = ruleset_fd_raw as libc::c_int;

    for rule in rules {
        let path_fd = libc::open(rule.path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC);
        if path_fd < 0 {
            let err = *libc::__errno_location();
            if err == libc::ENOENT || err == libc::ENOTDIR {
                continue;
            }
            let _ = libc::close(ruleset_fd);
            return err;
        }

        let mut st: libc::stat = std::mem::zeroed();
        let is_dir =
            libc::fstat(path_fd, &mut st) == 0 && (st.st_mode & libc::S_IFMT) == libc::S_IFDIR;
        let mut allowed = rule.allowed_access & fs_mask;
        if !is_dir {
            allowed &= LANDLOCK_FILE_ONLY_RIGHTS;
        }
        if allowed != 0 {
            let pb = LandlockPathBeneathAttr {
                allowed_access: allowed,
                parent_fd: path_fd,
            };
            let rc = libc::syscall(
                libc::SYS_landlock_add_rule,
                ruleset_fd,
                LANDLOCK_RULE_PATH_BENEATH,
                &pb as *const LandlockPathBeneathAttr,
                0u32,
            );
            if rc < 0 {
                let err = *libc::__errno_location();
                let _ = libc::close(path_fd);
                let _ = libc::close(ruleset_fd);
                return err;
            }
        }
        let _ = libc::close(path_fd);
    }

    if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
        let err = *libc::__errno_location();
        let _ = libc::close(ruleset_fd);
        return err;
    }

    if libc::syscall(libc::SYS_landlock_restrict_self, ruleset_fd, 0u32) < 0 {
        let err = *libc::__errno_location();
        let _ = libc::close(ruleset_fd);
        return err;
    }

    let _ = libc::close(ruleset_fd);
    0
}

/// Safe Rust wrapper to apply a Landlock ABI v8 ruleset to the calling thread/process.
pub fn apply_landlock_rules_current(rules: &[LandlockPathRule]) -> io::Result<()> {
    let errno = unsafe { install_landlock_ruleset_raw(rules) };
    if errno != 0 {
        return Err(io::Error::from_raw_os_error(errno));
    }
    Ok(())
}
