//! Linux `userfaultfd(2)` kernel ABI constants, `#[repr(C)]` ioctl/message structs, low-level
//! syscall wrappers, and host `userfaultfd` capability probing.

use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::mem::{offset_of, size_of};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::Path;

/// Linux `userfaultfd(2)` syscall number on `x86_64` (`323`).
pub const SYS_USERFAULTFD_X86_64: libc::c_long = 323;
/// Linux `userfaultfd(2)` syscall number on `aarch64` (`282`).
pub const SYS_USERFAULTFD_AARCH64: libc::c_long = 282;

/// Return the `userfaultfd(2)` syscall number for `arch` (`323` on `x86_64`, `282` on `aarch64`).
pub const fn sys_userfaultfd_for_arch(arch: stratabox_proto::elf::HostArch) -> libc::c_long {
    match arch {
        stratabox_proto::elf::HostArch::X86_64 => SYS_USERFAULTFD_X86_64,
        stratabox_proto::elf::HostArch::Aarch64 => SYS_USERFAULTFD_AARCH64,
    }
}

/// Linux `userfaultfd(2)` syscall number (`323` on x86_64, `282` on aarch64).
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub const SYS_USERFAULTFD: libc::c_long =
    sys_userfaultfd_for_arch(stratabox_proto::elf::HostArch::current());
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
pub const SYS_USERFAULTFD: libc::c_long = libc::SYS_userfaultfd;

/// `userfaultfd` protocol API version (`0xAA`).
pub const UFFD_API: u64 = 0xAA;

/// Flag for `userfaultfd(2)` restricting fault delivery to user-mode faults only.
pub const UFFD_USER_MODE_ONLY: libc::c_int = 1;

/// `UFFDIO_API` = `_IOWR(0xAA, 0x3F, struct uffdio_api)` (`0xc018aa3f`).
pub const UFFDIO_API: libc::c_ulong = 0xc018_aa3f;
/// `UFFDIO_REGISTER` = `_IOWR(0xAA, 0x00, struct uffdio_register)` (`0xc020aa00`).
pub const UFFDIO_REGISTER: libc::c_ulong = 0xc020_aa00;
/// `UFFDIO_UNREGISTER` = `_IOR(0xAA, 0x01, struct uffdio_range)` (`0x8010aa01`).
pub const UFFDIO_UNREGISTER: libc::c_ulong = 0x8010_aa01;
/// `UFFDIO_WAKE` = `_IOR(0xAA, 0x02, struct uffdio_range)` (`0x8010aa02`).
pub const UFFDIO_WAKE: libc::c_ulong = 0x8010_aa02;
/// `UFFDIO_COPY` = `_IOWR(0xAA, 0x03, struct uffdio_copy)` (`0xc028aa03`).
pub const UFFDIO_COPY: libc::c_ulong = 0xc028_aa03;
/// `UFFDIO_ZEROPAGE` = `_IOWR(0xAA, 0x04, struct uffdio_zeropage)` (`0xc020aa04`).
pub const UFFDIO_ZEROPAGE: libc::c_ulong = 0xc020_aa04;

/// `UFFDIO_REGISTER` modes.
pub const UFFDIO_REGISTER_MODE_MISSING: u64 = 1 << 0;
pub const UFFDIO_REGISTER_MODE_WP: u64 = 1 << 1;
pub const UFFDIO_REGISTER_MODE_MINOR: u64 = 1 << 2;

/// `UFFDIO_COPY` mode flags.
pub const UFFDIO_COPY_MODE_DONTWAKE: u64 = 1 << 0;
pub const UFFDIO_COPY_MODE_WP: u64 = 1 << 1;

/// `UFFDIO_ZEROPAGE` mode flags.
pub const UFFDIO_ZEROPAGE_MODE_DONTWAKE: u64 = 1 << 0;

/// `uffd_msg.event` discriminants.
pub const UFFD_EVENT_PAGEFAULT: u8 = 0x12;
pub const UFFD_EVENT_FORK: u8 = 0x13;
pub const UFFD_EVENT_REMAP: u8 = 0x14;
pub const UFFD_EVENT_REMOVE: u8 = 0x15;
pub const UFFD_EVENT_UNMAP: u8 = 0x16;

/// `uffd_msg.arg.pagefault.flags` bitmask values.
pub const UFFD_PAGEFAULT_FLAG_WRITE: u64 = 1 << 0;
pub const UFFD_PAGEFAULT_FLAG_WP: u64 = 1 << 1;
pub const UFFD_PAGEFAULT_FLAG_MINOR: u64 = 1 << 2;

/// Selected `uffdio_api.features` bitmask values.
pub const UFFD_FEATURE_EVENT_FORK: u64 = 1 << 1;
pub const UFFD_FEATURE_EVENT_REMAP: u64 = 1 << 2;
pub const UFFD_FEATURE_EVENT_REMOVE: u64 = 1 << 3;
pub const UFFD_FEATURE_EVENT_UNMAP: u64 = 1 << 6;
pub const UFFD_FEATURE_THREAD_ID: u64 = 1 << 8;

/// Linux `FICLONE` ioctl (`_IOW(0x94, 9, int)` = `0x40049409`) for zero-copy CoW reflink.
pub const FICLONE: libc::c_ulong = 0x4004_9409;

/// Linux `lseek(2)` sparse extent whence values (`<linux/fs.h>`).
pub const SEEK_DATA: libc::c_int = 3;
pub const SEEK_HOLE: libc::c_int = 4;

/// Canonical `SnapshotTemplateManifest::snapshot_kind` value for full snapshots.
pub const SNAPSHOT_KIND_FULL: &str = "full";
/// Canonical `SnapshotTemplateManifest::snapshot_kind` value for incremental diff snapshots.
pub const SNAPSHOT_KIND_DIFF: &str = "diff";

/// Kernel `struct uffdio_api` (24 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UffdioApi {
    pub api: u64,
    pub features: u64,
    pub ioctls: u64,
}

/// Kernel `struct uffdio_range` (16 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UffdioRange {
    pub start: u64,
    pub len: u64,
}

/// Kernel `struct uffdio_register` (32 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UffdioRegister {
    pub range: UffdioRange,
    pub mode: u64,
    pub ioctls: u64,
}

/// Kernel `struct uffdio_copy` (40 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UffdioCopy {
    pub dst: u64,
    pub src: u64,
    pub len: u64,
    pub mode: u64,
    pub copy: i64,
}

/// Kernel `struct uffdio_zeropage` (32 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UffdioZeropage {
    pub range: UffdioRange,
    pub mode: u64,
    pub zeropage: i64,
}

/// `uffd_msg.arg.pagefault` payload (24 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UffdPagefaultArg {
    pub flags: u64,
    pub address: u64,
    pub ptid: u32,
    pub _pad: u32,
}

/// `uffd_msg.arg.fork` payload.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UffdForkArg {
    pub ufd: u32,
}

/// `uffd_msg.arg.remap` payload (24 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UffdRemapArg {
    pub from: u64,
    pub to: u64,
    pub len: u64,
}

/// `uffd_msg.arg.remove` / `unmap` payload (16 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UffdRemoveArg {
    pub start: u64,
    pub end: u64,
}

/// Union payload of Linux `struct uffd_msg` (24 bytes).
#[repr(C)]
#[derive(Clone, Copy)]
pub union UffdMsgArg {
    pub pagefault: UffdPagefaultArg,
    pub fork: UffdForkArg,
    pub remap: UffdRemapArg,
    pub remove: UffdRemoveArg,
    pub raw: [u64; 3],
}

impl Default for UffdMsgArg {
    fn default() -> Self {
        Self { raw: [0; 3] }
    }
}

/// Kernel `struct uffd_msg` (32 bytes, matching `<linux/userfaultfd.h>` layout exactly).
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct UffdMsg {
    pub event: u8,
    pub reserved1: u8,
    pub reserved2: u16,
    pub reserved3: u32,
    pub arg: UffdMsgArg,
}

impl UffdMsg {
    /// Extract `(address, flags, ptid)` if `self.event == UFFD_EVENT_PAGEFAULT`.
    pub fn as_pagefault(&self) -> Option<UffdPagefaultArg> {
        if self.event == UFFD_EVENT_PAGEFAULT {
            Some(unsafe { self.arg.pagefault })
        } else {
            None
        }
    }

    /// Extract `[start, end)` if `self.event` is `UFFD_EVENT_REMOVE` or `UFFD_EVENT_UNMAP`.
    pub fn as_remove_or_unmap(&self) -> Option<UffdRemoveArg> {
        if self.event == UFFD_EVENT_REMOVE || self.event == UFFD_EVENT_UNMAP {
            Some(unsafe { self.arg.remove })
        } else {
            None
        }
    }

    /// Extract forked child `ufd` if `self.event == UFFD_EVENT_FORK`.
    pub fn as_fork(&self) -> Option<UffdForkArg> {
        if self.event == UFFD_EVENT_FORK {
            Some(unsafe { self.arg.fork })
        } else {
            None
        }
    }
}

// Lowercase kernel-style type aliases for direct parity with `<linux/userfaultfd.h>`.
#[allow(non_camel_case_types)]
pub type uffd_msg = UffdMsg;
#[allow(non_camel_case_types)]
pub type uffdio_api = UffdioApi;
#[allow(non_camel_case_types)]
pub type uffdio_range = UffdioRange;
#[allow(non_camel_case_types)]
pub type uffdio_register = UffdioRegister;
#[allow(non_camel_case_types)]
pub type uffdio_copy = UffdioCopy;
#[allow(non_camel_case_types)]
pub type uffdio_zeropage = UffdioZeropage;

// Compile-time ABI layout assertions verified against Linux 7.0 `x86_64` & `aarch64` `<linux/userfaultfd.h>`.
const _: () = {
    assert!(size_of::<UffdioApi>() == 24);
    assert!(size_of::<UffdioRange>() == 16);
    assert!(size_of::<UffdioRegister>() == 32);
    assert!(size_of::<UffdioCopy>() == 40);
    assert!(size_of::<UffdioZeropage>() == 32);
    assert!(size_of::<UffdMsg>() == 32);
    assert!(offset_of!(UffdMsg, event) == 0);
    assert!(offset_of!(UffdMsg, arg) == 8);
    assert!(offset_of!(UffdPagefaultArg, flags) == 0);
    assert!(offset_of!(UffdPagefaultArg, address) == 8);
    assert!(offset_of!(UffdPagefaultArg, ptid) == 16);
};

/// Invoke `userfaultfd(flags)` syscall and wrap the resulting descriptor in [`OwnedFd`].
pub fn create_userfaultfd(flags: libc::c_int) -> io::Result<OwnedFd> {
    let fd = unsafe { libc::syscall(SYS_USERFAULTFD, flags) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

/// Complete the `UFFDIO_API` handshake on a freshly created `userfaultfd`.
pub fn uffd_api_handshake(uffd: RawFd, requested_features: u64) -> io::Result<UffdioApi> {
    let mut api = UffdioApi {
        api: UFFD_API,
        features: requested_features,
        ioctls: 0,
    };
    let rc = unsafe { libc::ioctl(uffd, UFFDIO_API as libc::Ioctl, &mut api) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(api)
}

/// Register `[start, start + len)` with `UFFDIO_REGISTER_MODE_MISSING`.
pub fn uffd_register_missing(uffd: RawFd, start: u64, len: u64) -> io::Result<u64> {
    let mut reg = UffdioRegister {
        range: UffdioRange { start, len },
        mode: UFFDIO_REGISTER_MODE_MISSING,
        ioctls: 0,
    };
    let rc = unsafe { libc::ioctl(uffd, UFFDIO_REGISTER as libc::Ioctl, &mut reg) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(reg.ioctls)
}

/// Atomically copy `len` bytes from host buffer `src` into guest address `dst` via `UFFDIO_COPY`.
///
/// Note: `src` must point to a readable host buffer of at least `len` bytes (`UFFDIO_COPY` reads
/// `src` inside the kernel via `copy_from_user` and returns `EFAULT` on invalid addresses).
pub fn uffd_copy(uffd: RawFd, dst: u64, src: u64, len: u64, dont_wake: bool) -> io::Result<i64> {
    let mut cmd = UffdioCopy {
        dst,
        src,
        len,
        mode: if dont_wake {
            UFFDIO_COPY_MODE_DONTWAKE
        } else {
            0
        },
        copy: 0,
    };
    let rc = unsafe { libc::ioctl(uffd, UFFDIO_COPY as libc::Ioctl, &mut cmd) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(cmd.copy)
}

/// Atomically map zero pages for `[start, start + len)` via `UFFDIO_ZEROPAGE`.
pub fn uffd_zeropage(uffd: RawFd, start: u64, len: u64, dont_wake: bool) -> io::Result<i64> {
    let mut cmd = UffdioZeropage {
        range: UffdioRange { start, len },
        mode: if dont_wake {
            UFFDIO_ZEROPAGE_MODE_DONTWAKE
        } else {
            0
        },
        zeropage: 0,
    };
    let rc = unsafe { libc::ioctl(uffd, UFFDIO_ZEROPAGE as libc::Ioctl, &mut cmd) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(cmd.zeropage)
}

/// Wake threads waiting on `[start, start + len)` via `UFFDIO_WAKE`.
pub fn uffd_wake(uffd: RawFd, start: u64, len: u64) -> io::Result<()> {
    let range = UffdioRange { start, len };
    let rc = unsafe { libc::ioctl(uffd, UFFDIO_WAKE as libc::Ioctl, &range) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Host kernel `userfaultfd(2)` capability report returned by [`probe_uffd_support`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UffdCapability {
    /// Whether `userfaultfd(O_CLOEXEC | O_NONBLOCK)` + `UFFDIO_API` succeeds for the caller.
    pub privileged_ok: bool,
    /// Value parsed from `/proc/sys/vm/unprivileged_userfaultfd` (`Some(0)` or `Some(1)`).
    pub unprivileged_sysctl: Option<u32>,
    /// Kernel-reported `uffdio_api.features` bitmask when `privileged_ok == true`.
    pub api_features: u64,
    /// Kernel-reported `uffdio_api.ioctls` bitmask when `privileged_ok == true`.
    pub api_ioctls: u64,
    /// Whether `/dev/userfaultfd` exists on the host.
    pub dev_userfaultfd_exists: bool,
    /// Diagnostic error message if probing failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe_error: Option<String>,
}

impl UffdCapability {
    /// Returns `true` if a Firecracker process running as `uid` can create and register a
    /// KVM-compatible `userfaultfd` (which requires kernel fault handling, i.e., `uid == 0`
    /// with `CAP_SYS_PTRACE` or `vm.unprivileged_userfaultfd == 1`).
    ///
    /// Callers launching jailed non-root Firecracker (`uid = 65534`) should check
    /// `cap.supported_for_uid(uid)` and fall back to `mem_backend.backend_type = "File"`
    /// when `false`.
    pub fn supported_for_uid(&self, uid: u32) -> bool {
        if !self.privileged_ok {
            return false;
        }
        if uid == 0 {
            true
        } else {
            self.unprivileged_sysctl == Some(1)
        }
    }

    /// Returns `true` if Firecracker v1.18.0 launched under `jailer` (which `mknod`s
    /// `<chroot>/dev/userfaultfd` owned by `uid:gid`) can open a KVM-compatible `userfaultfd`
    /// even when `vm.unprivileged_userfaultfd == 0`.
    pub fn supported_for_jailed_firecracker(&self) -> bool {
        self.privileged_ok && (self.dev_userfaultfd_exists || self.unprivileged_sysctl == Some(1))
    }
}

/// Probe host Linux `userfaultfd(2)` availability and `vm.unprivileged_userfaultfd` sysctl.
pub fn probe_uffd_support() -> UffdCapability {
    let unprivileged_sysctl = fs::read_to_string("/proc/sys/vm/unprivileged_userfaultfd")
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok());
    let dev_userfaultfd_exists = Path::new("/dev/userfaultfd").exists();

    match create_userfaultfd(libc::O_CLOEXEC | libc::O_NONBLOCK) {
        Ok(fd) => match uffd_api_handshake(fd.as_raw_fd(), 0) {
            Ok(api) => UffdCapability {
                privileged_ok: true,
                unprivileged_sysctl,
                api_features: api.features,
                api_ioctls: api.ioctls,
                dev_userfaultfd_exists,
                probe_error: None,
            },
            Err(e) => UffdCapability {
                privileged_ok: false,
                unprivileged_sysctl,
                api_features: 0,
                api_ioctls: 0,
                dev_userfaultfd_exists,
                probe_error: Some(format!("UFFDIO_API failed: {e}")),
            },
        },
        Err(e) => UffdCapability {
            privileged_ok: false,
            unprivileged_sysctl,
            api_features: 0,
            api_ioctls: 0,
            dev_userfaultfd_exists,
            probe_error: Some(format!("userfaultfd(2) failed: {e}")),
        },
    }
}

/// Detect the active host virtual memory page size (`4 KiB`, `16 KiB` on Apple Silicon VMs, or
/// `64 KiB` on NVIDIA Grace / ARM64 `CONFIG_ARM64_64K_PAGES` kernels).
pub fn host_page_size() -> usize {
    let ps = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if ps >= 4096 && (ps as usize).is_power_of_two() {
        ps as usize
    } else {
        4096
    }
}
