//! Linux capability constants, masked `/proc` & `/sys` path lists, and async-signal-safe
//! capability dropping (`capget`/`capset` v3 + `PR_CAPBSET_DROP` + `PR_CAP_AMBIENT_CLEAR_ALL`).

// Linux capability constants (`<linux/capability.h>`).
pub const CAP_NET_ADMIN: u32 = 12;
pub const CAP_SYS_MODULE: u32 = 16;
pub const CAP_SYS_RAWIO: u32 = 17;
pub const CAP_SYS_PTRACE: u32 = 19;
pub const CAP_SYS_ADMIN: u32 = 21;
pub const CAP_SYS_BOOT: u32 = 22;
pub const CAP_SYS_TIME: u32 = 25;
pub const CAP_MKNOD: u32 = 27;
pub const CAP_AUDIT_CONTROL: u32 = 30;
pub const CAP_MAC_OVERRIDE: u32 = 32;
pub const CAP_MAC_ADMIN: u32 = 33;
pub const CAP_SYSLOG: u32 = 34;
pub const CAP_AUDIT_READ: u32 = 37;
pub const CAP_PERFMON: u32 = 38;
pub const CAP_BPF: u32 = 39;

/// Dangerous Linux capabilities stripped from sandbox processes after mount setup.
pub const DROPPED_CAPABILITIES: &[u32] = &[
    CAP_SYS_ADMIN,
    CAP_SYS_MODULE,
    CAP_SYS_RAWIO,
    CAP_SYS_PTRACE,
    CAP_SYS_BOOT,
    CAP_SYS_TIME,
    CAP_MKNOD,
    CAP_AUDIT_CONTROL,
    CAP_AUDIT_READ,
    CAP_NET_ADMIN,
    CAP_BPF,
    CAP_PERFMON,
    CAP_MAC_ADMIN,
    CAP_MAC_OVERRIDE,
    CAP_SYSLOG,
];

/// `/proc` paths masked with read-only empty files or `tmpfs` inside sandboxes
/// so recursive `/proc` reads as `root` cannot hang, panic, or leak kernel addresses/cgroups.
pub const EXTRA_MASKED_PROC_PATHS: &[&str] = &[
    "/proc/kcore",
    "/proc/kpagecgroup",
    "/proc/kpageflags",
    "/proc/kpagecount",
    "/proc/kallsyms",
    "/proc/keys",
    "/proc/key-users",
    "/proc/timer_list",
    "/proc/sysrq-trigger",
    "/proc/kmsg",
    "/proc/sched_debug",
    "/proc/pagetypeinfo",
    "/proc/slabinfo",
    "/proc/vmallocinfo",
    "/proc/iomem",
    "/proc/ioports",
    "/proc/acpi",
    "/proc/scsi",
    "/proc/asound",
    "/proc/bus",
    "/proc/fs",
    "/proc/irq",
    "/proc/driver",
];

/// `/sys` paths masked inside sandboxes.
pub const EXTRA_MASKED_SYS_PATHS: &[&str] = &[
    "/sys/firmware",
    "/sys/kernel/security",
    "/sys/kernel/debug",
    "/sys/kernel/tracing",
    "/sys/fs/bpf",
    "/sys/fs/pstore",
];

/// Host `/etc` credential files masked when host `/etc` is fallback-bound into a bare rootfs.
pub const EXTRA_MASKED_ETC_PATHS: &[&str] = &["/etc/shadow", "/etc/gshadow"];

const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
const PR_CAPBSET_DROP: libc::c_int = 24;
const PR_CAP_AMBIENT: libc::c_int = 47;
const PR_CAP_AMBIENT_CLEAR_ALL: libc::c_ulong = 4;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CapUserHeader {
    version: u32,
    pid: libc::c_int,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CapUserData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

/// Async-signal-safe helper dropping all [`DROPPED_CAPABILITIES`] from Ambient, Bounding,
/// Effective, Permitted, and Inheritable capability sets.
///
/// Returns `0` on success or raw positive `errno` on failure.
///
/// # Safety
/// Mutates the calling thread's capability sets via raw `prctl` and `capset` syscalls.
pub(crate) unsafe fn drop_dangerous_capabilities_raw() -> i32 {
    // 1. Clear ambient capabilities so dropped caps cannot survive execve.
    let _ = libc::prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0);

    // 2. Drop each dangerous capability from the capability bounding set (`CapBnd`).
    for &cap in DROPPED_CAPABILITIES {
        if libc::prctl(PR_CAPBSET_DROP, cap as libc::c_ulong, 0, 0, 0) != 0 {
            let err = *libc::__errno_location();
            if err != libc::EINVAL {
                return err;
            }
        }
    }

    // 3. Clear from Effective, Permitted, and Inheritable sets via `capget`/`capset` v3.
    let mut hdr = CapUserHeader {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let mut data = [CapUserData::default(); 2];
    if libc::syscall(libc::SYS_capget, &mut hdr as *mut _, data.as_mut_ptr()) != 0 {
        return *libc::__errno_location();
    }

    for &cap in DROPPED_CAPABILITIES {
        let word = (cap / 32) as usize;
        let bit = 1u32 << (cap % 32);
        if word < data.len() {
            data[word].effective &= !bit;
            data[word].permitted &= !bit;
            data[word].inheritable &= !bit;
        }
    }

    if libc::syscall(libc::SYS_capset, &hdr as *const _, data.as_ptr()) != 0 {
        return *libc::__errno_location();
    }

    0
}
