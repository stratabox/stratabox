//! Linux capability dropping, AppArmor profile management, Landlock ABI v8 enforcement,
//! `PR_SET_NO_NEW_PRIVS`, and raw `x86_64` / `aarch64` Seccomp-BPF filtering against privileged
//! escape syscalls, `/proc/kpagecgroup` leaks, and `XFS_IOC_SWAPEXT` (`0x586d`).

mod apparmor;
mod bpf;
mod caps;
mod landlock;

pub use apparmor::{
    apparmor_is_available, is_apparmor_profile_loaded, load_apparmor_profile_text,
    locate_apparmor_parser, render_stratabox_apparmor_profile, unload_apparmor_profile_text,
    AppArmorProfileLease, STRATABOX_APPARMOR_PROFILE_NAME,
};
pub use bpf::{
    apply_container_seccomp_current, build_container_seccomp_bpf, build_seccomp_filter_for_arch,
    emulate_seccomp_bpf, SeccompArch, AUDIT_ARCH_AARCH64, AUDIT_ARCH_X86_64,
    DENIED_SYSCALLS_AARCH64, DENIED_SYSCALLS_X86_64, SECCOMP_RET_ALLOW, SECCOMP_RET_ERRNO,
};
pub use caps::{
    CAP_AUDIT_CONTROL, CAP_AUDIT_READ, CAP_BPF, CAP_MAC_ADMIN, CAP_MAC_OVERRIDE, CAP_MKNOD,
    CAP_NET_ADMIN, CAP_PERFMON, CAP_SYSLOG, CAP_SYS_ADMIN, CAP_SYS_BOOT, CAP_SYS_MODULE,
    CAP_SYS_PTRACE, CAP_SYS_RAWIO, CAP_SYS_TIME, DROPPED_CAPABILITIES, EXTRA_MASKED_ETC_PATHS,
    EXTRA_MASKED_PROC_PATHS, EXTRA_MASKED_SYS_PATHS,
};
pub use landlock::{
    apply_landlock_rules_current, detect_landlock_abi_version, LandlockPathRule,
    LANDLOCK_ACCESS_FS_EXECUTE, LANDLOCK_ACCESS_FS_IOCTL_DEV, LANDLOCK_ACCESS_FS_MAKE_BLOCK,
    LANDLOCK_ACCESS_FS_MAKE_CHAR, LANDLOCK_ACCESS_FS_MAKE_DIR, LANDLOCK_ACCESS_FS_MAKE_FIFO,
    LANDLOCK_ACCESS_FS_MAKE_REG, LANDLOCK_ACCESS_FS_MAKE_SOCK, LANDLOCK_ACCESS_FS_MAKE_SYM,
    LANDLOCK_ACCESS_FS_READ_DIR, LANDLOCK_ACCESS_FS_READ_FILE, LANDLOCK_ACCESS_FS_REFER,
    LANDLOCK_ACCESS_FS_REMOVE_DIR, LANDLOCK_ACCESS_FS_REMOVE_FILE, LANDLOCK_ACCESS_FS_TRUNCATE,
    LANDLOCK_ACCESS_FS_WRITE_FILE, LANDLOCK_ALL_FS_V8, LANDLOCK_DEV_DIR_RIGHTS,
    LANDLOCK_FILE_ONLY_RIGHTS, LANDLOCK_PROC_DIR_RIGHTS, LANDLOCK_RO_DATA_DIR_RIGHTS,
    LANDLOCK_RO_EXEC_DIR_RIGHTS, LANDLOCK_RW_WORKSPACE_RIGHTS, LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET,
    LANDLOCK_SCOPE_SIGNAL,
};

pub(crate) use apparmor::prepare_apparmor_exec_transition_raw;
pub(crate) use bpf::install_seccomp_filter_raw;
pub(crate) use caps::drop_dangerous_capabilities_raw;
pub(crate) use landlock::install_landlock_ruleset_raw;
