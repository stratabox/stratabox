//! Classic BPF and Seccomp-BPF filter (`<linux/filter.h>`, `<linux/seccomp.h>`) blocking
//! kernel/FS escape syscalls and `XFS_IOC_SWAPEXT` (`0x586d`) across `x86_64` and `aarch64`.

#[cfg(test)]
mod tests;

use std::io;
use stratabox_proto::constants::XFS_IOC_SWAPEXT_CMD;

const BPF_LD: u16 = 0x00;
const BPF_W: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_ALU: u16 = 0x04;
const BPF_AND: u16 = 0x50;
const BPF_JMP: u16 = 0x05;
const BPF_JEQ: u16 = 0x10;
const BPF_JGE: u16 = 0x30;
const BPF_K: u16 = 0x00;
const BPF_RET: u16 = 0x06;

const SECCOMP_SET_MODE_FILTER: libc::c_ulong = 1;
pub const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
pub const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;

/// Linux `AUDIT_ARCH_X86_64` (`EM_X86_64 = 62 | __AUDIT_ARCH_64BIT | __AUDIT_ARCH_LE`).
pub const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;
/// Linux `AUDIT_ARCH_AARCH64` (`EM_AARCH64 = 183 | __AUDIT_ARCH_64BIT | __AUDIT_ARCH_LE`).
pub const AUDIT_ARCH_AARCH64: u32 = 0xc000_00b7;

const HIGH_ABI_SYSCALL_BIT: u32 = 0x4000_0000;

const SYS_IOCTL_X86_64: u32 = 16;
const SYS_IOCTL_AARCH64: u32 = 29;

const OFFSET_SYSCALL_NR: u32 = 0;
const OFFSET_ARCH: u32 = 4;
const OFFSET_ARG1_LO: u32 = 24;

/// Target CPU ABI for container/FnCall Seccomp-BPF filter generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SeccompArch {
    X86_64,
    Aarch64,
}

impl SeccompArch {
    pub const fn current() -> Self {
        #[cfg(target_arch = "aarch64")]
        {
            Self::Aarch64
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            Self::X86_64
        }
    }

    pub const fn audit_arch(self) -> u32 {
        match self {
            Self::X86_64 => AUDIT_ARCH_X86_64,
            Self::Aarch64 => AUDIT_ARCH_AARCH64,
        }
    }

    pub const fn ioctl_syscall_nr(self) -> u32 {
        match self {
            Self::X86_64 => SYS_IOCTL_X86_64,
            Self::Aarch64 => SYS_IOCTL_AARCH64,
        }
    }

    pub const fn denied_syscalls(self) -> &'static [i64] {
        match self {
            Self::X86_64 => DENIED_SYSCALLS_X86_64,
            Self::Aarch64 => DENIED_SYSCALLS_AARCH64,
        }
    }
}

/// `x86_64` (`<asm/unistd_64.h>`) syscalls unconditionally denied with `EPERM` inside container sandboxes.
pub const DENIED_SYSCALLS_X86_64: &[i64] = &[
    101, 103, 134, 153, 154, 155, 156, 159, 161, 163, 164, 165, 166, 167, 168, 169, 170, 171, 172,
    173, 174, 175, 176, 177, 178, 179, 180, 227, 246, 248, 249, 250, 272, 298, 304, 305, 308, 310,
    311, 313, 320, 321, 323, 425, 426, 427, 428, 429, 430, 431, 432, 433, 438, 442, 443, 467,
];

/// `aarch64` (`<asm-generic/unistd.h>`) syscalls unconditionally denied with `EPERM` inside container sandboxes.
pub const DENIED_SYSCALLS_AARCH64: &[i64] = &[
    39, 40, 41, 42, 51, 58, 60, 89, 97, 104, 105, 106, 112, 116, 117, 142, 161, 162, 170, 171, 217,
    218, 219, 224, 225, 241, 265, 266, 268, 270, 271, 273, 280, 282, 294, 425, 426, 427, 428, 429,
    430, 431, 432, 433, 438, 442, 443, 467,
];

#[cfg(target_arch = "x86_64")]
const _: () = {
    assert!(SYS_IOCTL_X86_64 as i64 == libc::SYS_ioctl);
    assert!(165 == libc::SYS_mount);
    assert!(166 == libc::SYS_umount2);
    assert!(155 == libc::SYS_pivot_root);
    assert!(161 == libc::SYS_chroot);
    assert!(321 == libc::SYS_bpf);
    assert!(323 == libc::SYS_userfaultfd);
    assert!(438 == libc::SYS_pidfd_getfd);
    assert!(442 == libc::SYS_mount_setattr);
};

#[cfg(target_arch = "aarch64")]
const _: () = {
    assert!(SYS_IOCTL_AARCH64 as i64 == libc::SYS_ioctl);
    assert!(40 == libc::SYS_mount);
    assert!(39 == libc::SYS_umount2);
    assert!(41 == libc::SYS_pivot_root);
    assert!(51 == libc::SYS_chroot);
    assert!(280 == libc::SYS_bpf);
    assert!(282 == libc::SYS_userfaultfd);
    assert!(438 == libc::SYS_pidfd_getfd);
    assert!(442 == libc::SYS_mount_setattr);
};

#[derive(Clone, Copy)]
enum PendingInsn {
    Stmt { code: u16, k: u32 },
    JumpToDenyIfEq { k: u32 },
    JumpToDenyIfNotEq { k: u32 },
    JumpToDenyIfGe { k: u32 },
    JumpIfNotEqSkip { k: u32, skip: u8 },
}

/// Assemble the deterministic Seccomp-BPF denylist program for `arch`.
pub fn build_seccomp_filter_for_arch(arch: SeccompArch) -> Vec<libc::sock_filter> {
    let denied = arch.denied_syscalls();
    let mut ir = Vec::with_capacity(denied.len() + 12);

    ir.push(PendingInsn::Stmt {
        code: BPF_LD | BPF_W | BPF_ABS,
        k: OFFSET_ARCH,
    });
    ir.push(PendingInsn::JumpToDenyIfNotEq {
        k: arch.audit_arch(),
    });

    ir.push(PendingInsn::Stmt {
        code: BPF_LD | BPF_W | BPF_ABS,
        k: OFFSET_SYSCALL_NR,
    });
    ir.push(PendingInsn::JumpToDenyIfGe {
        k: HIGH_ABI_SYSCALL_BIT,
    });

    for &nr in denied {
        ir.push(PendingInsn::JumpToDenyIfEq { k: nr as u32 });
    }

    ir.push(PendingInsn::JumpIfNotEqSkip {
        k: arch.ioctl_syscall_nr(),
        skip: 4,
    });
    ir.push(PendingInsn::Stmt {
        code: BPF_LD | BPF_W | BPF_ABS,
        k: OFFSET_ARG1_LO,
    });
    ir.push(PendingInsn::JumpToDenyIfEq {
        k: XFS_IOC_SWAPEXT_CMD as u32,
    });
    ir.push(PendingInsn::Stmt {
        code: BPF_ALU | BPF_AND | BPF_K,
        k: 0xffff,
    });
    ir.push(PendingInsn::JumpToDenyIfEq {
        k: XFS_IOC_SWAPEXT_CMD as u32,
    });

    let allow_idx = ir.len();
    let deny_idx = ir.len() + 1;
    assert!(
        deny_idx < 255,
        "seccomp BPF program must fit single-byte relative jump offsets"
    );

    let mut prog = Vec::with_capacity(ir.len() + 2);
    for (idx, item) in ir.into_iter().enumerate() {
        let to_deny = (deny_idx - idx - 1) as u8;
        let filter = match item {
            PendingInsn::Stmt { code, k } => libc::sock_filter {
                code,
                jt: 0,
                jf: 0,
                k,
            },
            PendingInsn::JumpToDenyIfEq { k } => libc::sock_filter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: to_deny,
                jf: 0,
                k,
            },
            PendingInsn::JumpToDenyIfNotEq { k } => libc::sock_filter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: 0,
                jf: to_deny,
                k,
            },
            PendingInsn::JumpToDenyIfGe { k } => libc::sock_filter {
                code: BPF_JMP | BPF_JGE | BPF_K,
                jt: to_deny,
                jf: 0,
                k,
            },
            PendingInsn::JumpIfNotEqSkip { k, skip } => libc::sock_filter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: 0,
                jf: skip,
                k,
            },
        };
        prog.push(filter);
    }

    debug_assert_eq!(prog.len(), allow_idx);
    prog.push(libc::sock_filter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ALLOW,
    });
    prog.push(libc::sock_filter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ERRNO | (libc::EPERM as u32),
    });

    prog
}

/// Assemble the native container Seccomp-BPF denylist program for [`SeccompArch::current`].
pub fn build_container_seccomp_bpf() -> Vec<libc::sock_filter> {
    build_seccomp_filter_for_arch(SeccompArch::current())
}

/// Pure-Rust classic BPF (`sock_filter`) interpreter over a 64-byte little-endian `struct seccomp_data`.
pub fn emulate_seccomp_bpf(
    prog: &[libc::sock_filter],
    nr: i32,
    arch: u32,
    instruction_pointer: u64,
    args: [u64; 6],
) -> u32 {
    let mut data = [0u8; 64];
    data[0..4].copy_from_slice(&nr.to_le_bytes());
    data[4..8].copy_from_slice(&arch.to_le_bytes());
    data[8..16].copy_from_slice(&instruction_pointer.to_le_bytes());
    for (i, arg) in args.iter().enumerate() {
        let off = 16 + i * 8;
        data[off..off + 8].copy_from_slice(&arg.to_le_bytes());
    }

    let mut pc = 0usize;
    let mut acc = 0u32;
    let mut steps = 0usize;
    while pc < prog.len() {
        steps += 1;
        assert!(steps <= prog.len() + 1, "cBPF loop or invalid jump");
        let insn = prog[pc];
        match insn.code {
            c if c == (BPF_LD | BPF_W | BPF_ABS) => {
                let off = insn.k as usize;
                assert!(
                    off + 4 <= data.len(),
                    "out-of-bounds seccomp_data load @ {off}"
                );
                acc = u32::from_le_bytes(data[off..off + 4].try_into().unwrap());
                pc += 1;
            }
            c if c == (BPF_ALU | BPF_AND | BPF_K) => {
                acc &= insn.k;
                pc += 1;
            }
            c if c == (BPF_JMP | BPF_JEQ | BPF_K) => {
                let delta = if acc == insn.k { insn.jt } else { insn.jf } as usize;
                pc = pc + 1 + delta;
            }
            c if c == (BPF_JMP | BPF_JGE | BPF_K) => {
                let delta = if acc >= insn.k { insn.jt } else { insn.jf } as usize;
                pc = pc + 1 + delta;
            }
            c if c == (BPF_RET | BPF_K) => {
                return insn.k;
            }
            other => panic!("unsupported cBPF opcode 0x{other:04x} at pc={pc}"),
        }
    }
    panic!("cBPF program terminated without BPF_RET");
}

/// Async-signal-safe installer setting `PR_SET_NO_NEW_PRIVS = 1` and loading `filter`
/// via `seccomp(SECCOMP_SET_MODE_FILTER, 0, &fprog)`.
///
/// # Safety
/// `filter` must point to a valid classic BPF `sock_filter` program for the current architecture.
pub(crate) unsafe fn install_seccomp_filter_raw(filter: &[libc::sock_filter]) -> i32 {
    if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
        return *libc::__errno_location();
    }
    let fprog = libc::sock_fprog {
        len: filter.len() as libc::c_ushort,
        filter: filter.as_ptr() as *mut libc::sock_filter,
    };
    if libc::syscall(
        libc::SYS_seccomp,
        SECCOMP_SET_MODE_FILTER,
        0 as libc::c_ulong,
        &fprog as *const libc::sock_fprog,
    ) != 0
    {
        return *libc::__errno_location();
    }
    0
}

/// Safe Rust wrapper to apply `PR_SET_NO_NEW_PRIVS` + container Seccomp-BPF filter.
pub fn apply_container_seccomp_current() -> io::Result<()> {
    let filter = build_container_seccomp_bpf();
    let errno = unsafe { install_seccomp_filter_raw(&filter) };
    if errno != 0 {
        return Err(io::Error::from_raw_os_error(errno));
    }
    Ok(())
}
