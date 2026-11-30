use super::*;
use std::collections::BTreeSet;

const AUDIT_ARCH_I386: u32 = 0x4000_0003;
const AUDIT_ARCH_ARM: u32 = 0x4000_0028;

#[test]
fn seccomp_bpf_emulator_verifies_x86_64_and_aarch64_policies() {
    let eperm = SECCOMP_RET_ERRNO | (libc::EPERM as u32);
    let x86_prog = build_seccomp_filter_for_arch(SeccompArch::X86_64);
    let arm_prog = build_seccomp_filter_for_arch(SeccompArch::Aarch64);

    assert!(x86_prog.len() < 100 && arm_prog.len() < 100);

    let x86_set: BTreeSet<i64> = DENIED_SYSCALLS_X86_64.iter().copied().collect();
    let arm_set: BTreeSet<i64> = DENIED_SYSCALLS_AARCH64.iter().copied().collect();
    assert_eq!(x86_set.len(), DENIED_SYSCALLS_X86_64.len());
    assert_eq!(arm_set.len(), DENIED_SYSCALLS_AARCH64.len());

    for bad_x86_arch in [0, AUDIT_ARCH_I386, AUDIT_ARCH_ARM, AUDIT_ARCH_AARCH64] {
        assert_eq!(
            emulate_seccomp_bpf(&x86_prog, 0, bad_x86_arch, 0x1000, [0; 6]),
            eperm,
            "x86_64 filter must reject arch=0x{bad_x86_arch:08x}"
        );
    }
    for bad_arm_arch in [0, AUDIT_ARCH_I386, AUDIT_ARCH_ARM, AUDIT_ARCH_X86_64] {
        assert_eq!(
            emulate_seccomp_bpf(&arm_prog, 63, bad_arm_arch, 0x1000, [0; 6]),
            eperm,
            "aarch64 filter must reject arch=0x{bad_arm_arch:08x}"
        );
    }

    for bad_nr in [0x4000_0000u32 as i32, 0x4000_0001u32 as i32, -1] {
        assert_eq!(
            emulate_seccomp_bpf(&x86_prog, bad_nr, AUDIT_ARCH_X86_64, 0, [0; 6]),
            eperm
        );
        assert_eq!(
            emulate_seccomp_bpf(&arm_prog, bad_nr, AUDIT_ARCH_AARCH64, 0, [0; 6]),
            eperm
        );
    }

    for &nr in DENIED_SYSCALLS_X86_64 {
        assert_eq!(
            emulate_seccomp_bpf(&x86_prog, nr as i32, AUDIT_ARCH_X86_64, 0, [0; 6]),
            eperm,
            "expected x86_64 syscall {nr} to be denied"
        );
    }
    for &nr in DENIED_SYSCALLS_AARCH64 {
        assert_eq!(
            emulate_seccomp_bpf(&arm_prog, nr as i32, AUDIT_ARCH_AARCH64, 0, [0; 6]),
            eperm,
            "expected aarch64 syscall {nr} to be denied"
        );
    }

    for required_arm64_denied in [
        39, 40, 41, 51, 60, 89, 97, 104, 105, 106, 116, 117, 142, 161, 162, 217, 218, 219, 224,
        225, 241, 265, 266, 268, 270, 271, 273, 280, 282, 294, 425, 426, 427, 428, 429, 430, 431,
        432, 433, 438, 442, 443,
    ] {
        assert!(
            arm_set.contains(&required_arm64_denied),
            "missing required aarch64 denied syscall {required_arm64_denied}"
        );
    }

    let allowed_arm64 = [
        23, 24, 25, 34, 35, 48, 49, 56, 57, 59, 61, 62, 63, 64, 78, 79, 80, 93, 94, 98, 113, 129,
        134, 135, 154, 155, 156, 160, 165, 166, 167, 168, 169, 172, 173, 174, 175, 176, 177, 178,
        179, 198, 203, 214, 215, 220, 221, 222, 226, 233, 260, 261, 278, 291, 434, 435, 436, 437,
    ];
    for nr in allowed_arm64 {
        assert_eq!(
            emulate_seccomp_bpf(&arm_prog, nr, AUDIT_ARCH_AARCH64, 0, [0; 6]),
            SECCOMP_RET_ALLOW,
            "normal aarch64 syscall {nr} must be allowed"
        );
    }

    for nr in [
        0, 1, 2, 3, 9, 10, 11, 12, 39, 40, 41, 56, 59, 60, 231, 257, 435, 437,
    ] {
        assert_eq!(
            emulate_seccomp_bpf(&x86_prog, nr, AUDIT_ARCH_X86_64, 0, [0; 6]),
            SECCOMP_RET_ALLOW,
            "normal x86_64 syscall {nr} must be allowed"
        );
    }

    for cmd in [
        XFS_IOC_SWAPEXT_CMD,
        0xc0c0_0000 | XFS_IOC_SWAPEXT_CMD,
        0x0001_0000_0000 | XFS_IOC_SWAPEXT_CMD,
    ] {
        assert_eq!(
            emulate_seccomp_bpf(&x86_prog, 16, AUDIT_ARCH_X86_64, 0, [3, cmd, 0, 0, 0, 0]),
            eperm
        );
        assert_eq!(
            emulate_seccomp_bpf(&arm_prog, 29, AUDIT_ARCH_AARCH64, 0, [3, cmd, 0, 0, 0, 0]),
            eperm
        );
    }
    assert_eq!(
        emulate_seccomp_bpf(&x86_prog, 16, AUDIT_ARCH_X86_64, 0, [3, 0x541b, 0, 0, 0, 0]),
        SECCOMP_RET_ALLOW
    );
    assert_eq!(
        emulate_seccomp_bpf(
            &arm_prog,
            29,
            AUDIT_ARCH_AARCH64,
            0,
            [3, 0x541b, 0, 0, 0, 0]
        ),
        SECCOMP_RET_ALLOW
    );
    assert_eq!(
        emulate_seccomp_bpf(
            &arm_prog,
            16,
            AUDIT_ARCH_AARCH64,
            0,
            [3, XFS_IOC_SWAPEXT_CMD, 0, 0, 0, 0]
        ),
        SECCOMP_RET_ALLOW
    );
}
