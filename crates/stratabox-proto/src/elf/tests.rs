use super::*;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

fn build_synthetic_elf64_for_machine(e_machine: u16, interp: Option<&[u8]>) -> Vec<u8> {
    let phoff = 64u64;
    let phentsize = 56u16;
    let phnum = if interp.is_some() { 2u16 } else { 1u16 };
    let payload_off = phoff + (phentsize as u64) * (phnum as u64);
    let interp_len = interp.map_or(0usize, <[u8]>::len);
    let total_len = (payload_off as usize) + interp_len;

    let mut img = vec![0u8; total_len];
    img[0..4].copy_from_slice(&ELF_MAGIC);
    img[4] = ELFCLASS64;
    img[5] = ELFDATA2LSB;
    img[6] = 1;
    img[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN / PIE
    img[18..20].copy_from_slice(&e_machine.to_le_bytes());
    img[32..40].copy_from_slice(&phoff.to_le_bytes());
    img[54..56].copy_from_slice(&phentsize.to_le_bytes());
    img[56..58].copy_from_slice(&phnum.to_le_bytes());

    // PT_LOAD
    img[64..68].copy_from_slice(&PT_LOAD.to_le_bytes());
    img[72..80].copy_from_slice(&0u64.to_le_bytes());
    img[80..88].copy_from_slice(&0u64.to_le_bytes());
    img[96..104].copy_from_slice(&(total_len as u64).to_le_bytes());
    img[104..112].copy_from_slice(&(total_len as u64).to_le_bytes());

    if let Some(raw_interp) = interp {
        let p2 = 120usize;
        img[p2..p2 + 4].copy_from_slice(&PT_INTERP.to_le_bytes());
        img[p2 + 8..p2 + 16].copy_from_slice(&payload_off.to_le_bytes());
        img[p2 + 32..p2 + 40].copy_from_slice(&(raw_interp.len() as u64).to_le_bytes());
        img[p2 + 40..p2 + 48].copy_from_slice(&(raw_interp.len() as u64).to_le_bytes());
        img[payload_off as usize..].copy_from_slice(raw_interp);
    }
    img
}

#[test]
fn detects_static_busybox_vs_dynamic_bash_and_synthetic_elfs() {
    let host = HostArch::current();
    if Path::new("/bin/busybox").is_file() {
        let bb = inspect_elf_linkage(Path::new("/bin/busybox")).unwrap();
        assert!(bb.is_elf);
        assert_eq!(bb.e_machine, host.elf_machine());
        assert!(bb.matches_arch(host));
        assert!(bb.is_static, "expected static busybox, got {bb:?}");
        assert!(bb.interpreter.is_none());
        assert!(bb.needed_libs.is_empty());
        assert!(is_static_elf_binary(Path::new("/bin/busybox")));
        assert!(is_executable_runnable_in_current_rootfs(Path::new(
            "/bin/busybox"
        )));
    }
    if Path::new("/bin/bash").is_file() {
        let bash = inspect_elf_linkage(Path::new("/bin/bash")).unwrap();
        assert!(bash.is_elf);
        assert_eq!(bash.e_machine, host.elf_machine());
        assert!(bash.matches_arch(host));
        assert!(!bash.is_static, "expected dynamic /bin/bash, got {bb:?}", bb = bash);
        assert!(bash.interpreter.is_some());
        assert!(!bash.needed_libs.is_empty());
        assert!(!is_static_elf_binary(Path::new("/bin/bash")));
        assert!(elf_interpreter_path(Path::new("/bin/bash")).is_some());
        assert!(is_executable_runnable_in_current_rootfs(Path::new(
            "/bin/bash"
        )));
    }

    let dir = tempfile::tempdir().unwrap();
    let non_elf = dir.path().join("script.txt");
    fs::write(&non_elf, b"not an elf binary\n").unwrap();
    let info = inspect_elf_linkage(&non_elf).unwrap();
    assert!(!info.is_elf);
    assert_eq!(info.e_machine, EM_NONE);
    assert!(!info.is_static);
}

#[test]
fn validates_em_x86_64_and_em_aarch64_headers_and_rejects_cross_arch() {
    assert_eq!(HostArch::X86_64.elf_machine(), 62);
    assert_eq!(HostArch::Aarch64.elf_machine(), 183);
    assert_eq!(
        HostArch::X86_64.static_musl_target_triple(),
        "x86_64-unknown-linux-musl"
    );
    assert_eq!(
        HostArch::Aarch64.static_musl_target_triple(),
        "aarch64-unknown-linux-musl"
    );
    assert_eq!(
        HostArch::Aarch64.gnu_target_triple(),
        "aarch64-unknown-linux-gnu"
    );
    assert_eq!(
        HostArch::Aarch64.dynamic_linker_path(),
        "/lib/ld-linux-aarch64.so.1"
    );

    let dir = tempfile::tempdir().unwrap();
    let x86_static = dir.path().join("agent-x86_64-static");
    let arm64_static = dir.path().join("agent-aarch64-static");
    let arm64_dyn = dir.path().join("bin-aarch64-dyn");

    fs::write(&x86_static, build_synthetic_elf64_for_machine(EM_X86_64, None)).unwrap();
    fs::write(
        &arm64_static,
        build_synthetic_elf64_for_machine(EM_AARCH64, None),
    )
    .unwrap();
    fs::write(
        &arm64_dyn,
        build_synthetic_elf64_for_machine(EM_AARCH64, Some(b"/lib/ld-linux-aarch64.so.1\0")),
    )
    .unwrap();
    #[cfg(unix)]
    for p in [&x86_static, &arm64_static, &arm64_dyn] {
        fs::set_permissions(p, fs::Permissions::from_mode(0o755)).unwrap();
    }

    assert_eq!(inspect_elf_machine(&x86_static).unwrap(), Some(EM_X86_64));
    assert_eq!(
        inspect_elf_machine(&arm64_static).unwrap(),
        Some(EM_AARCH64)
    );

    let x86_info = validate_elf_arch(&x86_static, HostArch::X86_64).unwrap();
    assert_eq!(x86_info.arch(), Some(HostArch::X86_64));
    assert!(x86_info.is_static);
    assert!(validate_elf_arch(&x86_static, HostArch::Aarch64).is_err());

    let arm_info = validate_elf_arch(&arm64_static, HostArch::Aarch64).unwrap();
    assert_eq!(arm_info.arch(), Some(HostArch::Aarch64));
    assert!(arm_info.is_static);
    assert!(validate_elf_arch(&arm64_static, HostArch::X86_64).is_err());

    assert!(is_static_elf_binary_for_arch(&x86_static, HostArch::X86_64));
    assert!(!is_static_elf_binary_for_arch(
        &x86_static,
        HostArch::Aarch64
    ));
    assert!(is_static_elf_binary_for_arch(
        &arm64_static,
        HostArch::Aarch64
    ));
    assert!(!is_static_elf_binary_for_arch(
        &arm64_static,
        HostArch::X86_64
    ));

    assert!(is_executable_runnable_for_arch(
        &x86_static,
        HostArch::X86_64
    ));
    assert!(!is_executable_runnable_for_arch(
        &x86_static,
        HostArch::Aarch64
    ));
    assert!(is_executable_runnable_for_arch(
        &arm64_static,
        HostArch::Aarch64
    ));
    assert!(!is_executable_runnable_for_arch(
        &arm64_static,
        HostArch::X86_64
    ));

    let arm_dyn_info = validate_elf_arch(&arm64_dyn, HostArch::Aarch64).unwrap();
    assert!(!arm_dyn_info.is_static);
    assert_eq!(
        arm_dyn_info.interpreter.as_deref(),
        Some(Path::new("/lib/ld-linux-aarch64.so.1"))
    );
}
